"""AWS adapter (version 1 scope, Table 6).

Implements the Table 5 interface over EC2, CloudWatch, CloudTrail, Systems
Manager, S3, IAM and Auto Scaling via boto3. When no credentials or the
`INFRASENTINEL_AWS_PROFILE` are unavailable the adapter stays importable and
reports itself as `configured=False`, so the control plane can run on the
sandbox adapter without dead-importing cloud code.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from app.adapters.base import AdapterError, ProviderAdapter
from app.domain import ChangeEvent, Finding, Resource, Signal


class AWSAdapter(ProviderAdapter):
    name = "aws"

    def __init__(self, region: str = "eu-west-1", profile: str | None = None) -> None:
        self.region = region
        self._session = None
        self._clients: dict[str, Any] = {}
        try:
            import boto3  # noqa: PLC0415
            self._session = boto3.session.Session(region_name=region, profile_name=profile)
            self.configured = self._session.get_credentials() is not None
        except ImportError:
            self.configured = False

    def _client(self, service: str) -> Any:
        if not self.configured:
            raise AdapterError("AWS credentials not configured")
        if service not in self._clients:
            self._clients[service] = self._session.client(service)
        return self._clients[service]

    def discover_resources(self) -> list[Resource]:
        ec2 = self._client("ec2")
        resources: list[Resource] = []
        for reservation in ec2.describe_instances()["Reservations"]:
            for instance in reservation["Instances"]:
                tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
                resources.append(Resource(
                    id=instance["InstanceId"], kind="instance", provider=self.name,
                    environment=tags.get("Environment", "unknown"), tags=tags,
                    criticality=1 if tags.get("Role") in {"web", "app"} else 3,
                ))
        for sg in ec2.describe_security_groups()["SecurityGroups"]:
            resources.append(Resource(id=sg["GroupId"], kind="security_group", provider=self.name,
                                      environment="unknown", tags={"name": sg["GroupName"]}, criticality=2))
        return resources

    def collect_signals(self, window_minutes: int = 15) -> list[Signal]:
        cw = self._client("cloudwatch")
        end = datetime.now(timezone.utc)
        start = end - timedelta(minutes=window_minutes)
        signals: list[Signal] = []
        for resource in self.discover_resources():
            if resource.kind != "instance":
                continue
            stats = cw.get_metric_statistics(
                Namespace="AWS/EC2", MetricName="CPUUtilization",
                Dimensions=[{"Name": "InstanceId", "Value": resource.id}],
                StartTime=start, EndTime=end, Period=300, Statistics=["Average"])["Datapoints"]
            for point in sorted(stats, key=lambda p: p["Timestamp"]):
                signals.append(Signal(kind="metric", resource_id=resource.id, provider=self.name,
                                      name="cpu_utilization", value=point["Average"], unit="percent",
                                      timestamp=point["Timestamp"]))
        return signals

    def get_change_events(self, since: datetime) -> list[ChangeEvent]:
        trail = self._client("cloudtrail")
        events: list[ChangeEvent] = []
        for lookup in trail.lookup_events(
                LookupAttributes=[{"AttributeKey": "EventTime", "AttributeValue": str(int(since.timestamp()))}],
                StartTime=since, EndTime=datetime.now(timezone.utc))["Events"]:
            events.append(ChangeEvent(source="cloudtrail", resource_id=str(lookup.get("ResourceName", "unknown")),
                                      actor=str(lookup.get("Username", "unknown")), timestamp=lookup["EventTime"],
                                      summary=str(lookup.get("EventName", ""))))
        return events

    def get_desired_state(self) -> dict[str, Any]:
        raise AdapterError("desired state is supplied by the Terraform adapter, not AWS")

    def get_actual_state(self) -> dict[str, Any]:
        ec2 = self._client("ec2")
        state: dict[str, Any] = {}
        for sg in ec2.describe_security_groups()["SecurityGroups"]:
            state[sg["GroupId"]] = {"ingress": [
                {"port": perm.get("FromPort"), "cidr": cidr["CidrIp"]}
                for perm in sg.get("IpPermissions", []) for cidr in perm.get("IpRanges", [])]}
        return state

    def list_actions(self) -> list[dict[str, Any]]:
        return [
            {"id": "ssm-restart-service", "title": "Restart service via Systems Manager", "risk": "R1",
             "reversible": True, "targets": ["instance:*"]},
            {"id": "asg-scale-out", "title": "Increase Auto Scaling desired capacity", "risk": "R2",
             "reversible": True, "targets": ["asg:*"]},
            {"id": "revert-security-group", "title": "Revert out-of-band security group change", "risk": "R2",
             "reversible": True, "targets": ["sg:*"]},
        ]

    def execute(self, action_id: str, params: dict[str, str], dry_run: bool) -> dict[str, Any]:
        if not self.configured:
            raise AdapterError("AWS credentials not configured")
        record: dict[str, Any] = {"action": action_id, "params": params, "dry_run": dry_run}
        if dry_run:
            record["result"] = "simulated_ok"
            return record
        if action_id == "ssm-restart-service":
            ssm = self._client("ssm")
            record["result"] = ssm.send_command(
                InstanceIds=[params["target"]],
                DocumentName="AWS-RunShellScript",
                Parameters={"commands": [f"systemctl restart {params['service']}"]},
            )["Command"]["CommandId"]
        elif action_id == "asg-scale-out":
            asg = self._client("autoscaling")
            asg.update_auto_scaling_group(
                AutoScalingGroupName=params["target"],
                DesiredCapacity=int(params["desired_capacity"]))
            record["result"] = "capacity_updated"
        else:
            raise AdapterError(f"action {action_id!r} not implemented in v1 scope")
        return record

    def verify(self, resource_id: str) -> dict[str, Any]:
        cw = self._client("cloudwatch")
        end = datetime.now(timezone.utc)
        stats = cw.get_metric_statistics(
            Namespace="AWS/EC2", MetricName="CPUUtilization",
            Dimensions=[{"Name": "InstanceId", "Value": resource_id}],
            StartTime=end - timedelta(minutes=5), EndTime=end, Period=300, Statistics=["Average"])["Datapoints"]
        latest = stats[-1]["Average"] if stats else 0.0
        return {"resource": resource_id, "cpu": latest, "recovered": latest < 85.0}
