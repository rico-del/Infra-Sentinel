package infrasentinel.remediation

import rego.v1

risk_outcomes := {
	"R0": "auto_approve",
	"R1": "auto_approve",
	"R2": "require_approval",
	"R3": "block",
}

risk_outcome := object.get(risk_outcomes, input.action.risk, "block")

checks := [
	{
		"id": "allowlist",
		"pass": input.action.id in input.policy.allowlist,
		"reason": "action is not in the policy allowlist",
	},
	{
		"id": "environment",
		"pass": input.environment in input.policy.environments_permit,
		"reason": "environment is not permitted for automated actions",
	},
	{
		"id": "risk_autonomy",
		"pass": risk_outcome != "block",
		"reason": "risk class is blocked by policy",
	},
	{
		"id": "confidence",
		"pass": not input.policy.confidence_required or input.confidence >= input.policy.confidence_threshold,
		"reason": "confidence is below the automatic approval threshold",
	},
	{
		"id": "cooldown",
		"pass": input.policy.recent_actions < input.policy.rate_limit,
		"reason": "action rate limit reached for this target",
	},
	{
		"id": "blast_radius",
		"pass": input.action.target != "" and not contains(input.action.target, "/") and not contains(input.action.target, "control-plane"),
		"reason": "target is empty or outside the single-resource blast-radius policy",
	},
	{
		"id": "freeze_window",
		"pass": not input.policy.freeze_active,
		"reason": "action is inside a configured freeze window",
	},
]

failed_checks := [check.id | check := checks[_]; not check.pass]
passed_checks := [check.id | check := checks[_]; check.pass]
reasons := [check.reason | check := checks[_]; not check.pass]

hard_block if {
	some check in failed_checks
	check in {"allowlist", "environment", "risk_autonomy", "blast_radius"}
}

outcome := "block" if {
	hard_block
}

outcome := "require_approval" if {
	not hard_block
	count(failed_checks) > 0
}

outcome := risk_outcome if {
	not hard_block
	count(failed_checks) == 0
}

decision := {
	"outcome": outcome,
	"risk": input.action.risk,
	"passed_checks": passed_checks,
	"failed_checks": failed_checks,
	"reasons": reasons,
}
