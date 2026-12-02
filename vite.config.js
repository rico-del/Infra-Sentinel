import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
const apiTarget = process.env.INFRASENTINEL_API_TARGET ?? 'http://localhost:8000';
export default defineConfig({
    plugins: [react()],
    server: {
        port: 5173,
        proxy: {
            '/api': apiTarget,
            '/health': apiTarget,
        },
    },
});
