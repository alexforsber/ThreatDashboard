import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In Docker Compose, "localhost" inside the frontend container means the
// frontend container itself, not the backend one — so the proxy target
// must be overridable to the backend service's Docker DNS name.
const apiProxyTarget = process.env.API_PROXY_TARGET ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // Forward API calls to the FastAPI backend in development
      "/api": { target: apiProxyTarget, changeOrigin: true },
    },
  },
});
