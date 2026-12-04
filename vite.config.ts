import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 4520,
    strictPort: true,
    proxy: {
      "/api": "http://127.0.0.1:4521",
      "/healthz": "http://127.0.0.1:4521",
      "/ingest": "http://127.0.0.1:4521",
      "/demo": "http://127.0.0.1:4521",
      "/ws": {
        target: "http://127.0.0.1:4521",
        ws: true,
      },
    },
  },
  build: {
    outDir: "dist/client",
    emptyOutDir: true,
  },
});
