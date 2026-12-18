import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The built UI goes into the Python package, which serves it (src/trustflow/web/app.py).
// `npm run dev` proxies the API to a running `trustflow serve --port 5000`.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../src/trustflow/web/ui",
    emptyOutDir: true,
    chunkSizeWarningLimit: 4000,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:5000",
      "/ws": { target: "ws://127.0.0.1:5000", ws: true },
    },
  },
});
