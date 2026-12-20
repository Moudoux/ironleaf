import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The server runs on :8080 (IRONLEAF_LISTEN). In development, Vite serves
// the SPA on :5173 and proxies the API, so cookies and CSRF see one origin.
const backend = process.env.IRONLEAF_BACKEND ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: backend },
      "/auth": { target: backend },
    },
  },
  build: {
    target: "es2022",
    sourcemap: false,
    // Keep the CSP simple: no inline module preload polyfill.
    modulePreload: { polyfill: false },
    // The main chunk is React + TanStack Query + Radix (~116 KB gzip).
    chunkSizeWarningLimit: 600,
  },
});
