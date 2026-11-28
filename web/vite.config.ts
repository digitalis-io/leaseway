import { defineConfig } from "vite";

const backend = process.env.LEASEWAY_BACKEND ?? "127.0.0.1:8080";

export default defineConfig({
  server: {
    port: Number(process.env.PORT ?? 5173),
    proxy: {
      "/api": `http://${backend}`,
      "/console": { target: `http://${backend}`, ws: true },
      "/oidc": `http://${backend}`,
      // Test controls exposed by web/mock/server.mjs; only wired up for e2e.
      ...(process.env.LEASEWAY_MOCK ? { "/__mock": `http://${backend}` } : {}),
    },
  },
});
