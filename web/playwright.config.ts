import { defineConfig, devices } from "@playwright/test";
import { defineBddConfig } from "playwright-bdd";

const testDir = defineBddConfig({
  features: "e2e/features/**/*.feature",
  steps: ["e2e/steps/**/*.ts", "e2e/support/*.ts"],
});

const MOCK_PORT = 18080;
const UI_PORT = 15173;

export default defineConfig({
  testDir,
  fullyParallel: true,
  reporter: [["list"]],
  // The mock keeps leases in memory per session and every scenario signs in
  // with its own session, so scenarios do not interfere with one another.
  webServer: [
    {
      command: "node mock/server.mjs",
      url: `http://127.0.0.1:${MOCK_PORT}/__mock/state`,
      env: { MOCK_PORT: String(MOCK_PORT) },
      reuseExistingServer: !process.env.CI,
    },
    {
      command: "pnpm exec vite",
      url: `http://localhost:${UI_PORT}`,
      env: { PORT: String(UI_PORT), LEASEWAY_BACKEND: `127.0.0.1:${MOCK_PORT}`, LEASEWAY_MOCK: "1" },
      reuseExistingServer: !process.env.CI,
    },
  ],
  use: { baseURL: `http://localhost:${UI_PORT}`, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: devices["Desktop Chrome"] }],
});
