import { createBdd } from "playwright-bdd";
import { test } from "./fixtures";

const { After } = createBdd(test);

// Runs after every scenario, including failed ones.
After(async ({ cleanup }) => {
  for (let i = cleanup.length - 1; i >= 0; i--) {
    try {
      await cleanup[i]();
    } catch {
      // Each callback must be safe to run when its resource never existed.
    }
  }
});
