import { test as base } from "playwright-bdd";

type Fixtures = {
  cleanup: Array<() => Promise<void> | void>;
  // State shared between the steps of one scenario.
  world: { leaseId?: string };
};

export const test = base.extend<Fixtures>({
  cleanup: async ({}, use) => {
    const callbacks: Array<() => Promise<void> | void> = [];
    await use(callbacks);
  },
  world: async ({}, use) => {
    await use({});
  },
});
