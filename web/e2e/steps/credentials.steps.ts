// Selectors come from src/app.ts:
//   roles:get-credentials-<mount>-<role>, app:notice, lease:card (data-lease-id),
//   lease:username, lease:time, lease:revoke.
// The mock backend (mock/server.mjs) is reached through the dev server at /__mock.
import { expect } from "@playwright/test";
import { createBdd } from "playwright-bdd";
import { test } from "../support/fixtures";

const { Given, When, Then } = createBdd(test);

const card = (page: import("@playwright/test").Page) => page.getByTestId("lease:card").first();

When("I get credentials for role {string}", async ({ page }, role: string) => {
  await page.getByTestId(`roles:get-credentials-database-${role}`).click();
});

Given("I have credentials for role {string}", async ({ page, world }, role: string) => {
  await page.getByTestId(`roles:get-credentials-database-${role}`).click();
  await expect(card(page)).toBeVisible();
  // Remembered so later steps can check the backend revoked this exact lease.
  world.leaseId = (await card(page).getAttribute("data-lease-id")) ?? undefined;
});

Given("credentials last {int} seconds", async ({ page }, seconds: number) => {
  const res = await page.request.get(`/__mock/ttl?seconds=${seconds}`);
  expect(res.status()).toBe(204);
});

Then("a credential card shows a generated user name", async ({ page }) => {
  await expect(page.getByTestId("lease:username").first()).toHaveText(/^v_userpass_alice_readonly_\w+/);
});

Then("the card shows a time left of at most {int}:{int}", async ({ page }, m: number, s: number) => {
  const text = (await page.getByTestId("lease:time").first().textContent()) ?? "";
  const match = /^(\d+):(\d\d)$/.exec(text);
  expect(match, `time left "${text}" should look like m:ss`).not.toBeNull();
  expect(Number(match![1]) * 60 + Number(match![2])).toBeLessThanOrEqual(m * 60 + s);
});

Then("I see the message {string}", async ({ page }, message: string) => {
  await expect(page.getByTestId("app:notice")).toHaveText(message);
});

Then("no credential card is shown", async ({ page }) => {
  await expect(page.getByTestId("lease:card")).toHaveCount(0);
});

When("I revoke the credential", async ({ page }) => {
  await page.getByTestId("lease:revoke").first().click();
});

Then("the backend has revoked that lease", async ({ page, world }) => {
  expect(world.leaseId, "a lease id must have been remembered").toBeTruthy();
  await expect
    .poll(
      async () => {
        const res = await page.request.get("/__mock/state");
        return ((await res.json()) as { revoked: string[] }).revoked;
      },
      { timeout: 5000 },
    )
    .toContain(world.leaseId);
});

Then("the card shows {string} within {int} seconds", async ({ page }, text: string, seconds: number) => {
  await expect(page.getByTestId("lease:time").first()).toHaveText(text, { timeout: seconds * 1000 });
});

// Typed mount and role, for when the server will not list them.
// Selectors: roles:mount-<mount> (group), roles:manual, roles:manual-mount,
// roles:manual-role, roles:manual-submit, roles:manual-error, roles:denied.
Then("the roles of the mount {string} cannot be listed", async ({ page }, mount: string) => {
  await expect(page.getByTestId(`roles:mount-${mount}`).getByTestId("roles:denied")).toBeVisible();
});

When("I type the role {string} for the mount {string}", async ({ page }, role: string, mount: string) => {
  const group = page.getByTestId(`roles:mount-${mount}`);
  await group.getByTestId("roles:manual-role").fill(role);
  await group.getByTestId("roles:manual-submit").click();
});

Then("the page asks for the mount and role to be typed", async ({ page }) => {
  await expect(page.getByTestId("roles:manual").getByTestId("roles:denied")).toBeVisible();
});

When("I type the mount {string} and the role {string}", async ({ page }, mount: string, role: string) => {
  const form = page.getByTestId("roles:manual");
  await form.getByTestId("roles:manual-mount").fill(mount);
  await form.getByTestId("roles:manual-role").fill(role);
  await form.getByTestId("roles:manual-submit").click();
});

Then("the form shows {string}", async ({ page }, message: string) => {
  await expect(page.getByTestId("roles:manual-error").first()).toHaveText(message);
});

Then("a credential card shows the role {string}", async ({ page }, role: string) => {
  await expect(page.getByTestId("lease:card").first()).toHaveAttribute("data-role", role);
});
