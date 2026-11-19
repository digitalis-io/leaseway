// Selectors come from src/login.ts and src/app.ts:
//   login-field-username, login-field-password, login:submit, login:error,
//   app:username, app:sign-out, roles:get-credentials-<mount>-<role>.
import { expect } from "@playwright/test";
import { createBdd } from "playwright-bdd";
import { test } from "../support/fixtures";

const { Given, When, Then } = createBdd(test);

const PASSWORDS: Record<string, string> = { alice: "alice-dev-password", nolist: "nolist-password" };

Given("the sign-in page is open", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("login:submit")).toBeVisible();
});

async function signIn(
  page: import("@playwright/test").Page,
  cleanup: Array<() => Promise<void> | void>,
  username: string,
  password: string,
) {
  // Register the sign-out before anything can fail, so a failed run still ends the session.
  cleanup.push(async () => {
    await page.request.post("/api/logout", { headers: { "X-Leaseway-CSRF": "1" } });
  });
  await page.getByTestId("login-field-username").fill(username);
  await page.getByTestId("login-field-password").fill(password);
  await page.getByTestId("login:submit").click();
}

When("I sign in as {string} with password {string}", async ({ page, cleanup }, u: string, p: string) => {
  await signIn(page, cleanup, u, p);
});

When("I try to sign in as {string} with password {string}", async ({ page, cleanup }, u: string, p: string) => {
  await signIn(page, cleanup, u, p);
});

Given("I am signed in as {string}", async ({ page, cleanup }, user: string) => {
  await page.goto("/");
  await signIn(page, cleanup, user, PASSWORDS[user] ?? "");
  await expect(page.getByTestId("app:username")).toHaveText(user);
});

Then("the header shows the user {string}", async ({ page }, user: string) => {
  await expect(page.getByTestId("app:username")).toHaveText(user);
});

Then("the role {string} is listed", async ({ page }, role: string) => {
  await expect(page.getByTestId(`roles:get-credentials-database-${role}`)).toBeVisible();
});

Then("the sign-in page shows {string}", async ({ page }, message: string) => {
  await expect(page.getByTestId("login:error")).toHaveText(message);
});

Then("the sign-in page offers the methods {string}", async ({ page }, ids: string) => {
  for (const id of ids.split(",").map((x) => x.trim())) {
    await expect(page.getByTestId(`login:method-${id}`)).toBeAttached();
  }
});

When("I choose the sign-in method {string}", async ({ page }, id: string) => {
  await page.getByTestId(`login:method-${id}`).check();
});

Then("the sign-in method {string} is selected", async ({ page }, id: string) => {
  await expect(page.getByTestId(`login:method-${id}`)).toBeChecked();
});

Then("the password fields are hidden", async ({ page }) => {
  await expect(page.getByTestId("login-field-password")).toBeHidden();
});

When("I continue with single sign-on", async ({ page, cleanup }) => {
  cleanup.push(async () => {
    await page.request.post("/api/logout", { headers: { "X-Leaseway-CSRF": "1" } });
  });
  await page.getByTestId("login:submit").click();
});

When("I arrive from a failed single sign-on with the reason {string}", async ({ page }, reason: string) => {
  await page.goto(`/?login_error=${encodeURIComponent(reason)}`);
});

Then("I am not signed in", async ({ page }) => {
  await expect(page.getByTestId("login:submit")).toBeVisible();
  await expect(page.getByTestId("app:username")).toHaveCount(0);
});

When("I reload the page", async ({ page }) => {
  await page.reload();
});

When("I sign out", async ({ page }) => {
  await page.getByTestId("app:sign-out").click();
});

Then("reloading the page still shows the sign-in page", async ({ page }) => {
  await page.reload();
  await expect(page.getByTestId("login:submit")).toBeVisible();
});
