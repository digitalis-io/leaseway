// Kubernetes credentials. Selectors come from src/app.ts:
//   roles:mount-<mount>, roles:namespace-<mount>-<role>,
//   roles:get-credentials-<mount>-<role>, lease:card, lease:namespace,
//   lease:target, lease:target-cluster, lease:target-tls, lease:client-source.
import { expect } from "@playwright/test";
import { createBdd } from "playwright-bdd";
import { test } from "../support/fixtures";

const { Given, When, Then } = createBdd(test);

const getToken = async (page: import("@playwright/test").Page, role: string, namespace: string) => {
  await page.getByTestId(`roles:namespace-kubernetes-${role}`).fill(namespace);
  await page.getByTestId(`roles:get-credentials-kubernetes-${role}`).click();
};

Then("the mount {string} is shown as Kubernetes", async ({ page }, mount: string) => {
  await expect(page.getByTestId(`roles:mount-${mount}`).locator("h3")).toContainText("Kubernetes");
});

Then("the role {string} on the mount {string} asks for a namespace", async ({ page }, role: string, mount: string) => {
  await expect(page.getByTestId(`roles:namespace-${mount}-${role}`)).toBeVisible();
});

When("I get a Kubernetes token for the role {string} in the namespace {string}", async ({ page }, role: string, namespace: string) => {
  await getToken(page, role, namespace);
});

Given("I have a Kubernetes token for the role {string} in the namespace {string}", async ({ page, world }, role: string, namespace: string) => {
  await getToken(page, role, namespace);
  const card = page.getByTestId("lease:card").first();
  await expect(card).toBeVisible();
  world.leaseId = (await card.getAttribute("data-lease-id")) ?? undefined;
});

Then("the credential card shows the namespace {string}", async ({ page }, namespace: string) => {
  await expect(page.getByTestId("lease:namespace").first()).toHaveText(` · ${namespace}`);
});

Then("the credential shows that its API server is not known", async ({ page }) => {
  await expect(page.getByTestId("lease:target").first()).toHaveText("API server address not known");
});

Then("the cluster list does not offer {string}", async ({ page }, name: string) => {
  await expect(page.getByTestId("lease:target-cluster").first().locator(`option[value="${name}"]`)).toHaveCount(0);
});

Then("the address form offers no TLS or client certificate choice", async ({ page }) => {
  await page.getByTestId("lease:target-cluster").first().selectOption({ label: "Other address…" });
  await expect(page.getByTestId("lease:target-tls").first()).toBeHidden();
  await expect(page.getByTestId("lease:client-source")).toHaveCount(0);
});
