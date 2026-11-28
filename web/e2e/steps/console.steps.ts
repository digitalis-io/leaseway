// Selectors come from src/app.ts:
//   lease:open, console:pane, console:tab, console:close, console:expiry-banner.
// The terminal renders into the pane with xterm's DOM renderer, so its text is
// readable through the pane.
import { expect } from "@playwright/test";
import { createBdd } from "playwright-bdd";
import { test } from "../support/fixtures";

const { Given, When, Then } = createBdd(test);

When("I open a console", async ({ page }) => {
  await page.getByTestId("lease:open").first().click();
});

Then("the console prompt appears", async ({ page }) => {
  await expect(page.getByTestId("console:pane")).toContainText("cqlai>");
});

Given("I have a console open", async ({ page }) => {
  await page.getByTestId("lease:open").first().click();
  await expect(page.getByTestId("console:pane")).toContainText("cqlai>");
});

When("I type the command {string}", async ({ page }, command: string) => {
  await page.getByTestId("console:pane").click();
  await page.keyboard.type(command);
  await page.keyboard.press("Enter");
});

Then("the console shows {string}", async ({ page }, text: string) => {
  await expect(page.getByTestId("console:pane")).toContainText(text);
});

When("I close the console", async ({ page }) => {
  await page.getByTestId("console:close").click();
});

Then("the console tab is marked as ended", async ({ page }) => {
  await expect(page.getByTestId("console:tab")).toHaveClass(/ended/);
});

Then("opening another console is not possible", async ({ page }) => {
  await expect(page.getByTestId("lease:open").first()).toBeDisabled();
});

Then("the expiry banner says the credentials expire soon", async ({ page }) => {
  await expect(page.getByTestId("console:expiry-banner")).toContainText("expire in");
});

// Database address form. Selectors from src/app.ts: lease:target (text),
// lease:target-edit, lease:target-host, lease:target-port, lease:target-submit,
// lease:target-error.
Then("the credential shows the address {string}", async ({ page }, address: string) => {
  await expect(page.getByTestId("lease:target").first()).toContainText(address);
});

Then("the credential shows that its database address is not known", async ({ page }) => {
  await expect(page.getByTestId("lease:target").first()).toHaveText("Database address not known");
});

Then("the page asks for the database address", async ({ page }) => {
  await expect(page.getByTestId("lease:target-submit").first()).toBeVisible();
});

When("I choose to change the database address", async ({ page }) => {
  await page.getByTestId("lease:target-edit").first().click();
});

// With a cluster list the form starts on "Choose a cluster"; typing an address means "Other address".
async function chooseOther(page: import("@playwright/test").Page) {
  const select = page.getByTestId("lease:target-cluster").first();
  if (await select.isVisible()) await select.selectOption({ label: "Other address…" });
}

When("I enter the database address {string} port {string}", async ({ page }, host: string, port: string) => {
  await chooseOther(page);
  await page.getByTestId("lease:target-host").first().fill(host);
  await page.getByTestId("lease:target-port").first().fill(port);
  await page.getByTestId("lease:target-submit").first().click();
});

Then("the address form shows {string}", async ({ page }, message: string) => {
  await expect(page.getByTestId("lease:target-error").first()).toHaveText(message);
});

Then("no console is open", async ({ page }) => {
  await expect(page.getByTestId("console:tab")).toHaveCount(0);
});

Then("the skip certificate check option is disabled", async ({ page }) => {
  await chooseOther(page);
  await expect(page.getByTestId("lease:target-skip-verify").first()).toBeDisabled();
});

Then("the skip certificate check option is enabled", async ({ page }) => {
  await expect(page.getByTestId("lease:target-skip-verify").first()).toBeEnabled();
});

When("I tick {string} in the address form", async ({ page }, label: string) => {
  await chooseOther(page);
  const id = label === "Use TLS" ? "lease:target-tls" : "lease:target-skip-verify";
  await page.getByTestId(id).first().check();
});

// Counts by visible name so the check mirrors what a person sees.
Then("the page shows one button labelled {string}", async ({ page }, name: string) => {
  await expect(page.getByRole("button", { name, exact: true })).toHaveCount(1);
});

// Kind of database. Selectors: lease:target-engine, lease:target-database, lease:engine.
When("I choose the kind of database {string}", async ({ page }, label: string) => {
  await chooseOther(page);
  await page.getByTestId("lease:target-engine").first().selectOption({ label });
});

Then("the address form asks for a database name", async ({ page }) => {
  await expect(page.getByTestId("lease:target-database").first()).toBeVisible();
});

Then("the address form does not ask for a database name", async ({ page }) => {
  await expect(page.getByTestId("lease:target-database").first()).toBeHidden();
});

Then("the port in the address form is {string}", async ({ page }, port: string) => {
  await expect(page.getByTestId("lease:target-port").first()).toHaveValue(port);
});

When("I enter the database address {string} with the database {string}", async ({ page }, host: string, db: string) => {
  await chooseOther(page);
  await page.getByTestId("lease:target-host").first().fill(host);
  await page.getByTestId("lease:target-database").first().fill(db);
  await page.getByTestId("lease:target-submit").first().click();
});

Then("the PostgreSQL console prompt appears", async ({ page }) => {
  await expect(page.getByTestId("console:pane")).toContainText("postgres=>");
});

Then("the credential is shown as {string}", async ({ page }, label: string) => {
  await expect(page.getByTestId("lease:engine").first()).toHaveText(label);
});

// Cluster picker. Selectors: lease:target-cluster.
When("I choose the cluster {string}", async ({ page }, name: string) => {
  // "Other address…" is chosen by its label; clusters by their name.
  const select = page.getByTestId("lease:target-cluster").first();
  await (name.endsWith("…") ? select.selectOption({ label: name }) : select.selectOption({ value: name }));
});

When("I connect without choosing anything", async ({ page }) => {
  await page.getByTestId("lease:target-submit").first().click();
});

Then("the cluster list offers {string}", async ({ page }, names: string) => {
  const select = page.getByTestId("lease:target-cluster").first();
  for (const name of names.split(",").map((x) => x.trim())) {
    await expect(select.locator(`option[value="${name}"]`)).toHaveCount(1);
  }
});

When("I connect to the chosen cluster", async ({ page }) => {
  await page.getByTestId("lease:target-submit").first().click();
});

// Client certificates. Selectors: lease:client-source, lease:client-kv-path,
// lease:client-pki-role, lease:client-cert-file, lease:client-key-file,
// lease:client-ca-file, lease:client-upload, lease:client. The upload fields
// appear twice in the form (typed address and cluster), so pick the one on show.

const shown = (page: import("@playwright/test").Page, id: string) => page.locator(`[data-testid="${id}"]:visible`).first();
// Stand-in PEM text built in memory. The mock only checks that it looks like PEM;
// nothing resembling key material is kept in a file.
const pem = (label: string) => ["-----BEGIN " + label + "-----", "ZmFrZQ==", "-----END " + label + "-----", ""].join("\n");
const upload = (name: string) => ({
  name,
  mimeType: "text/plain",
  buffer: Buffer.from(pem(name.endsWith(".key") ? "PRIVATE KEY" : "CERTIFICATE")),
});

Then("the client certificate choice is disabled", async ({ page }) => {
  await expect(page.getByTestId("lease:client-source").first()).toBeDisabled();
});

Then("the client certificate choice is enabled", async ({ page }) => {
  await expect(page.getByTestId("lease:client-source").first()).toBeEnabled();
});

When("I choose the client certificate source {string}", async ({ page }, label: string) => {
  await page.getByTestId("lease:client-source").first().selectOption({ label });
});

When("I enter the secret path {string}", async ({ page }, p: string) => {
  await page.getByTestId("lease:client-kv-path").first().fill(p);
});

When("I enter the certificate role {string}", async ({ page }, role: string) => {
  await page.getByTestId("lease:client-pki-role").first().fill(role);
});

When("I choose the certificate files {string} and {string}", async ({ page }, cert: string, key: string) => {
  await shown(page, "lease:client-cert-file").setInputFiles(upload(cert));
  await shown(page, "lease:client-key-file").setInputFiles(upload(key));
});

Then("the credential shows the client certificate {string}", async ({ page }, how: string) => {
  await expect(page.getByTestId("lease:client").first()).toHaveText(`Client certificate: ${how}`);
});

Then("the credential shows no client certificate", async ({ page }) => {
  await expect(page.getByTestId("lease:client").first()).toBeHidden();
});

Then("the page asks for a certificate upload", async ({ page }) => {
  await expect(shown(page, "lease:client-upload")).toBeVisible();
});

Then("the page does not ask for a certificate upload", async ({ page }) => {
  await expect(page.locator('[data-testid="lease:client-upload"]:visible')).toHaveCount(0);
});

// The private key must not linger in the page after it has been sent.
Then("no certificate file is left chosen in the form", async ({ page }) => {
  for (const id of ["lease:client-cert-file", "lease:client-key-file", "lease:client-ca-file"]) {
    const inputs = page.getByTestId(id);
    for (let i = 0; i < (await inputs.count()); i++) {
      expect(await inputs.nth(i).evaluate((el: HTMLInputElement) => el.files?.length ?? 0)).toBe(0);
    }
  }
});

Given("I have typed the role {string} for the mount {string}", async ({ page }, role: string, mount: string) => {
  const group = page.getByTestId(`roles:mount-${mount}`);
  await group.getByTestId("roles:manual-role").fill(role);
  await group.getByTestId("roles:manual-submit").click();
  await expect(page.getByTestId("lease:card").first()).toBeVisible();
});
