import { expect, test, type Browser, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { AUTH_DIR, E2E_USERS } from "./global-setup";

// Login, forced password change, roles and user management. The accounts
// come from global-setup; temporary users are deleted again.

const passwords = (): Record<string, string> => JSON.parse(readFileSync(`${AUTH_DIR}/passwords.json`, "utf8"));

async function anonymous(browser: Browser): Promise<Page> {
  const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  return ctx.newPage();
}

async function login(page: Page, user: string, pw: string) {
  await page.getByLabel("User name").fill(user);
  await page.getByLabel("Password", { exact: true }).fill(pw);
  await page.getByRole("button", { name: "Log in" }).click();
}

test("without a session the login page is shown; wrong passwords are refused", async ({ browser }) => {
  const page = await anonymous(browser);
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Log in" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Settings" })).toHaveCount(0);
  await login(page, E2E_USERS.viewer, "definitely-wrong-password");
  await expect(page.getByRole("alert")).toContainText("wrong user name or password");
  await login(page, E2E_USERS.viewer, passwords().viewer);
  await expect(page.getByTestId("current-user")).toContainText(E2E_USERS.viewer);
  await expect(page.getByTestId("current-user")).toContainText("Viewer");
  // log out returns to the login page
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("heading", { name: "Log in" })).toBeVisible();
  await page.context().close();
});

test("a new user has to change the one-time password at the first login", async ({ browser, page }) => {
  const name = `symoi-e2e-tmp-${Date.now()}`;
  const created = await page.request.post("/api/users", { data: { username: name, role: "operator" }, headers: { "X-Symoi": "1" } });
  expect(created.status()).toBe(201);
  const { user, password } = await created.json();
  try {
    const p = await anonymous(browser);
    await p.goto("/");
    await login(p, name, password);
    await expect(p.getByRole("heading", { name: "Choose a new password" })).toBeVisible();
    await p.getByLabel("Current password").fill(password);
    await p.getByLabel("New password", { exact: true }).fill("short");
    await p.getByLabel("Repeat the new password").fill("short");
    await expect(p.getByRole("alert")).toContainText("12 characters");
    const pw = `new-${password}-pw`;
    await p.getByLabel("New password", { exact: true }).fill(pw);
    await p.getByLabel("Repeat the new password").fill(pw);
    await p.getByRole("button", { name: "Change password" }).click();
    // argon2 (verify + hash) under parallel test load can exceed the default 5 s
    await expect(p.getByTestId("current-user")).toContainText(name, { timeout: 20_000 });
    await expect(p.getByTestId("current-user")).toContainText("Operator");
    // operators see the network analysis
    await expect(p.getByRole("link", { name: "Network Analysis" })).toBeVisible();
    await p.context().close();
  } finally {
    await page.request.delete(`/api/users/${user.id}`, { headers: { "X-Symoi": "1" } });
  }
});

test.describe("viewer", () => {
  test.use({ storageState: `${AUTH_DIR}/viewer.json` });

  test("sees status and devices but no run, edit or admin controls", async ({ page }) => {
    const servers = await (await page.request.get("/api/servers")).json();
    await page.goto("/servers");
    await expect(page.getByRole("heading", { name: "Devices", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Add device" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Network Analysis" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Discover" })).toHaveCount(0);
    // the topology graph is for viewers too (data or the empty state)
    await page.getByRole("link", { name: "Topology" }).click();
    await expect(page.getByRole("heading", { name: "Topology", exact: true })).toBeVisible();
    await expect(page.locator("svg[role=img]").or(page.getByText("No LLDP data yet"))).toBeVisible();
    // ... but the crawl is not (API refuses)
    const res = await page.request.post("/api/topology/discover", { data: { seeds: [1] }, headers: { "X-Symoi": "1" } });
    expect(res.status()).toBe(403);
    // the MAC trace is for viewers too
    await page.getByRole("link", { name: "MAC trace" }).click();
    await expect(page.getByRole("heading", { name: "MAC trace" })).toBeVisible();
    await page.getByLabel("MAC or IP address").fill("02:ff:ff:ff:ff:01");
    await page.getByRole("button", { name: "Trace" }).click();
    await expect(page.getByTestId("mac-location")).toContainText("Never seen by any device.");
    await page.goto("/servers");
    if (servers.length) {
      await page.goto(`/servers/${servers[0].id}`);
      await expect(page.getByRole("heading", { name: servers[0].name })).toBeVisible();
      await expect(page.getByRole("button", { name: /Run tasks/ })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Edit" })).toHaveCount(0);
      await expect(page.getByRole("link", { name: "Console" })).toHaveCount(0);
      await page.goto(`/console/${servers[0].id}`);
      await expect(page.getByText("The console needs the operator role")).toBeVisible();
    }
    await page.goto("/settings");
    await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
    await expect(page.getByText("Only admins change the settings.")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Users" })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "SSH keys" })).toHaveCount(0);
    // the API refuses as well
    const r = await page.request.post("/api/tasks/1/run", { data: {}, headers: { "X-Symoi": "1" } });
    expect(r.status()).toBe(403);
  });
});

test("admins manage users in the settings", async ({ page }) => {
  const name = `symoi-e2e-ui-${Date.now()}`;
  await page.goto("/settings");
  const section = page.locator("section", { has: page.getByRole("heading", { name: "Users" }) });
  await expect(section.getByRole("cell", { name: E2E_USERS.admin })).toBeVisible();
  await section.getByRole("button", { name: "Add user" }).click();
  await page.getByLabel("User name").fill(name);
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByTestId("one-time-password")).toHaveText(/^[A-Za-z0-9]{4}(-[A-Za-z0-9]{4}){3}$/);
  await page.getByRole("button", { name: "Done" }).click();
  const row = section.getByRole("row", { name: new RegExp(name) });
  await expect(row).toContainText("must change password");
  await row.getByTitle("Delete").click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete", exact: true }).click();
  await expect(section.getByRole("row", { name: new RegExp(name) })).toHaveCount(0);
  // the audit log shows it
  const audit = page.locator("section", { has: page.getByRole("heading", { name: "Audit log" }) });
  await audit.getByRole("button", { name: "Refresh" }).click();
  await expect(audit.getByText(name).first()).toBeVisible();
});
