import { expect, test } from "@playwright/test";

// Switches: add one in the device dialog, test the SNMP connection, poll it
// and read the SNMP tab. The "switch" is the SNMP agent of the disposable test
// target (`make target`, SYMO_TEST_SNMP=127.0.0.1:1161, community symoi-test);
// the device is created disabled and deleted afterwards.

const snmp = process.env.SYMO_TEST_SNMP;
const H = { "X-Symoi": "1" };

test("admins add a switch with SNMP and see its ports", async ({ page }) => {
  test.setTimeout(180_000); // the SNMP run may wait for a free executor slot
  test.skip(!snmp, "SYMO_TEST_SNMP not set");
  const [host, port] = snmp!.split(":");
  const name = `symoi-e2e-switch-${Date.now()}`;
  let id: number | undefined;
  try {
    await page.goto("/servers");
    await expect(page.getByRole("heading", { name: "Devices", exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Add device" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Switch (SSH / SNMP)").click();
    await expect(dialog.getByLabel("User", { exact: true })).toHaveCount(0); // a new switch starts with SNMP only
    // neither SSH nor SNMP is refused
    await dialog.getByText("Poll over SNMP").click();
    await dialog.getByLabel("Name", { exact: true }).fill(name);
    await dialog.getByLabel("Hostname / IP").fill(host);
    await dialog.getByRole("button", { name: "Add device" }).click();
    await expect(dialog.getByText("A switch needs SSH access, SNMP access or both")).toBeVisible();
    await dialog.getByText("Poll over SNMP").click();
    await dialog.getByLabel("Name", { exact: true }).fill(name);
    await dialog.getByLabel("Hostname / IP").fill(host);
    await dialog.getByLabel("Platform").selectOption("fs_fsos");
    await dialog.getByLabel("SNMP port").fill(port);
    await dialog.getByText("Use the global default community").click();
    // own community required now
    await dialog.getByText("Enabled", { exact: true }).click();
    await dialog.getByRole("button", { name: "Add device" }).click();
    await expect(dialog.getByText("Enter a community string or use the global default")).toBeVisible();
    await dialog.getByLabel("Community", { exact: true }).fill("with space");
    await dialog.getByRole("button", { name: "Add device" }).click();
    await expect(dialog.getByText(/Community: 1–64 printable characters/)).toBeVisible();
    await dialog.getByLabel("Community", { exact: true }).fill("symoi-test");
    await dialog.getByRole("button", { name: "Add device" }).click();
    await expect(dialog).toHaveCount(0);

    const list = await (await page.request.get("/api/servers")).json();
    const sw = list.find((s: { name: string }) => s.name === name);
    id = sw.id;
    expect(sw).toMatchObject({ device_type: "switch", platform: "fs_fsos", enabled: false, capabilities: ["switch", "snmp"] });
    expect(sw.snmp).toMatchObject({ version: "2c", port: Number(port), community_set: true });
    expect(JSON.stringify(list)).not.toContain("symoi-test");

    // list: type column, filter
    const row = page.getByRole("row", { name: new RegExp(`^${name}`) });
    await expect(row).toContainText("switch");
    await expect(row).toContainText("SNMP v2c");
    await page.getByLabel("Device type").selectOption("server");
    await expect(row).toHaveCount(0);
    await page.getByLabel("Device type").selectOption("switch");
    await expect(row).toBeVisible();

    // connection test over SNMP
    await row.getByTitle("Test connection").click();
    await expect(page.getByText(`${name}: connection OK`)).toBeVisible({ timeout: 45_000 });

    // poll it: only the SNMP tasks apply (snmp, mac_table)
    const queued = await (await page.request.post(`/api/servers/${id}/run`, { headers: H, data: {} })).json();
    expect(queued.queued).toBe(2);
    await expect
      .poll(async () => (await (await page.request.get(`/api/servers/${id}/status`)).json()).latest.snmp?.data?.available, { timeout: 120_000 })
      .toBe(true);
    await page.goto(`/servers/${id}`);
    await expect(page.getByText(`Switch · ${host} · SNMP v2c`)).toBeVisible();
    await expect(page.getByRole("link", { name: "Console" })).toHaveCount(0);
    await expect(page.getByRole("tab", { name: "Overview" })).toHaveCount(0);
    await expect(page.getByRole("tab", { name: "Topology" })).toHaveCount(0); // LLDP tab needs SSH access
    await expect(page.getByText("test-switch")).toBeVisible(); // sysName, the SNMP tab opens first
    await expect(page.getByText("Lab rack 1")).toBeVisible();
    await expect(page.getByRole("cell", { name: "lo", exact: true })).toBeVisible();

    // MAC table (fake forwarding table of the test agent, testenv/fake-bridge.py) and MAC trace
    await expect
      .poll(async () => (await (await page.request.get(`/api/servers/${id}/status`)).json()).latest.mac_table?.data?.available, { timeout: 120_000 })
      .toBe(true);
    await page.reload();
    await page.getByRole("tab", { name: "MAC table" }).click();
    await expect(page.getByText("Q-BRIDGE-MIB (per VLAN)")).toBeVisible();
    const macRow = page.getByRole("row", { name: /02:00:00:00:00:03/ });
    await expect(macRow).toContainText("port 2");
    await expect(macRow).toContainText("20");
    await expect(page.getByRole("row", { name: /02:00:00:00:00:02/ })).toContainText("2 MACs"); // two MACs on bridge port 2
    await page.getByLabel("Search MAC table").fill("02-00-00-00-00-01");
    await expect(page.getByRole("row", { name: /02:00:00:00:00/ })).toHaveCount(1);
    await page.getByRole("link", { name: "02:00:00:00:00:01" }).click();
    await expect(page).toHaveURL(/\/mac-trace\?q=02%3A00%3A00%3A00%3A00%3A01/);
    await expect(page.getByTestId("mac-location")).toContainText(`Now on ${name} port lo · VLAN 10`);
    await expect(page.getByText("access port")).toBeVisible();
    // search form: invalid input, then a part of a MAC
    await page.getByLabel("MAC or IP address").fill("zz");
    await page.getByRole("button", { name: "Trace" }).click();
    await expect(page.getByText("Not a MAC address or IPv4 address")).toBeVisible();
    await page.getByLabel("MAC or IP address").fill("0200.0000.00");
    await page.getByRole("button", { name: "Trace" }).click();
    await expect(page.getByTestId("traced-mac")).toHaveCount(3);
  } finally {
    if (id) await page.request.delete(`/api/servers/${id}`, { headers: H });
  }
});

test("admins set the global default SNMP community", async ({ page }) => {
  const before = await (await page.request.get("/api/settings/snmp")).json();
  test.skip(before.community_set, "a default community is configured – not touched");
  await page.goto("/settings");
  const section = page.locator("section", { has: page.getByRole("heading", { name: "SNMP" }) });
  await section.getByLabel("Default community").fill("bad value");
  await expect(section.getByRole("button", { name: "Save" })).toBeDisabled();
  await section.getByLabel("Default community").fill("e2e-default-ro");
  await section.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Default community saved")).toBeVisible();
  await expect(section.getByLabel("Default community")).toHaveAttribute("placeholder", "•••••••• (set)");
  expect(await (await page.request.get("/api/settings/snmp")).text()).not.toContain("e2e-default-ro");
  await section.getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("Default community removed")).toBeVisible();
  expect((await (await page.request.get("/api/settings/snmp")).json()).community_set).toBe(false);
});

// A switch with SSH and SNMP: the "switch" is the disposable test target,
// reached over SSH (SYMO_TEST_TARGET) and SNMP (SYMO_TEST_SNMP).
test("a switch can use SSH and SNMP together", async ({ page }) => {
  test.setTimeout(180_000);
  const target = process.env.SYMO_TEST_TARGET;
  test.skip(!snmp || !target, "SYMO_TEST_SNMP / SYMO_TEST_TARGET not set");
  const [host, port] = snmp!.split(":");
  const [, sshPort, user, password] = target!.split(":");
  const name = `symoi-e2e-switch-ssh-${Date.now()}`;
  let id: number | undefined;
  try {
    await page.goto("/servers");
    await page.getByRole("button", { name: "Add device" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Switch (SSH / SNMP)").click();
    await dialog.getByLabel("Name", { exact: true }).fill(name);
    await dialog.getByLabel("Hostname / IP").fill(host);
    await dialog.getByText("Log in over SSH").click();
    await expect(dialog.getByLabel("User", { exact: true })).toHaveValue("admin");
    await expect(dialog.getByText("Use sudo (become)")).toHaveCount(0);
    await dialog.getByLabel("SSH port").fill(sshPort);
    await dialog.getByLabel("User", { exact: true }).fill(user);
    await dialog.getByText("Password", { exact: true }).click();
    await dialog.getByLabel(/^Password/).fill(password);
    await dialog.getByLabel("SNMP port").fill(port);
    await dialog.getByText("Use the global default community").click();
    await dialog.getByLabel("Community", { exact: true }).fill("symoi-test");
    await dialog.getByText("Enabled", { exact: true }).click();
    await dialog.getByRole("button", { name: "Add device" }).click();
    await expect(dialog).toHaveCount(0);

    const sw = (await (await page.request.get("/api/servers")).json()).find((s: { name: string }) => s.name === name);
    id = sw.id;
    expect(sw).toMatchObject({ device_type: "switch", username: user, port: Number(sshPort), capabilities: ["switch", "snmp", "ssh"] });

    const row = page.getByRole("row", { name: new RegExp(`^${name}`) });
    await expect(row).toContainText(`${user}@${host}`);
    // the test checks both accesses
    const t = await (await page.request.post(`/api/servers/${id}/test`, { headers: H, data: {} })).json();
    expect(t.success, t.message).toBe(true);
    expect(t.message).toMatch(/^SSH: SSH login successful · SNMP v2c OK/);

    await page.goto(`/servers/${id}`);
    await expect(page.getByText(`Switch · ${user}@${host} · SSH · SNMP v2c`)).toBeVisible();
    await expect(page.getByRole("link", { name: "Console" })).toBeVisible();
    const info = await (await page.request.get(`/api/console/${id}`)).json();
    expect(info).toMatchObject({ switch: true, target: `${user}@${host}:${sshPort}` });

    // hardware over the CLI: the test target is Linux, not CNOS → "not supported" in the Hardware tab
    const tasks = await (await page.request.get("/api/tasks")).json();
    const netInfo = tasks.find((t: { kind: string }) => t.kind === "net_info");
    const run = await page.request.post(`/api/tasks/${netInfo.id}/run`, { headers: H, data: { server_id: id } });
    expect(run.ok(), await run.text()).toBe(true);
    await expect
      .poll(async () => (await (await page.request.get(`/api/servers/${id}/status`)).json()).latest.net_info?.data?.available, { timeout: 90_000 })
      .toBe(false);
    await page.reload();
    await page.getByRole("tab", { name: "Hardware" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "platform not supported for the CLI yet" })).toBeVisible();
    await expect(page.getByRole("listitem").filter({ hasText: "No switch hardware data" })).toBeVisible(); // status issue
  } finally {
    if (id) await page.request.delete(`/api/servers/${id}`, { headers: H });
  }
});
