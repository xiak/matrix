import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const origin = new URL(process.argv[2]);
assert.equal(origin.protocol, "http:");
assert.equal(origin.hostname, "127.0.0.1");
const { chromium } = await import(pathToFileURL(process.env.MATRIX_DIRECTORY_PLAYWRIGHT).href);
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ locale: "zh-CN", viewport: { width: 1366, height: 850 } });
  page.setDefaultTimeout(15000);
  const failures = [];
  page.on("pageerror", () => failures.push("page error"));
  page.on("response", r => {
    if (r.status() >= 400 && r.url().includes("/api/audit/")) failures.push(r.status());
  });
  await page.goto(origin.origin + "/console/audit/");
  await page.locator("#login-name").fill("admin");
  await page.locator("#login-password").fill(process.env.MATRIX_EVENT_TEST_PASSWORD);
  const button = name => page.getByRole("button", { name, exact: true });
  await button("登录控制台").click();
  await button("操作时间线").waitFor();
  const start = performance.now();
  await button("操作时间线").focus();
  await page.keyboard.press("Enter");
  const table = page.getByRole("table", { name: "已确认的事件" });
  if (process.argv[3] === "--t05") {
    const input = page.getByLabel("站点来源名称", { exact: true });
    await input.fill("orders");
    await button("查看站点状态").click();
    await page.getByText("接入已批准", { exact: true }).waitFor();
    await page.getByRole("table", { name: "最近的网关访问记录" }).waitFor();
    await button("核验接收记录").click();
    await page.getByText(/已核验前 \d+ 条接收记录/).waitFor();
    await input.fill("foreign");
    assert.equal(await page.getByText(/已核验前/).count(), 0);
    assert.equal(await page.getByRole("table", { name: "最近的网关访问记录" }).count(), 0);
    assert.deepEqual(failures, []);
    console.log("Verified the APISIX prefix and cleared the previous site after a name change.");
  } else if (process.argv[3] === "--t04") {
    await table.getByText("流水线终态 · CANCELLED", { exact: true }).first().waitFor();
    await page.getByRole("combobox", { name: "事件来源", exact: true }).click();
    await page.getByRole("option", { name: "DevOps", exact: true }).click();
    await page.getByLabel("订阅名称", { exact: true }).fill("broker");
    await button("查看订阅状态").click();
    await page.getByText(/JetStream · 每秒最多 100 次/).waitFor();
    await page.getByText(/回执 [0-9a-f-]{36}/).first().waitFor();
    const receipts = await page.getByText(/回执 [0-9a-f-]{36}/).allTextContents();
    assert.equal(receipts.length, 25);
    await button("创建回放").click();
    await page.getByText(/重建中 · 0\/25/).waitFor();
    await button("重建下一批").click();
    await page.getByText(/重建完成 · 25\/25/).waitFor();
    assert.deepEqual(await page.getByText(/回执 [0-9a-f-]{36}/).allTextContents(), receipts);
    await page.getByLabel("订阅名称", { exact: true }).fill("fast");
    assert.equal(await page.getByText(/回执 [0-9a-f-]{36}/).count(), 0);
    await button("查看订阅状态").click();
    await page.getByText(/PostgreSQL · 每秒最多 100 次/).waitFor();
    for (const receipt of await page.getByText(/回执 [0-9a-f-]{36}/).allTextContents()) assert(!receipts.includes(receipt));
    assert.deepEqual(failures, []);
    console.log("Browser rebuilt a 25-event snapshot with live receipts unchanged and switched to a distinct subscriber.");
  } else {
    await table.getByText("创建已受理", { exact: true }).waitFor();
    await table.getByText("实例已就绪", { exact: true }).waitFor();
    await table.getByText("授权拒绝", { exact: true }).first().waitFor();
    await table.getByText("流水线终态 · CANCELLED", { exact: true }).waitFor();
    await page.evaluate(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))));
    const elapsed = Math.round(performance.now() - start);
    await button("查看订阅状态").click();
    await page.getByText(/回执 [0-9a-f-]{36}/).waitFor();
    assert.equal(await button("投递").count(), 0);
    await page.setViewportSize({ width: 390, height: 844 });
    await button("刷新时间线").click();
    await table.getByText("实例已就绪", { exact: true }).waitFor();
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
    const session = async (name, password) => {
      const p = await browser.newPage({ locale: "zh-CN" });
      p.setDefaultTimeout(15000);
      p.on("pageerror", () => failures.push("page error"));
      p.on("response", r => {
        if (r.status() >= 400 && r.url().includes("/api/audit/")) failures.push(r.status());
      });
      const click = label => p.getByRole("button", { name: label, exact: true }).click();
      await p.goto(origin.origin + "/console/audit/");
      if (name.includes("@")) await p.getByRole("tab", { name: "IAM 子账号", exact: true }).click();
      await p.locator("#login-name").fill(name);
      await p.locator("#login-password").fill(password);
      await click("登录控制台");
      await click("操作时间线");
      await p.getByRole("table", { name: "已确认的事件" }).getByText("实例已就绪", { exact: true }).waitFor();
      assert.equal(await p.getByText("流水线终态 · CANCELLED", { exact: true }).count(), 0);
      await click("查看订阅状态");
      return { p, click };
    };
    const owner = await session(process.argv[3], process.env.MATRIX_EVENT_WEST_PASSWORD);
    await owner.click("登记来源");
    await owner.click("验证来源和目标");
    await owner.click("预览规则");
    await owner.p.getByText("待审批 · 3", { exact: true }).waitFor();
    assert.equal(await owner.p.getByRole("button", { name: "批准此规则" }).count(), 0);
    const reviewer = await session(process.argv[4], process.env.MATRIX_EVENT_REVIEWER_PASSWORD);
    await reviewer.p.getByText("待审批 · 3", { exact: true }).waitFor();
    assert.equal(await reviewer.p.getByRole("button", { name: "撤销订阅" }).count(), 0);
    await reviewer.click("批准此规则");
    await reviewer.p.getByText("已批准 · 4", { exact: true }).waitFor();
    await owner.click("查看订阅状态");
    for (const label of ["启用订阅", "收取新事件", "暂停", "恢复", "撤销订阅", "确认撤销"]) await owner.click(label);
    await owner.p.getByText("已撤销 · 8", { exact: true }).waitFor();
    assert.equal(await owner.p.getByText(/回执 [0-9a-f-]{36}/).count(), 0);
    console.log("West owner and reviewer independently registered, verified, previewed, approved, activated, collected, paused, resumed and revoked without backfill.");
    assert.deepEqual(failures, []);
    console.log("Keyboard timeline, cancellation outcome, revoked delivery receipt and narrow refresh passed. First timeline paint " + elapsed + " ms");
  }
} finally {
  await browser.close();
}
