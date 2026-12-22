const { chromium } = require("playwright-core");
const fs = require("node:fs");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
let step = "launch";
async function main() {
  const cfg = JSON.parse(fs.readFileSync(0, "utf8"));
  const cert = new crypto.X509Certificate(cfg.cert);
  const pin = crypto
    .createHash("sha256")
    .update(cert.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64");
  const browser = await chromium.launch({
    executablePath: process.argv[2],
    headless: true,
    args: ["--ignore-certificate-errors-spki-list=" + pin],
  });
  try {
    const page = await browser.newPage({ locale: "zh-CN" });
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on("pageerror", () => errors.push("js"));
    const login = async (key, label) => {
      await page.locator("#credential").fill(key);
      await page.getByRole("button", { name: label }).click();
      await page.locator("#logout").waitFor({ state: "visible" });
      assert.equal(await page.locator("#credential").inputValue(), "");
    };
    const capture = async (file) => {
      assert(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth + 1,
        ),
      );
      if (process.argv[3])
        await page.screenshot({
          path: require("node:path").join(process.argv[3], file + ".png"),
          fullPage: true,
        });
    };
    await page.goto(cfg.commerce + "/products");
    if (cfg.pool) {
      step = "pool cost center";
      await login(cfg.accountant, "进入工作区");
      await page.getByText("共享通知池 · messages").waitFor();
      if (cfg.elastic) {
        await page.getByText(/已分配投递池 2 \/ 2/).waitFor();
        await page.getByText(/投递池 2 · 1 个预留席位/).waitFor();
      }
      if (cfg.predictive) {
        await page.getByText(/已分配投递池 1 \/ 2/).waitFor();
        await page.getByText(/预测预热 · 提前 2\.4 秒/).waitFor();
        await page.getByText(/投递池 1 · 2 个预留席位/).waitFor();
      }
      if (cfg.commitment)
        await page.getByText(/整池容量保底 ¥1.55.*最低消费 ¥0.75/).waitFor();
      await page.getByLabel("核算编号").fill(cfg.id);
      await page.getByRole("button", { name: "查询核算单" }).click();
      await page.getByText("按订阅分摊").waitFor();
      if (cfg.commitment) {
        await page.getByText("计划窗口报价", { exact: true }).waitFor();
        await page.getByText("本期结算收入", { exact: true }).waitFor();
      }
      if (cfg.regional) {
        await page.getByText("目标站预热", { exact: true }).waitFor();
        await page.getByText("迁移运行", { exact: true }).waitFor();
        await page.getByText("站间传输", { exact: true }).waitFor();
        await page.getByText(/目标站 .*发出 .* 字节 · 收到 /).waitFor();
      }
      await capture("notification-pool");
      await page.locator("#logout").click();
      step = "scoped statements";
      await login(cfg.finance, "进入工作区");
      await page.setViewportSize({ width: 390, height: 844 });
      await page.getByLabel("核算编号").fill(cfg.id);
      await page.getByRole("button", { name: "查询分账单" }).click();
      await page.getByText(/本期成本/).waitFor();
      await page.getByText(/预留 .+ 条\/分钟/).waitFor();
      await page.getByText(/目标 30%/).waitFor();
      if (cfg.commitment) {
        await page.getByText(/容量保底 .*最低消费/).waitFor();
        await page.getByText(/容量补差 .*最低消费补差/).waitFor();
      }
      assert(
        !/tenancy|rabbitmq|redis|共享通知池|整池容量保底|预测预热|投递池/i.test(
          await page.locator("#results").textContent(),
        ),
      );
      if (cfg.regional) {
        await page.getByText(/预热分摊 .*迁移运行 .*站间传输/).waitFor();
        assert(
          !/目标站|发出 .*字节/.test(
            await page.locator("#results").textContent(),
          ),
        );
      }
      await capture("notification-share");
      await page.locator("#logout").click();
      assert.equal(await page.locator("#results").textContent(), "");
      assert.equal(errors.length, 0);
      return;
    }
    if (cfg.accountant) {
      step = "cost center";
      await login(cfg.accountant, "进入工作区");
      const id = page.getByLabel("核算编号");
      await id.fill("new-" + cfg.id);
      await page.getByRole("button", { name: "锁定试算报价" }).click();
      await page.getByText(/等待采集端/).waitFor();
      step = "receipt";
      await id.fill(cfg.id);
      await page.getByRole("button", { name: "查询核算单" }).click();
      await page.getByText("闲置容量", { exact: true }).waitFor();
      const values = await page.locator(".amount").allTextContents();
      assert.equal(values[0], cfg.price);
      assert.equal(values[2], cfg.total);
      assert(
        (await page.locator("select option:checked").textContent()).includes(
          cfg.id,
        ),
      );
      await capture("cost-" + cfg.id);
      await page.setViewportSize({ width: 390, height: 844 });
      await capture("cost-" + cfg.id + "-mobile");
      await page.locator("#logout").click();
      assert.equal(await page.locator("#results").textContent(), "");
      await login(cfg.buyer, "进入工作区");
      assert.equal(await page.getByLabel("核算编号").count(), 0);
      assert.equal(errors.length, 0);
      return;
    }
    step = "provider";
    await login(cfg.developer, "进入工作区");
    assert.equal(await page.getByRole("button", { name: "停售" }).count(), 2);
    await capture("provider");
    await page.locator("#logout").click();
    step = "subscriber";
    await login(cfg.buyer, "进入工作区");
    assert(
      !/rabbitmq|redis|matrix-notification/i.test(
        await page.locator("#results").textContent(),
      ),
    );
    await page.setViewportSize({ width: 390, height: 844 });
    await capture("subscriber");
    await page.getByRole("button", { name: "退订" }).click();
    await page.getByRole("button", { name: "取消", exact: true }).click();
    assert.equal(await page.locator("dialog").isVisible(), false);
    step = "inbox";
    await page.goto(cfg.router + "/inbox");
    await login(cfg.subscription, "进入消息中心");
    await page.getByText("已投递", { exact: true }).first().waitFor();
    await capture("inbox");
    await page.locator("#logout").click();
    assert.equal(await page.locator("article").count(), 0);
    assert.equal(errors.length, 0);
  } finally {
    await browser.close();
  }
}
main().catch(() => {
  console.error(step);
  process.exitCode = 1;
});
