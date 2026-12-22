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
    step = "provider";
    await page.goto(cfg.commerce + "/products");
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
