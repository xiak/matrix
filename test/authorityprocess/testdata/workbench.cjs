// Optional browser gate for the same short-lived HTTPS service and buyer.
// Do not log request data, DOM contents, screenshots of credentials or errors.
const { chromium } = require("playwright-core");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
let step = "launch";
async function exercise() {
  const input = JSON.parse(fs.readFileSync(0, "utf8"));
  assert.match(input.endpoint, /^https:\/\/127\.0\.0\.1:\d+$/);
  const cert = new crypto.X509Certificate(input.cert);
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
    const page = await browser.newPage({ viewport: { width: 1360, height: 980 }, locale: "zh-CN" });
    const out = process.argv[3];
    const capture = async (selector, file) => {
      if (out) await page.locator(selector).screenshot({ path: path.join(out, file + ".png") });
    };
    page.setDefaultTimeout(9500);
    const errors = [];
    page.on("pageerror", () => errors.push(1));
    await page.route("**/*", (route) =>
      new URL(route.request().url()).origin === input.endpoint ? route.continue() : route.abort(),
    );
    step = "open";
    const response = await page.goto(input.endpoint + "/workbench");
    assert.equal(response.status(), 200);
    assert.ok(response.headers()["content-security-policy"].includes("default-src 'none'"));
    step = "login";
    await page.fill("#credential", input.sa);
    await page.click("#login button");
    await page.waitForSelector("#studio:not([hidden])");
    step = "graph";
    const choice = page.locator("#options section").last();
    const identity = choice.locator("select").first();
    const before = await choice.locator("path.active").getAttribute("d");
    await identity.selectOption("application");
    assert.notEqual(await choice.locator("path.active").getAttribute("d"), before);
    assert.match(await choice.locator("tbody tr:last-child td:first-child").textContent(), /客户应用/);
    await identity.selectOption("enterprise");
    // Issue a separate proposal. The load test already owns "trial" and
    // its buyer may have confirmed a different tier in a shared pool.
    const reference = "retail-browser";
    await page.fill("#quote", reference);
    await page.setViewportSize({ width: 1360, height: 1380 });
    await page.locator("#options").evaluate((node) => node.scrollIntoView({ block: "center" }));
    await capture("#options", "solution-topology");
    await page.setViewportSize({ width: 1360, height: 980 });
    step = "comparison";
    if (input.pool === "elastic") await page.fill("#budget", "60");
    await page.click("#configure button");
    await page.waitForSelector("#results .amount");
    assert.equal(await page.locator("#results .amount").count(), 2);
    if (input.pool) {
      const first = page.locator("#results section").first();
      const suffix = input.pool + (input.calibrated ? "-after" : "-before");
      if (input.pool === "elastic") {
        assert.match(await first.innerText(), /共享池 2/);
        assert.match(await first.innerText(), /自动扩容/);
        await capture("#results", "pool-expand");
      }
      if (input.pool === "both") {
        assert.match(await first.innerText(), /独享 ELK/);
        assert.equal(await first.locator("button").count(), 0);
        if (!input.calibrated) await capture("#results", "pool-full");
      }
      await page.fill("#renew", "trial");
      if (input.pool === "professional") {
        for (const [key, value] of Object.entries({
          eventsPerDay: 16,
          enterprises: 2,
          eventsPerSecond: 4,
          retentionDays: 60,
          concurrentQueries: 2,
        }))
          await page.fill("#requirements input[name=" + key + "]", String(value));
        await page.fill("#budget", "70");
      } else await page.fill("#budget", "60");
      assert.equal(await page.locator("#results section").count(), 0);
      await page.click("#configure button");
      await page.waitForSelector("#results .pool");
      assert.match(await first.innerText(), /同档续订/);
      assert.match(await first.innerText(), input.calibrated ? /已校准/ : /按核准预留/);
      const used = { basic: 8, professional: 16, both: 24, elastic: 24 }[input.pool];
      assert.equal(await first.locator("progress").getAttribute("value"), String(used));
      assert.equal(await first.locator("progress").getAttribute("max"), "24");
      await first.locator(".pool summary").click();
      await capture("#results", "pool-" + suffix);
      await page.setViewportSize({ width: 390, height: 844 });
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth),
        false,
      );
      assert.equal(errors.length, 0);
      return;
    }
    if (input.tiers) {
      const results = page.locator("#results section");
      const recommended = results.first();
      assert.match(await recommended.innerText(), /基础版 · 共享 ELK/);
      assert.match(await recommended.innerText(), /35\.20/);
      assert.match(await recommended.innerText(), /8 \/ 24/);
      assert.match(await results.last().innerText(), /企业版 · 独享 ELK/);
      assert.equal(await results.last().locator("button").count(), 0);
      await capture("#results", "solution-comparison");
      const compute = async () => {
        assert.equal(await results.count(), 0);
        await page.click("#configure button");
        await page.waitForSelector("#results section");
      };
      const set = async (k, v) => page.fill("#requirements input[name=" + k + "]", String(v));
      await page.selectOption("#placement", "dedicated");
      await compute();
      assert.match(await recommended.innerText(), /独享 ELK/);
      assert.equal(await page.locator("#results button").count(), 0);
      await page.selectOption("#placement", "auto");
      await set("enterprises", 2);
      await set("eventsPerDay", 16);
      await set("eventsPerSecond", 4);
      await set("retentionDays", 60);
      await set("concurrentQueries", 2);
      await page.fill("#budget", "70");
      await compute();
      assert.match(await recommended.innerText(), /专业版 · 共享 ELK/);
      assert.match(await recommended.innerText(), /67\.20/);
      await capture("#results", "solution-growth");
      await set("eventsPerDay", 32);
      await set("eventsPerSecond", 8);
      await set("retentionDays", 90);
      await set("concurrentQueries", 4);
      await page.selectOption("#placement", "shared");
      await compute();
      assert.equal(await page.locator("#results .amount").count(), 0);
      await page.selectOption("#placement", "auto");
      await page.fill("#budget", "115");
      await compute();
      assert.match(await recommended.innerText(), /企业版 · 独享 ELK/);
      assert.match(await recommended.innerText(), /112\.20/);
      step = "quote";
      await recommended.locator("button").click();
    } else {
      assert.match(await page.locator("#results").innerText(), /28\.20/);
      await page.fill("#budget", "24");
      assert.equal(await page.locator("#results section").count(), 0);
      await page.fill("#budget", "25");
      await page.click("#configure button");
      await page.waitForSelector("#results .amount");
      await capture("#results", "solution-comparison");
      step = "quote";
      await page.locator("#results button").last().click();
    }
    await page.waitForSelector("#offer .amount");
    await page.click("#reset");
    assert.equal(await page.locator("#results").textContent(), "");
    assert.equal(await page.inputValue("#quote"), "");
    step = "buyer";
    await page.selectOption("#role", "buyer");
    await page.fill("#credential", input.buyer);
    await page.fill("#lookup", reference);
    await page.click("#login button");
    await page.waitForSelector("#offer .amount");
    assert.ok(!/内部成本|毛利|synthetic-window/.test(await page.locator("body").innerText()));
    step = "accept";
    await page.locator("#offer .primary").click();
    await page.getByText(/^已确认/).waitFor();
    await capture("#offer", "solution-buyer");
    step = "export";
    const ready = page.waitForEvent("download");
    await page.locator("#offer button").click();
    const raw = fs.readFileSync(await (await ready).path(), "utf8");
    assert.ok(
      !/weight|capacity|poolNano|forecast|costNano|grossNano|buyer|adviser|principal|synthetic-window|password/.test(
        raw,
      ),
    );
    assert.equal(JSON.parse(raw).plan.monthlyMinor, input.tiers ? 11220 : 2820);
    step = "mobile";
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth),
      false,
    );
    assert.equal(errors.length, 0);
  } finally {
    await browser.close();
  }
}
exercise().catch(() => {
  process.stderr.write("gate-" + step + "!");
  process.exitCode = 1;
});
