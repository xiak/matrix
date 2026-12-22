// The browser measures the production console served by the authority-process
// fixture. Keep only durations in CI output, never identities or session data.
import assert from "node:assert/strict";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const samplesPerMode = 40;
// Milliseconds, nearest rank. Each input path must pass independently.
// A returned page must improve on the pre-regression 22.6 / 31.5 ms.
// The two-frame observation includes browser scheduling and paint work.
const budgets = {
  filter: [16, 34],
  filterInput: [12, 23],
  clear: [20, 30],
  clearInput: [12, 23],
  clearFrames: [75, 110],
};

const address = "checkout.operator";
const typingRounds = 6;

export function evaluate(samples, mode = "direct") {
  const typing = mode === "typing";
  const expected = typing ? address.length * typingRounds : samplesPerMode;
  assert.equal(samples.length, expected, "incomplete directory sample");
  const results = {}, failures = [];
  for (const [metric, limits] of Object.entries(typing ? { keyInput: budgets.filterInput } : budgets)) {
    const values = samples.map(sample => sample[metric]);
    assert(values.every(n => Number.isFinite(n) && n >= 0), "invalid timing for " + metric);
    values.sort((a, b) => a - b);
    results[metric] = [0.5, 0.95].map((q, i) => {
      const value = values[Math.ceil(q * values.length) - 1];
      if (value > limits[i]) failures.push(metric + " p" + q * 100 + " exceeds " + limits[i] + " ms");
      return value;
    });
  }
  return { results, failures };
}

// Installed in the page. Measure from the actual input event, not from
// Playwright dispatch. A fast echo alone must never count as restored rows.
function observeInput({ value, count }) {
  const input = document.activeElement;
  const main = document.querySelector("main");
  window.directorySample = null;
  input.addEventListener("input", () => {
    const start = performance.now();
    const sample = {};
    const elapsed = () => performance.now() - start;
    requestAnimationFrame(() => { sample.input = elapsed(); });
    const observer = new MutationObserver(() => {
      if (input.value !== value || main.querySelector("table[aria-busy=true]") ||
          main.querySelectorAll("tbody tr").length !== count) return;
      sample.ready = elapsed();
      observer.disconnect();
      requestAnimationFrame(() => requestAnimationFrame(() => {
        sample.frames = elapsed();
        sample.focus = input === document.activeElement;
        window.directorySample = sample;
      }));
    });
    observer.observe(main, { childList: true, attributes: true, subtree: true });
  }, { once: true, capture: true });
}

export async function prepare(page, origin, password) {
  const { hostname, protocol } = new URL(origin);
  assert.equal(protocol, "http:");
  assert(["127.0.0.1", "[::1]"].includes(hostname));
  page.setDefaultTimeout(15000);
  await page.goto(origin + "/console/access/users/");
  await page.locator("#login-name").fill("admin");
  await page.locator("#login-password").fill(password);
  await page.getByRole("button", { name: "登录控制台", exact: true }).click();
  const combo = page.getByRole("combobox", { name: "每页条数" });
  await combo.click();
  await page.getByRole("option", { name: "50", exact: true }).click();
  const rows = page.locator("main tbody tr");
  const names = () => rows.locator('button[aria-label^="查看用户 "]').allTextContents();
  await rows.nth(49).waitFor({ state: "attached" });
  const expected = await names();
  assert.equal(expected.length, 50);
  await page.getByRole("button", { name: "下一页", exact: true }).click();
  await page.waitForFunction(() => document.querySelectorAll("main tbody tr").length === 30);
  const other = await names();
  assert.equal(other.length, 30);
  assert.equal(new Set([...expected, ...other]).size, 80);
  await page.getByRole("button", { name: "上一页", exact: true }).click();
  await rows.nth(49).waitFor({ state: "attached" });
  assert.deepEqual(await names(), expected);
  const search = page.getByRole("searchbox", { name: "搜索用户" });
  await search.focus();
  async function measure(value, count, keyboard) {
    if (keyboard) await search.press("Control+a");
    await page.evaluate(observeInput, { value, count });
    if (keyboard) await search.press("Backspace");
    else await search.fill(value);
    await page.waitForFunction(() => window.directorySample !== null, undefined, { timeout: 3000 });
    const sample = await page.evaluate(() => window.directorySample);
    assert(sample.focus, "search lost focus");
    assert.equal(await rows.count(), count);
    assert.deepEqual(await names(), value ? [value] : expected);
    assert.equal(await page.locator("main tbody input:checked").count(), 0);
    return sample;
  }
  return async (keyboard, i) => {
    // Include matches outside the first page as well as rows already in it.
    const value = (Math.floor(i / 2) % 2 ? expected : other)[i % 30];
    const filter = await measure(value, 1, false);
    const clear = await measure("", 50, keyboard);
    return { filter: filter.ready, filterInput: filter.input, clear: clear.ready, clearInput: clear.input, clearFrames: clear.frames };
  };
}

async function typeAddress(page) {
  const input = page.getByRole("searchbox", { name: "搜索用户" });
  const account = address;
  await input.focus();
  await input.evaluate((element, length) => {
    window.directoryKeys = [];
    const listener = new AbortController();
    element.addEventListener("input", event => {
      if (event.inputType !== "insertText") return;
      const start = performance.now(), value = element.value;
      requestAnimationFrame(() => {
        window.directoryKeys.push({ elapsed: performance.now() - start, current: element.value.startsWith(value) });
        if (window.directoryKeys.length === length) listener.abort();
      });
    }, { signal: listener.signal });
  }, account.length);
  await input.pressSequentially(account, { delay: 50 });
  await page.waitForFunction(() => document.querySelectorAll("main tbody tr").length === 1 &&
    !document.querySelector("main table[aria-busy=true]"));
  await page.waitForFunction(count => window.directoryKeys.length === count, account.length);
  const samples = await page.evaluate(() => window.directoryKeys);
  assert.equal(await input.inputValue(), account);
  assert(samples.every(s => s.current), "typing lost input");
  await input.fill("");
  await page.locator("main tbody tr").nth(49).waitFor({ state: "attached" });
  return samples.map(s => ({ keyInput: s.elapsed }));
}

async function run() {
  const { chromium } = await import(pathToFileURL(process.env.MATRIX_DIRECTORY_PLAYWRIGHT).href);
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ locale: "zh-CN", viewport: { width: 1440, height: 980 } });
    let errors = 0;
    page.on("pageerror", () => errors++);
    const sample = await prepare(page, process.argv[2], process.env.MATRIX_DIRECTORY_TEST_PASSWORD);
    let requests = 0;
    page.on("request", request => {
      if (new URL(request.url()).pathname.startsWith("/api/iam/")) requests++;
    });
    const modes = { direct: [], keyboard: [] };
    for (let i = 0; i < 4 + 2 * samplesPerMode; i++) {
      const keyboard = i % 2 === 1;
      const reading = await sample(keyboard, i);
      if (i >= 4) modes[keyboard ? "keyboard" : "direct"].push(reading);
    }
    modes.typing = [];
    for (let i = 0; i < typingRounds; i++) modes.typing.push(...await typeAddress(page));
    const search = page.getByRole("searchbox", { name: "搜索用户" });
    for (const query of ["checkout", "checkout.operator", "", "billing", "", "no-such-operator"]) {
      await search.fill(query);
    }
    await page.getByText("没有匹配的用户", { exact: true }).waitFor();
    assert.equal(await page.locator("main tbody tr").count(), 0);
    await search.fill("");
    await page.locator("main tbody tr").nth(49).waitFor({ state: "attached" });
    assert.equal(await page.locator("main tbody tr").count(), 50);
    assert.equal(errors, 0, "browser error during directory journey");
    assert.equal(requests, 0, "local search issued IAM requests");
    const failures = [];
    const lines = ["### User directory · 80 operators · 50 rows", "", "| Mode | Metric | p50 ms | p95 ms | Limits ms |", "| --- | --- | ---: | ---: | ---: |"];
    for (const [name, values] of Object.entries(modes)) {
      const result = evaluate(values, name);
      failures.push(...result.failures.map(f => name + " " + f));
      for (const [metric, [p50, p95]] of Object.entries(result.results)) {
        lines.push(["", name, metric, p50.toFixed(1), p95.toFixed(1), (budgets[metric] ?? budgets.filterInput).join(" / "), ""].join(" | ").trim());
      }
    }
    const report = lines.join("\n") + "\n";
    console.log(report);
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report);
    assert.equal(failures.length, 0, failures.join(", "));
  } finally {
    await browser.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await run();
