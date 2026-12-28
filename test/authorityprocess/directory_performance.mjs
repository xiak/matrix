// The browser measures the production console served by the authority-process
// fixture. Keep only durations in CI output, never identities or session data.
import assert from "node:assert/strict";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const samplesPerMode = 40;
// Milliseconds, nearest rank. Each input path must pass independently.
// A returned page must improve on the pre-regression 22.6 / 31.5 ms.
// The two-frame observation includes browser scheduling and paint work.
const searchBudgets = {
  filter: [16, 34],
  filterInput: [12, 23],
  clear: [20, 30],
  clearInput: [12, 23],
  clearFrames: [75, 110],
};

const journeys = {
  direct: searchBudgets,
  keyboard: searchBudgets,
  typing: { keyInput: searchBudgets.filterInput },
  users: { rows: [400, 650], ready: [460, 750], rowsRender: [35, 75], picker: [14, 25], expand: [14, 23], expandFrames: [55, 85], next: [16, 30], back: [12, 23] },
  resources: {
    rows: [520, 720], next: [400, 600], last: [280, 390], back: [400, 600],
    rowsHTTP: [395, 580], nextHTTP: [380, 550], lastHTTP: [265, 370], backHTTP: [380, 550],
    rowsRender: [25, 55], nextRender: [25, 55], lastRender: [25, 55], backRender: [25, 55],
  },
  trust: { match: [10, 23], reset: [12, 25], review: [12, 25] },
  policy: { open: [18, 30], openFrames: [55, 85], choose: [12, 23], review: [12, 25] },
};
export const journeyRounds = 20;
const address = "checkout.operator";
const typingRounds = 6;

export function evaluate(samples, mode = "direct") {
  assert(Object.hasOwn(journeys, mode), "unknown journey");
  const expected = mode === "typing" ? address.length * typingRounds
    : mode === "direct" || mode === "keyboard" ? samplesPerMode : journeyRounds;
  assert.equal(samples.length, expected, "incomplete directory sample");
  const results = {}, failures = [];
  for (const [metric, limits] of Object.entries(journeys[mode])) {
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

export async function prepare(page, origin, login, password) {
  const { hostname, protocol } = new URL(origin);
  assert.equal(protocol, "http:");
  assert(["127.0.0.1", "[::1]"].includes(hostname));
  page.setDefaultTimeout(15000);
  await page.goto(origin + "/console/access/users/");
  await page.locator("#login-name").fill(login);
  await page.locator("#login-password").fill(password);
  await page.getByRole("button", { name: "登录控制台", exact: true }).click();
  const combo = page.getByRole("combobox", { name: "每页条数" });
  await combo.click();
  await page.getByRole("option", { name: "50", exact: true }).click();
  const rows = page.locator("main tbody tr");
  // Count the profile action, excluding the separate user-ID popover on each row.
  const names = () => rows.locator('button[aria-label^="查看用户 "]:not([aria-haspopup="dialog"])').allTextContents();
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

// Record the first usable set of rows and full command readiness separately.
// Performance.now() starts at document navigation, including network, session
// restoration and hydration. Observe user actions at the page's event boundary.
function observeLoad() {
  const users = location.pathname === "/console/access/users/";
  if (!users && location.pathname !== "/console/applications/") return;
  const selector = users ? 'main tbody button[aria-label^="查看用户 "]:not([aria-haspopup="dialog"])' : 'main tbody a[href*="?resource="]';
  window.directoryLoad = {};
  const observer = new MutationObserver(() => {
    if (document.querySelectorAll(selector).length !== 10) return;
    const load = window.directoryLoad;
    load.rows ??= performance.now();
    if (users && ![...document.querySelectorAll("main button")].some(b => b.textContent.includes("创建用户") && !b.disabled)) return;
    load.ready = performance.now();
    observer.disconnect();
  });
  observer.observe(document, { childList: true, attributes: true, subtree: true });
}

// Equal-sized pages cannot be distinguished by row count. Wait for a new
// identity, then check the entire ordered page outside the timed boundary.
function observeAction({ event, target, count }) {
  const rows = () => document.querySelectorAll("main tbody tr");
  const first = target === "window" && rows()[0]?.textContent;
  window.actionSample = null;
  document.addEventListener(event, () => {
    const start = performance.now();
    const check = () => {
      if (target === "popup") {
        const list = document.querySelector('[role="listbox"]');
        const active = document.activeElement;
        if (!list || !list.contains(active) || active.getAttribute("aria-selected") !== "true" ||
            list.getBoundingClientRect().top < 0) return;
      } else if (target === "choice") {
        if (document.querySelector('[role="listbox"]') || document.activeElement?.getAttribute("role") !== "combobox") return;
      } else if (target === "review") {
        if (![...document.querySelectorAll("main button")].some(b => b.textContent === "确认关联策略" && !b.disabled)) return;
      } else {
        const current = rows();
        if (current.length !== count || document.querySelector("main table[aria-busy=true]")) return;
        if (target === "window" && (current[0].textContent === first || !current[0].querySelector('a[href*="?resource="]'))) return;
        if (target === "trusted" && !current[0].querySelector("input:checked")) return;
      }
      const at = performance.now();
      observer.disconnect();
      requestAnimationFrame(() => requestAnimationFrame(() => {
        window.actionSample = { at, ready: at - start, frames: performance.now() - start };
      }));
    };
    const observer = new MutationObserver(check);
    observer.observe(document.body, { childList: true, attributes: true, characterData: true, subtree: true });
  }, { once: true, capture: true });
}

const button = (page, name) => page.getByRole("button", { name, exact: true });
const namesOf = page => page.locator('main tbody button[aria-label^="查看用户 "]:not([aria-haspopup="dialog"])').allTextContents();

async function timeAction(page, event, target, act, count) {
  await page.evaluate(observeAction, { event, target, count });
  await act();
  await page.waitForFunction(() => window.actionSample !== null, undefined, { timeout: 6000 });
  return page.evaluate(() => window.actionSample);
}

async function loadDirectory(page) {
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.waitForFunction(() => window.directoryLoad.ready);
  return page.evaluate(() => window.directoryLoad);
}

// A slow rendering regression must not fit inside a network-sized budget.
// Match the response to each window in request order without logging cursors.
async function directoryTimings(page, path, stamps) {
  const requests = await page.evaluate(path => performance.getEntriesByType("resource")
    .filter(entry => new URL(entry.name).pathname === path)
    .map(entry => ({ start: entry.startTime, end: entry.responseEnd })), path);
  assert.equal(requests.length, stamps.length, "missing or duplicate directory request");
  return requests.map(({ start, end }, i) => ({ http: end - start, render: stamps[i] - end }));
}

async function firstPage(page, names) {
  const load = await loadDirectory(page);
  assert.deepEqual(await namesOf(page), names.slice(0, 10));
  const picker = page.getByRole("combobox", { name: "每页条数" });
  const open = await timeAction(page, "keydown", "popup", () => picker.press("ArrowDown"));
  await page.keyboard.press("End");
  const expand = await timeAction(page, "keydown", "rows", () => page.keyboard.press("Enter"), 50);
  assert.equal((await picker.innerText()).trim(), "50");
  assert.deepEqual(await namesOf(page), names.slice(0, 50));
  const next = await timeAction(page, "click", "rows", () => button(page, "下一页").click(), 30);
  assert.deepEqual(await namesOf(page), names.slice(50));
  const back = await timeAction(page, "click", "rows", () => button(page, "上一页").click(), 50);
  assert.deepEqual(await namesOf(page), names.slice(0, 50));
  const [{ render: rowsRender }] = await directoryTimings(page, "/api/iam/v1/users", [load.rows]);
  return { ...load, rowsRender, picker: open.ready, expand: expand.ready, expandFrames: expand.frames, next: next.ready, back: back.ready };
}

const serviceName = i => "checkout-service-" + String(i).padStart(3, "0");
const services = Array.from({ length: 128 }, (_, i) => serviceName(i + 1));

async function resources(page) {
  const names = () => page.locator('main tbody a[href*="?resource="]').allTextContents();
  const load = await loadDirectory(page);
  assert.deepEqual(await names(), services.slice(0, 10));
  // Exercise the default page and then the full authorized window without
  // changing the four server reads or the subsequent latency budgets.
  const picker = page.getByRole("combobox", { name: "每页条数" });
  await picker.click();
  await page.getByRole("option", { name: "50", exact: true }).click();
  await page.locator('main tbody a[href*="?resource="]').nth(49).waitFor();
  assert.deepEqual(await names(), services.slice(0, 50));
  async function move(label, offset) {
    const expected = [...services, "directory-tail"].slice(offset, offset + 50);
    const result = await timeAction(page, "click", "window", () => button(page, label).click(), expected.length);
    assert.deepEqual(await names(), expected);
    return result;
  }
  const next = await move("下一个授权窗口", 50);
  const last = await move("下一个授权窗口", 100);
  assert(await button(page, "下一个授权窗口").isDisabled());
  const back = await move("上一个授权窗口", 50);
  const [initial, second, final, previous] = await directoryTimings(page, "/api/paas/v1/applications",
    [load.rows, next.at, last.at, back.at]);
  return {
    rows: load.rows, next: next.ready, last: last.ready, back: back.ready,
    rowsHTTP: initial.http, nextHTTP: second.http, lastHTTP: final.http, backHTTP: previous.http,
    rowsRender: initial.render, nextRender: second.render, lastRender: final.render, backRender: previous.render,
  };
}

const roleName = "CheckoutReconciliation";
const trusted = ["checkout.operator", "billing.operator"];

async function trust(page) {
  const search = page.locator('main input[type="search"]');
  const check = name => page.getByRole("checkbox", { name, exact: true });
  const selected = page.getByRole("button", { name: /仅看已选/ });
  const filter = async (value, count) => timeAction(page, "input", "rows", () => search.fill(value), count);
  const match = await filter(trusted[0], 1);
  await check(trusted[0]).check();
  await filter("", 20);
  await filter(trusted[1], 1);
  await check(trusted[1]).check();
  const reset = await filter("", 20);
  const review = await timeAction(page, "click", "trusted", () => selected.click(), 2);
  for (const name of trusted) assert(await check(name).isChecked());
  return { match: match.ready, reset: reset.ready, review: review.ready };
}

async function createRole(page) {
  await button(page, "下一步").click();
  await page.locator("main input[required]").first().fill(roleName);
  await page.locator("main textarea").first().fill("Checkout and billing reconciliation");
  await button(page, "下一步").click();
  const review = await page.locator("main").innerText();
  assert(trusted.every(name => review.includes(name)), "incomplete trust review");
  const created = page.waitForResponse(r => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/iam/v1/roles");
  await button(page, "新建角色").click();
  assert.equal((await created).status(), 201);
  await page.getByText("角色已创建", { exact: true }).waitFor();
}

async function openRole(page, origin) {
  await page.goto(origin + "/console/access/roles/");
  await page.getByText(roleName, { exact: true }).first().click();
  await page.getByText("2 位可信用户", { exact: true }).waitFor();
}

const policyPicker = page => page.getByRole("combobox", { name: "要关联的策略" });

async function authorize(page, i) {
  const picker = policyPicker(page);
  const open = await timeAction(page, "keydown", "popup", () => picker.press("ArrowDown"));
  const options = page.getByRole("option");
  const labels = await options.allTextContents();
  const candidates = labels.filter(name => name.startsWith("Read checkout-service-"));
  assert.deepEqual(candidates.map(name => name.split(" · ")[0]).sort(), services.map(id => "Read " + id));
  // Check keyboard traversal and review a different application each time.
  await page.keyboard.press("End");
  assert(await options.last().evaluate(option => option === document.activeElement));
  await page.keyboard.press("Home");
  assert(await options.first().evaluate(option => option === document.activeElement));
  const target = "Read " + services[i % 2 ? 0 : services.length - 1];
  const choice = await timeAction(page, "click", "choice", () =>
    page.getByRole("option", { name: new RegExp("^" + target + " · ") }).click());
  const label = (await picker.innerText()).trim();
  assert(label.startsWith(target + " · "));
  const review = await timeAction(page, "click", "review", () => button(page, "审阅变更").click());
  const text = await page.locator("main").innerText();
  assert(label.split(" · ").every(part => text.includes(part)), "policy identity changed in review");
  return { open: open.ready, openFrames: open.frames, choose: choice.ready, review: review.ready };
}

async function repeat(measure, reset) {
  const samples = [];
  for (let i = 0; i <= journeyRounds; i++) {
    const sample = await measure(i);
    if (i) samples.push(sample);
    if (reset && i < journeyRounds) await reset();
  }
  return samples;
}

async function verifyDirectories(page, origin, names) {
  const modes = {};
  let roleDiscovery = false;
  const record = request => {
    if (new URL(request.url()).pathname === "/api/iam/v1/auth/assumable-roles") roleDiscovery = true;
  };
  page.on("request", record);
  modes.users = await repeat(() => firstPage(page, names));
  // Each protected window, including the return trip, must reauthorize.
  const [inventory] = await Promise.all([
    page.waitForResponse(r => new URL(r.url()).pathname === "/api/platform/v1/installed-products"),
    page.goto(origin + "/console/applications/"),
  ]);
  assert.equal(inventory.status(), 200);
  const { products } = await inventory.json();
  assert(products.some(p => p.id === "APPLICATION_PAAS" && p.state === "READY"), "PaaS is not ready in the tenant inventory");
  await page.locator('main tbody a[href*="?resource="]').first().waitFor();
  modes.resources = await repeat(() => resources(page));
  page.off("request", record);
  assert(!roleDiscovery, "role discovery during restoration");
  return modes;
}

async function verifyGrant(page, origin, principals) {
  const writes = [];
  page.on("request", req => {
    const path = new URL(req.url()).pathname;
    if (req.method() === "POST" && ["/api/iam/v1/roles", "/api/iam/v1/policy-attachments"].includes(path)) writes.push(path);
  });
  await page.goto(origin + "/console/access/create-role/");
  await page.locator("main tbody tr").nth(19).waitFor({ state: "attached" });
  const modes = {};
  modes.trust = await repeat(() => trust(page), async () => {
    await button(page, "清空全部选择").click();
    await button(page, "仅看已选").click();
    await page.waitForFunction(() => document.querySelectorAll("main tbody tr").length === 20);
  });
  await createRole(page);
  await openRole(page, origin);
  await button(page, "关联策略").click();
  await policyPicker(page).waitFor();
  modes.policy = await repeat(i => authorize(page, i), () => button(page, "返回选择").click());
  assert.deepEqual(writes, ["/api/iam/v1/roles"], "review changed permissions");
  const attach = page.waitForResponse(r => r.request().method() === "POST" && new URL(r.url()).pathname === "/api/iam/v1/policy-attachments");
  const policyId = (await page.locator("main").innerText()).match(/policy-[a-f0-9]{64}/)?.[0];
  assert(policyId);
  await button(page, "确认关联策略").click();
  assert.equal((await attach).status(), 200);
  await page.getByRole("tab", { name: "角色权限策略 (1)" }).waitFor();
  await openRole(page, origin);
  await page.getByRole("tab", { name: "角色权限策略 (1)" }).waitFor();
  assert((await page.locator("main tbody").innerText()).includes(policyId), "wrong policy attached");
  await page.getByRole("tab", { name: /信任策略/ }).click();
  await page.getByText(/USER · principal-/).first().waitFor();
  const trustText = await page.locator("main").innerText();
  assert(principals.every(id => trustText.includes("USER · " + id)), "trust changed on reload");
  assert.deepEqual(writes, ["/api/iam/v1/roles", "/api/iam/v1/policy-attachments"]);
  return modes;
}

const watchPath = "/api/iam/v1/auth/notifications:watch";

// An idle inbox renews its outstanding wait even when the user never searches.
// Only a completed wait can authorize one identical successor. No directory
// traffic, summary refresh, query or change to the observed mailbox is allowed.
export function isInboxRenewal(request, origin, previousCompleted, snapshot) {
  if (!previousCompleted || request.method() !== "POST" || request.url() !== origin + watchPath) return false;
  try {
    const body = request.postDataJSON();
    return Object.keys(body).length === 2 && typeof body.through === "string" &&
      Number.isSafeInteger(body.unreadCount) && body.through === snapshot.through && body.unreadCount === snapshot.unreadCount;
  } catch {
    return false;
  }
}

async function run() {
  const { chromium } = await import(pathToFileURL(process.env.MATRIX_DIRECTORY_PLAYWRIGHT).href);
  const browser = await chromium.launch({ headless: true });
  try {
    const page = await browser.newPage({ locale: "zh-CN", viewport: { width: 1440, height: 980 } });
    let errors = 0;
    page.on("pageerror", () => errors++);
    await page.addInitScript(observeLoad);
    const [origin, login, account] = process.argv.slice(2);
    const completed = new WeakSet();
    const finished = response => {
      if (response.status() === 200 && response.url() === origin + watchPath) completed.add(response.request());
    };
    page.on("response", finished);
    const [firstRead, sample, firstWatch] = await Promise.all([
      page.waitForResponse(r => new URL(r.url()).pathname === "/api/iam/v1/users"),
      prepare(page, origin, login, process.env.MATRIX_DIRECTORY_TEST_PASSWORD),
      page.waitForRequest(r => r.method() === "POST" && r.url() === origin + watchPath),
    ]);
    assert.equal(firstRead.status(), 200);
    const { items } = await firstRead.json();
    assert(items.every(item => item.user.accountId === account), "directory contains a foreign user");
    const names = items.map(item => item.user.loginName);
    const principals = trusted.map(name => items.find(item => item.user.loginName === name).user.id);
    assert.equal(names.length, 80);
    let requests = 0;
    let renewals = 0;
    let previous = firstWatch;
    const snapshot = firstWatch.postDataJSON();
    const record = request => {
      if (!new URL(request.url()).pathname.startsWith("/api/iam/")) return;
      if (isInboxRenewal(request, origin, completed.has(previous), snapshot)) {
        previous = request;
        renewals++;
      } else requests++;
    };
    page.on("request", record);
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
    page.off("request", record);
    page.off("response", finished);
    console.log("Local search · IAM requests %d · serial inbox watch renewals %d", requests, renewals);
    assert.equal(requests, 0, "local search issued IAM requests");
    Object.assign(modes, await verifyDirectories(page, origin, names));
    Object.assign(modes, await verifyGrant(page, origin, principals));
    assert.equal(errors, 0, "browser error during directory journey");
    const failures = [];
    const lines = ["### Console performance · 80 operators · 128 services and application policies", "", "| Mode | Metric | p50 ms | p95 ms | Limits ms |", "| --- | --- | ---: | ---: | ---: |"];
    assert.deepEqual(Object.keys(modes).sort(), Object.keys(journeys).sort(), "missing browser journey");
    for (const [name, values] of Object.entries(modes)) {
      const result = evaluate(values, name);
      failures.push(...result.failures.map(f => name + " " + f));
      for (const [metric, [p50, p95]] of Object.entries(result.results)) {
        lines.push(["", name, metric, p50.toFixed(1), p95.toFixed(1), journeys[name][metric].join(" / "), ""].join(" | ").trim());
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
