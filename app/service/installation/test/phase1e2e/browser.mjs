import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { constants, existsSync } from "node:fs";
import { mkdir, open, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";

// Run against the same signed installation, inside its disconnected native
// network namespace, after the Go lifecycle and engine-restart gates succeed.
// Only public UI evidence is exported. Never emit browser errors, HTTP bodies,
// storage, traces or the private retention fixture: they may contain secrets.
const [retentionPath, playwrightPath, evidencePath, mode] = process.argv.slice(2);
const dynamicService = ["dynamic-order", "dynamic-upgrade", "dynamic-retained", "dynamic-closed", "dynamic-terminate", "dynamic-maintained", "dynamic-reattached", "dynamic-reopened"].includes(mode);
const directoryChange = ["directory-compensation", "directory-upgrade", "directory-rollback"].includes(mode);
const controlPlane = dynamicService || directoryChange || mode === "control-plane" || mode === "control-first-use";
const redisOnly = ["redis-first-use", "redis-closed", "redis-restored"].includes(mode);
const firstUse = mode === "first-use" || mode === "control-first-use" || mode === "redis-first-use";
const signedIn = (target) => target.getByRole("button", { name: "打开账号菜单，当前用户 admin", exact: true });

// The status filter also contains the translated label in a hidden option.
// Assert the visible receipt and status on the exact run we rolled back.
async function inspectRestored(region, runId) {
  assert.match(runId, /^pipeline-run-[a-f0-9]{48}$/);
  const detail = region.locator(`section[data-flow-id="${runId}"]`);
  await detail.locator('li[data-phase="ROLLED_BACK"]').getByText(/^已回滚$|^Rolled back$/).waitFor({ timeout: 135000 });
  await detail.locator('button[data-stage="ROLLBACK"][data-state="SUCCEEDED"]').waitFor();
}

// The console must prove the original operation and the later compensation
// separately, even when a newer MR check is at the top of the list.
async function inspectDelivery(region, response, expected) {
  assert.equal(response.status(), 200);
  assert.equal(new URL(response.url()).search, "?view=workbench");
  const timeline = await response.json();
  const item = timeline.deliveries[0];
  assert.equal(item.phase, expected);
  const id = item.candidate.runId;
  assert.match(id, /^pipeline-run-[a-f0-9]{48}$/);
  const matches = timeline.flows.filter((flow) => flow.runId === id);
  assert.equal(matches.length, 1);
  const [flow] = matches;
  assert.equal(flow.checkState, "SUCCEEDED");
  assert.equal(flow.headCommit, item.candidate.headCommit);
  assert.equal(flow.revisionDigest, item.candidate.revisionDigest);
  assert.equal(flow.history.length, item.version);
  assert.equal(flow.history.at(-1).phase, expected);
  const selected = region.locator(`button[data-run-id="${id}"]`);
  await selected.click();
  await region.locator(`button[data-run-id="${id}"][aria-pressed="true"]`).waitFor();
  const detail = region.locator(`section[data-flow-id="${id}"]`);
  assert.deepEqual(await detail.locator("button[data-stage]").evaluateAll((buttons) =>
    buttons.map((button) => [button.dataset.stage, button.dataset.state])),
  ["CHECK", "MERGE", "BUILD", "PUBLISH", "DEPLOY", "ROLLBACK"].map((stage) =>
    [stage, stage === "ROLLBACK" && expected === "DEPLOYED" ? "SKIPPED" : "SUCCEEDED"]));
  assert.deepEqual(await detail.locator("li[data-version]").evaluateAll((rows) =>
    rows.map((row) => [Number(row.dataset.version), row.dataset.phase])),
  flow.history.map((event, index) => [index + 1, event.phase]));
  const inspect = async (key, value) => {
    await detail.locator(`button[data-stage="${key}"]`).click();
    await detail.locator(`[data-step="${key}"]`).getByText(value, { exact: true }).waitFor();
  };
  await inspect("MERGE", item.candidate.mergeCommit);
  await inspect("PUBLISH", item.artifact.manifestDigest);
  const deployed = flow.history.find((event) => event.phase === "DEPLOYED").handoff;
  assert.equal(deployed.generation, 2);
  assert.notEqual(deployed.applicationRevisionId, deployed.previousRevisionId);
  await inspect("DEPLOY", deployed.applicationRevisionId);
  if (expected === "ROLLED_BACK") {
    const restored = flow.history.at(-1).handoff;
    assert.equal(restored.generation, 3);
    assert.equal(restored.applicationRevisionId, deployed.previousRevisionId);
    assert.notEqual(restored.operationId, deployed.operationId);
    await inspect("ROLLBACK", restored.applicationRevisionId);
  }
  return timeline;
}

async function openSection(page, id) {
  const section = page.locator('[data-section="' + id + '"] > button[aria-expanded]:visible');
  if (await section.getAttribute("aria-expanded") === "false") await section.click();
}

async function inspectProjectReceipt(target, timeline) {
  const item = timeline.deliveries[0];
  const { runId, inputDigest } = item.candidate;
  const source = timeline.flows.find((flow) => flow.runId === runId);
  const path = "/api/platform/devops/v1/projects/" + timeline.projectId + "/changes";
  await target.locator('select[name="project"]').selectOption(timeline.projectId);
  // The receipt check runs at 360px, where product actions live in the drawer.
  await target.getByRole("button", { name: /打开产品导航|Open product navigation/ }).click();
  await openSection(target, "workflows");
  await target.locator('[data-action="project-changes"]').click();
  const project = target.locator(`[data-project-changes="${timeline.projectId}"]`);
  await project.locator('[data-search-toggle="flow-search"]').click();
  const [page] = await Promise.all([
    target.waitForResponse((r) => {
      const u = new URL(r.url());
      return u.pathname === path && u.searchParams.get("q") === runId;
    }),
    project.locator('input[name="flow-search"]').fill(runId)
  ]);
  assert.equal(page.status(), 200);
  const results = await page.json();
  assert.equal(results.items.length, 1);
  assert.equal(results.items[0].inputDigest, inputDigest);
  assert.equal(results.items[0].headCommit, source.headCommit);
  const row = project.locator(`button[data-pipeline-id="${timeline.pipelineId}"][data-run-id="${runId}"]`);
  await row.click();
  const detail = project.locator(`section[data-flow-id="${runId}"]`);
  await detail.waitFor();
  const [restored] = await Promise.all([
    target.waitForResponse((r) => {
      const u = new URL(r.url());
      return u.pathname === path + "/" + runId && u.searchParams.get("pipelineId") === timeline.pipelineId;
    }),
    target.reload()
  ]);
  assert.equal(restored.status(), 200);
  const evidence = await restored.json();
  assert.equal(evidence.inputDigest, inputDigest);
  assert.deepEqual(evidence.delivery, item);
  assert.deepEqual(evidence.flow.history, source.history);
  await detail.waitFor();
  assert.equal(await row.getAttribute("aria-pressed"), "true");
  for (const [stage, phase] of [["DEPLOY", "DEPLOYED"], ["ROLLBACK", "ROLLED_BACK"]]) {
    const handoff = source.history.find((step) => step.phase === phase).handoff;
    const button = detail.locator(`button[data-stage="${stage}"][data-state="SUCCEEDED"]`);
    await button.click();
    const sheet = target.locator(`dialog[open] [data-step="${stage}"]`);
    await sheet.getByText(handoff.applicationRevisionId, { exact: true }).waitFor();
    await target.keyboard.press("Escape");
    await sheet.waitFor({ state: "hidden" });
  }
  assert.ok(await project.evaluate((el) => el.scrollWidth <= el.clientWidth + 1));
}

// The installation administrator can inspect the installed package, but
// only a tenant principal may enter the product. Keep the disposable account
// in the private retention directory across detach, restart and reattachment.
async function enterDelivery(phase) {
  phase("tenant-identity");
  const reviewer = ["compose-plan", "compose-approve", "compose-accept"].includes(process.env.MATRIX_CONSOLE_ACTION);
  const file = path.join(path.dirname(retentionPath), reviewer ? "delivery-reviewer.json" : "delivery-user.json");
  if (["enroll", "compose-plan"].includes(process.env.MATRIX_CONSOLE_ACTION)) {
    const identity = await page.evaluate(async (user) => {
      const transport = { "Matrix-Browser-Transport": "cookie" };
      const session = await (await fetch("/api/iam/v1/auth/browser-session", { headers: transport })).json();
      const admin = { ...transport, Authorization: "MatrixSession " + session.browserCredential };
      const request = async (route, payload, status, headers = admin) => {
        const response = await fetch("/api/iam/v1/" + route, {
          method: "POST", headers: { ...headers, "Content-Type": "application/json" },
          credentials: headers === admin ? "same-origin" : "omit", body: JSON.stringify(payload)
        });
        if (response.status !== status) throw new Error("tenant enrollment failed");
        return response.json();
      };
      const random = () => "Mx1!" + crypto.randomUUID() + "-z9Q";
      const initial = random(), password = random();
      const account = await request("users", { loginName: user, displayName: user,
        initialPassword: initial, permissionBoundary: null, requestId: user + "-create-user" }, 201);
      const loginName = account.loginName + "@" + account.accountId;
      const first = await request("auth/login", { loginName, password: initial, requestId: user + "-user-first" }, 200, {});
      await request("auth/password", { currentPassword: initial, newPassword: password, requestId: user + "-user-change" },
        200, { Authorization: "Bearer " + first.credential });
      const grant = await request("policy-attachments", { target: { kind: "USER", id: account.id },
        policyId: "system.account-administrator", policyResourceVersion: 1, requestId: user + "-account-grant" }, 200);
      if (grant.accountId !== account.accountId || grant.target.id !== account.id) throw new Error("invalid tenant grant");
      const actions = user === "reviewer"
        ? ["devops.requirement.read", "devops.requirement.review", "devops.requirement.accept"]
        : ["devops.requirement.read", "devops.requirement.edit"];
      const { policy } = await request("policies", {
        displayName: user + "-pricing", requestId: user + "-pricing-scope",
        document: { languageVersion: "1", scope: "TENANT", statements: [{
          sid: "pricing", effect: "ALLOW", actions,
          resources: [{ kind: "DEVOPS_PROJECT", match: "EXACT", id: "phase1-project" }]
        }] }
      }, 201);
      const plan = await request("policy-attachments", { target: { kind: "USER", id: account.id },
        policyId: policy.id, policyResourceVersion: policy.resourceVersion, requestId: user + "-pricing-grant" }, 200);
      if (plan.accountId !== account.accountId || plan.target.id !== account.id) throw new Error("invalid project grant");
      return { loginName, password, id: account.id };
    }, reviewer ? "reviewer" : "delivery");
    await writeFile(file, JSON.stringify(identity), { flag: "wx", mode: 0o600 });
  }
  const source = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  let identity;
  try {
    const info = await source.stat();
    assert.ok(info.isFile() && info.uid === process.getuid() && (info.mode & 0o777) === 0o600 && info.size < 4096);
    identity = JSON.parse(await source.readFile("utf8"));
  } finally { await source.close(); }
  phase("tenant-login");
  await page.context().clearCookies();
  await page.goto(origin + "/console/");
  await page.getByRole("tab", { name: "IAM 子账号", exact: true }).click();
  await page.locator("#login-name").fill(identity.loginName);
  await page.locator("#login-password").fill(identity.password);
  const [login] = await Promise.all([
    page.waitForResponse((r) => new URL(r.url()).pathname === "/api/iam/v1/auth/login" && r.request().method() === "POST"),
    page.getByRole("button", { name: "登录控制台", exact: true }).click()
  ]);
  assert.equal(login.status(), 200);
  await page.locator("#login-form").waitFor({ state: "detached" });
  assert.equal(await page.evaluate(async () => {
    const response = await fetch("/api/iam/v1/auth/browser-session", { headers: { "Matrix-Browser-Transport": "cookie" } });
    return (await response.json()).session.principalId;
  }), identity.id);
  phase("tenant-directory");
  await openDeliveryProduct(page);
}

// An approved batch cannot stand in for business acceptance. Follow the
// exact three runs during review, again after independent quote probes.
async function checkoutRequirement(action, candidates, phase) {
  phase("requirement-" + action);
  const collection = "/api/platform/devops/v1/projects/phase1-project/requirements";
  const title = "Checkout quote adjustments";
  let id;
  const press = (name) => page.locator('button[data-action="' + name + '"]').click();
  const expectRecord = async (method, send, state, version) => {
    const [response] = await Promise.all([
      page.waitForResponse((r) => {
        const path = new URL(r.url()).pathname;
        return r.request().method() === method && (id ? path === collection + "/" + id : path.startsWith(collection + "/"));
      }),
      send()
    ]);
    if (!state) {
      assert.equal(response.status(), 409);
      report.execution.earlyAcceptance = response.status();
      return;
    }
    assert.equal(response.status(), 200);
    const result = await response.json();
    assert.equal(result.projectId, "phase1-project");
    if (action === "SAVE") {
      id = result.id;
      assert.match(id, /^[a-z0-9][a-z0-9-]{0,47}$/);
    }
    assert.equal(new URL(response.url()).pathname, collection + "/" + id);
    assert.equal(result.title, title);
    assert.equal(result.id, id);
    assert.equal(result.version, version);
    assert.equal(result.state, state);
    assert.equal(result.changes.length, candidates.length);
    const article = page.locator('article[data-requirement-state="' + state + '"][data-requirement-version="' + version + '"]');
    await article.waitFor();
    for (const {pipelineId, runId} of candidates) {
      const link = result.changes.find((c) => c.pipelineId === pipelineId && c.runId === runId);
      assert.match(link.inputDigest, /^sha256:[a-f0-9]{64}$/);
      assert.equal(await article.locator('[data-run-id="' + runId + '"][data-pipeline-id="' + pipelineId + '"]').count(), 1);
    }
    if (state === "DRAFT") {
      assert.equal(result.actor, result.owner);
      assert.equal(await article.locator('button[data-action="APPROVE"]').isDisabled(), action === "SAVE");
    } else {
      assert.notEqual(result.actor, result.owner);
    }
    report.execution.requirement = { state, version, changes: result.changes.length };
  };
  const decide = (name, reason, state, version) => expectRecord("POST", async () => {
    await press(name);
    await page.locator('input[name="requirement-reason"]').fill(reason);
    await page.locator('button[data-confirm="' + name + '"]').click();
  }, state, version);
  await openSection(page, "requirements");
  await press("requirements");
  if (action === "SAVE") {
    await press("new-requirement");
    assert.equal(await page.locator('[name="requirement-id"]').count(), 0);
    const fields = {
      title, release: "checkout-1",
      plannedAt: new Date(Date.now() + 3600000).toISOString().slice(0, 16),
      design: "Change the freight, packing and tax quotes as one release.",
      criteria: "For 12345, verify freight 0, packing 150 and tax 1018 on the deployed revisions."
    };
    for (const [name, value] of Object.entries(fields)) await page.locator('[name="' + name + '"]').fill(value);
    await page.locator('select[name="risk"]').selectOption("HIGH");
    await press("choose-changes");
    for (const {pipelineId, runId} of candidates) {
      await page.locator('dialog[open] [data-pipeline-id="' + pipelineId + '"][data-run-id="' + runId + '"] input[type="checkbox"]').check();
    }
    await press("apply-changes");
    await expectRecord("POST", () => press("SAVE"), "DRAFT", 1);
    return;
  }
  await page.locator('[name="requirement-release"]').fill("checkout-1");
  const [calendar] = await Promise.all([
    page.waitForResponse((r) => new URL(r.url()).pathname === collection &&
      new URL(r.url()).searchParams.get("release") === "checkout-1"),
    press("filter-release")
  ]);
  assert.equal(calendar.status(), 200);
  const { items } = await calendar.json();
  assert.deepEqual(items.map((item) => item.title), [title]);
  id = items[0].id;
  assert.match(id, /^[a-z0-9][a-z0-9-]{0,47}$/);
  await press("version-calendar");
  await page.locator('[data-calendar-month="' + items[0].plannedAt.slice(0, 7) + '"]').waitFor();
  await page.locator('[data-calendar-month] [data-requirement-id="' + id + '"]').waitFor();
  const open = () => page.locator('[data-requirement-id="' + id + '"] button[data-action="open-requirement"]').click();
  if (action === "APPROVE") {
    await expectRecord("GET", open, "DRAFT", 1);
    await decide("APPROVE", "Reviewed quote criteria and all three source changes", "REVIEWED", 2);
    await page.locator('[data-delivery-check="BLOCKED"]').waitFor();
    assert.ok(await page.locator('button[data-action="ACCEPT"]').isDisabled());
    // Exercise the server guard independently of the disabled control, using the
    // test reviewer's normal browser transport and an obsolete observation.
    await expectRecord("POST", () => page.evaluate(async path => {
      const transport = { "Matrix-Browser-Transport": "cookie" };
      const session = await (await fetch("/api/iam/v1/auth/browser-session", { headers: transport })).json();
      await fetch(path, { method: "POST", headers: { ...transport,
        Authorization: "MatrixSession " + session.browserCredential,
        "Content-Type": "application/json", "Idempotency-Key": "early-" + crypto.randomUUID()
      }, body: JSON.stringify({ action: "ACCEPT", expectedVersion: 2, reason: "Deployment receipts are still outstanding",
        deliveryDigest: "sha256:" + "0".repeat(64) }) });
    }, collection + "/" + id));
    return;
  }
  assert.equal(action, "ACCEPT");
  await expectRecord("GET", open, "REVIEWED", 2);
  await page.locator('[data-delivery-check=READY]').waitFor();
  await decide("ACCEPT", "Checked all three live quotes and OCI identities", "ACCEPTED", 3);
  const sealed = page.locator('[data-delivery-check=ACCEPTED]');
  await sealed.waitFor();
  assert.equal(await sealed.locator('[data-deployment-status=DEPLOYED]').count(), candidates.length);
}

// Deployment completion can precede the first node sample. Only a missing
// sample on the exact committed target may be rechecked, never a changed target.
async function inspectDeployedArtifact(target, panel, candidate) {
  const { pipelineId, applicationId, deploymentId, component, handoff, manifestDigest } = candidate;
  const path = "/api/platform/paas/v1/deployments/" + deploymentId + "/release-impact";
  const deadline = Date.now() + 15_000;
  const remaining = () => {
    const timeout = deadline - Date.now();
    assert.ok(timeout > 0, "Runtime proof not available for " + pipelineId);
    return { timeout };
  };
  for (;;) {
    const [impact] = await Promise.all([
      target.waitForResponse(r => r.request().method() === "GET" && new URL(r.url()).pathname === path, remaining()),
      panel.locator('button[data-action="check-deployment"]').click(remaining())
    ]);
    assert.equal(impact.status(), 200);
    const current = await impact.json();
    assert.equal(current.applicationId, applicationId);
    assert.equal(current.deploymentId, deploymentId);
    assert.equal(current.generation, handoff.generation);
    assert.equal(current.resourceVersion, handoff.observedResourceVersion);
    assert.equal(current.revisionId, handoff.applicationRevisionId);
    assert.equal(current.desiredState, "RUNNING");
    assert.equal(current.phase, "READY");
    assert.equal(current.observedGeneration, current.generation);
    assert.equal(current.observedRevisionId, current.revisionId);
    assert.equal(current.components.find(c => c.name === component)?.artifactDigest, manifestDigest);
    if (current.runtimeVerified === false) {
      await panel.locator('[data-supply-deployment="unknown"]').waitFor(remaining());
      await delay(Math.min(1000, remaining().timeout));
      continue;
    }
    assert.equal(current.runtimeVerified, true);
    await panel.locator('[data-supply-deployment="matched"]').waitFor();
    await panel.locator('[data-supply-health="' + current.health + '"]').waitFor();
    return;
  }
}

// Check timing is an opt-in projection of one MR. A successful publication
// may have recovered commands, which cannot establish a continuous breakdown.
async function inspectCheckTiming(target, project, path, item) {
  const { runId, pipelineId, inputDigest } = item;
  const [response] = await Promise.all([
    target.waitForResponse(r => {
      const u = new URL(r.url());
      return u.pathname === path + "/" + runId + "/timing" && u.searchParams.get("pipelineId") === pipelineId;
    }),
    project.locator(`section[data-flow-id="${runId}"] button[data-action="change-timing"]`).click()
  ]);
  assert.equal(response.status(), 200);
  const timing = await response.json();
  assert.equal(timing.runId, runId);
  assert.equal(timing.pipelineId, pipelineId);
  assert.equal(timing.inputDigest, inputDigest);
  assert.equal(timing.checkState, "SUCCEEDED");
  assert.equal(timing.startedAt, item.startedAt);
  assert.ok(Number.isSafeInteger(timing.elapsedUs) && Number.isSafeInteger(timing.firstClaimUs));
  assert.deepEqual([...new Set(timing.tasks.map(task => task.stage))], ["FETCH", "VERIFY", "REPORT"]);
  const panel = target.locator('dialog[open] [data-change-timing="ready"]');
  await panel.waitFor();
  assert.equal(await panel.getAttribute("data-coverage"), timing.coverage);
  assert.equal(await panel.locator("[data-timing-stage]").count(), timing.tasks.length);
  for (const task of timing.tasks) {
    assert.ok(Number.isSafeInteger(task.elapsedUs) && task.elapsedUs >= 0);
    assert.equal(await panel.locator(`[data-timing-stage="${task.stage}"][data-attempt="${task.attempt}"]`).count(), 1);
  }
  if (timing.tasks.some(task => task.reclaimed)) {
    assert.equal(timing.coverage, "PARTIAL");
    assert.equal(timing.taskUs, undefined);
    assert.equal(timing.gapUs, undefined);
  } else {
    assert.equal(timing.coverage, "COMPLETE");
    assert.equal(timing.taskUs, timing.tasks.reduce((sum, task) => sum + task.elapsedUs, 0));
    assert.equal(timing.elapsedUs, timing.firstClaimUs + timing.taskUs + timing.gapUs);
  }
  await target.keyboard.press("Escape");
  await panel.waitFor({ state: "detached" });
}

// Compare the terminal MR log view to the authorized service frames without
// copying output to the installation report or treating it as markup.
async function inspectVerificationStream(target, project, runId) {
  const flow = project.locator(`section[data-flow-id="${runId}"]`);
  const compact = (await flow.getAttribute("data-review")) === "compact";
  if (compact) await flow.locator('[data-action="stage-details"]').click();
  const trigger = target.locator('button[data-action="follow-log"]');
  const [response] = await Promise.all([
    target.waitForResponse(r => {
      const u = new URL(r.url());
      return u.pathname.endsWith("/devops/v1/runs/" + runId + "/log-stream") &&
        u.searchParams.get("afterSequence") === "0";
    }),
    trigger.click()
  ]);
  assert.equal(response.status(), 200);
  assert.match(response.headers()["content-type"], /^application\/x-ndjson\b/);
  const frames = (await response.text()).trimEnd().split("\n").map(line => JSON.parse(line));
  const panel = target.locator('dialog[open] [data-log-stream="complete"]');
  await panel.waitFor();
  const end = frames.pop();
  assert.equal(end.type, "END");
  assert.equal(end.runId, runId);
  assert.equal(end.reason, "COMPLETE");
  assert.ok(frames.length >= 2 && frames.length <= 8 && frames.length % 2 === 0);
  let after = 0;
  const expected = [];
  for (let i = 0; i < frames.length; i += 2) {
    const { type, page } = frames[i], insight = frames[i + 1];
    assert.equal(type, "PAGE");
    assert.equal(page.runId, runId);
    assert.equal(page.afterSequence, after);
    assert.equal(page.truncated, false);
    for (const chunk of page.chunks) {
      assert.equal(chunk.sequence, ++after);
      expected.push(chunk);
    }
    assert.equal(page.nextSequence, after);
    assert.equal(insight.type, "INSIGHT");
    assert.equal(insight.source, "MATRIX");
    assert.equal(insight.format, "MARKDOWN");
    assert.equal(insight.runId, runId);
    assert.equal(insight.state, "SUCCEEDED");
    assert.equal(insight.throughSequence, after);
    assert.equal(insight.observedAt, page.readAt);
  }
  assert.equal(end.nextSequence, after);
  const summary = panel.locator(`[data-log-insight="MATRIX"][data-through-sequence="${after}"]`);
  await summary.getByRole("heading").waitFor();
  assert.equal(await summary.locator("img,script,iframe,a").count(), 0);
  const actual = await panel.locator("[data-log-sequence]").evaluateAll(rows =>
    rows.map(row => [Number(row.dataset.logSequence), row.dataset.logStep, row.querySelector("pre")?.textContent]));
  assert.ok(actual.length > 0 && actual.length <= expected.length);
  assert.ok(actual.every(([n, kind, value]) => expected[n - 1]?.step.kind === kind && expected[n - 1].content === value));
  assert.equal(actual.at(-1)[0], after);
  await panel.locator('xpath=ancestor::dialog[1]').locator('[data-action="close-log"]').click();
  await panel.waitFor({ state: "detached" });
  if (compact) await target.keyboard.press("Escape");
}

// Check each frozen candidate in the same browser that observed the deployment.
// Validate the actual saved bytes, not the success notification or a fresh export.
async function inspectPublishedInventories(target, projectId, candidates) {
  await openSection(target, "workflows");
  await target.locator('[data-action="project-changes"]').click();
  const project = target.locator(`[data-project-changes="${projectId}"]`);
  await project.locator('[data-search-toggle="flow-search"]').click();
  const path = "/api/platform/devops/v1/projects/" + projectId + "/changes";
  const inventories = new Set();
  for (const candidate of candidates) {
    const { pipelineId, runId, manifestDigest, mergeCommit } = candidate;
    const [result] = await Promise.all([
      target.waitForResponse(r => {
        const u = new URL(r.url());
        return u.pathname === path && u.searchParams.get("q") === runId;
      }),
      project.locator('input[name="flow-search"]').fill(runId)
    ]);
    assert.equal(result.status(), 200);
    const { items } = await result.json();
    assert.equal(items.length, 1);
    assert.equal(items[0].pipelineId, pipelineId);
    assert.equal(items[0].runId, runId);
    await project.locator(`button[data-pipeline-id="${pipelineId}"][data-run-id="${runId}"]`).click();
    await inspectCheckTiming(target, project, path, items[0]);
    await inspectVerificationStream(target, project, runId);
    const [response] = await Promise.all([
      target.waitForResponse(r => {
        const u = new URL(r.url());
        return u.pathname === path + "/" + runId + "/supply-chain" && u.searchParams.get("pipelineId") === pipelineId;
      }),
      project.locator(`section[data-flow-id="${runId}"] button[data-action="supply-chain"]`).click()
    ]);
    assert.equal(response.status(), 200);
    const proof = await response.json();
    assert.equal(proof.manifestDigest, manifestDigest);
    assert.equal(proof.mergeCommit, mergeCommit);
    assert.equal(proof.inputDigest, items[0].inputDigest);
    assert.match(proof.inventory.binaryDigest, /^sha256:[a-f0-9]{64}$/);
    const panel = target.locator('dialog[open] [data-supply-chain="ready"][data-inventory-status="VERIFIED"]');
    await panel.waitFor();
    const [file] = await Promise.all([
      target.waitForEvent("download"),
      panel.locator('button[data-action="download-sbom"]').click()
    ]);
    try {
      assert.equal(file.suggestedFilename(), proof.artifactId + ".cdx.json");
      const bytes = await readFile(await file.path());
      assert.equal("sha256:" + createHash("sha256").update(bytes).digest("hex"), proof.sbomDigest);
      const doc = JSON.parse(bytes.toString("utf8"));
      assert.equal(doc.bomFormat, "CycloneDX");
      assert.equal(doc.specVersion, "1.6");
      assert.equal(doc.metadata.component.version, manifestDigest);
      assert.ok(doc.components.some(c => c.type === "application" && c.version === mergeCommit &&
        c.hashes.some(h => h.alg === "SHA-256" && "sha256:" + h.content === proof.inventory.binaryDigest)));
      inventories.add(proof.sbomDigest);
    } finally {
      await file.delete();
    }
    await inspectDeployedArtifact(target, panel, candidate);
    await target.keyboard.press("Escape");
    await panel.waitFor({ state: "detached" });
  }
  assert.equal(inventories.size, candidates.length);
  return inventories.size;
}

// Use the real graph editor and two independent IAM sessions. Only sanitized
// status, counts and the digest are returned to the CI evidence directory.
async function jointRelease(action, phase) {
  const path = "/api/platform/devops/v1/projects/phase1-project/release-flow";
  const observed = (method) => page.waitForResponse((r) =>
    new URL(r.url()).pathname === path && r.request().method() === method);
  const press = (name) => page.locator('[data-action="' + name + '"]').click();
  const select = (name, value) => page.locator('select[name="' + name + '"]').selectOption(value);
  const accept = async (response, state) => {
    report.execution.releaseStatus = response.status();
    assert.equal(response.status(), 200);
    const result = await response.json();
    assert.equal(result.projectId, "phase1-project");
    assert.equal(result.state, state);
    await page.locator('[data-release-state="' + state + '"]').waitFor();
    report.execution.releaseState = state;
    return result;
  };
  const command = async (name, state, reason) => {
    phase("release-" + name);
    const send = async () => {
      await press(name);
      if (name === "SAVE") return;
      if (name === "START") {
        const now = Date.now();
        const utc = (delta) => new Date(now + delta).toISOString().slice(0, 16);
        await page.locator('[name="plan-release"]').fill("checkout-1");
        await page.locator('[name="plan-opens-at"]').fill(utc(-300000));
        await page.locator('[name="plan-closes-at"]').fill(utc(7200000));
        await press("load-plan");
        await page.locator('[data-plan-check="ready"]').waitFor();
        assert.equal(await page.locator('[data-plan-requirement]').count(), 1);
      }
      if (reason) await page.locator('input[name="release-reason"]').fill(reason);
      await page.locator('[data-confirm="' + name + '"]').click();
    };
    const [response] = await Promise.all([observed("POST"), send()]);
    return accept(response, state);
  };
  phase("open-" + action);
  if (action === "compose-arm") {
    await page.evaluate(() => {
      window.blockedCanvasStyles = 0;
      document.addEventListener("securitypolicyviolation", (event) => {
        if (event.effectiveDirective.startsWith("style-src")) window.blockedCanvasStyles++;
      });
    });
  }
  let task;
  if (action === "compose-approve") {
    phase("review-frozen-batch");
    const [reply] = await Promise.all([
      page.waitForResponse((r) => new URL(r.url()).pathname === "/api/platform/devops/v1/projects/phase1-project/release-review" &&
        r.request().method() === "GET"),
      press("project-review")
    ]);
    assert.equal(reply.status(), 200);
    task = await reply.json();
    assert.equal(task.projectId, "phase1-project");
    assert.equal(task.status, "READY");
    assert.equal(task.flow.state, "WAITING_APPROVAL");
    assert.equal(task.version, task.flow.version);
    await page.locator('[data-review-status="READY"]').waitFor();
    assert.equal(await page.locator("details[data-pipeline-id]").count(), task.flow.candidates.length);
  }
  if (!task) await openSection(page, "workflows");
  const [response] = await Promise.all([observed("GET"), press(task ? "review-compose" : "compose")]);
  const states = { "compose-arm":"EMPTY", "compose-prepare":"ARMED", "compose-plan":"ARMED", "compose-start":"ARMED", "compose-approve":"WAITING_APPROVAL",
    "compose-release":"APPROVED", "compose-verify":"SUCCEEDED", "compose-accept":"SUCCEEDED" };
  const view = await accept(response, states[action]);
  if (task) {
    assert.equal(view.version, task.version);
    assert.equal(view.digest, task.flow.digest);
    assert.equal(view.expiresAt, task.flow.expiresAt);
    assert.deepEqual(view.candidates, task.flow.candidates);
    assert.deepEqual(view.plan, task.flow.plan);
    assert.equal(task.flow.planStatus, "OPEN");
  }
  const ids = ["freight-pipeline", "packing-pipeline", "tax-pipeline"];
  if (action === "compose-arm") {
    phase("connect-repositories");
    await page.setViewportSize({ width: 1720, height: 960 });
    await page.locator('[data-template="conditional"]').click();
    const pick = (value) => select("selected-node", value);
    await pick("retry");
    await select("node-condition", "ALL_FIRST_PASS");
    await page.locator('[data-add="VERIFY"]').click();
    await select("next-node", "retry");
    for (const n of ["verify1", "verify2", "verify3"]) {
      await pick(n);
      await select("node-pipeline", "");
    }
    for (const [i, id] of ids.entries()) {
      await pick("verify" + (i + 1));
      await select("node-pipeline", id);
    }
    phase("drag-release-node");
    const node = page.locator('button[data-node-id="verify1"][data-editable="true"]');
    await node.scrollIntoViewIfNeeded();
    const box = await node.boundingBox();
    const x = box.x + box.width / 2, y = box.y + box.height / 2;
    await page.mouse.move(x, y);
    await page.mouse.down();
    await page.mouse.move(x + 34, y + 20, { steps: 8 });
    await page.mouse.up();
    const moved = await node.boundingBox();
    assert.ok(Math.abs(moved.x - box.x) > 5 || Math.abs(moved.y - box.y) > 5);
    await page.locator('[name="plan-required"]').check();
    const draft = await command("SAVE", "DRAFT");
    const active = await command("ACTIVATE", "ARMED");
    assert.equal(await page.evaluate(() => window.blockedCanvasStyles), 0);
    assert.deepEqual(active.graph, draft.graph);
    assert.equal(active.graph.planRequired, true);
    assert.deepEqual(active.candidates.map((r) => r.pipelineId).sort(), ids);
    assert.ok(active.candidates.every((r) => r.phase === "NONE"));
    phase("release-armed");
    return;
  }
  assert.deepEqual(view.candidates.map((r) => r.pipelineId).sort(), ids);
  assert.equal(new Set(view.candidates.map((r) => r.manifestDigest)).size, 3);
  assert.ok(view.candidates.some((r) => r.attempt > 1));
  for (const c of view.candidates) {
    assert.equal(c.phase, ["compose-verify", "compose-accept"].includes(action) ? "DEPLOYED" : "PUBLISHED");
    assert.match(c.manifestDigest, /^sha256:[a-f0-9]{64}$/);
    assert.equal(c.deploymentId, c.pipelineId.replace("-pipeline", "-deploy"));
  }
  assert.equal(view.graph.planRequired, true);
  if (action === "compose-prepare" || action === "compose-plan") {
    await press("back");
    await checkoutRequirement(action === "compose-prepare" ? "SAVE" : "APPROVE", view.candidates, phase);
    phase(action);
    return;
  }
  const checkPlan = async (batch) => {
    assert.equal(batch.plan.release, "checkout-1");
    assert.equal(batch.plan.requirements.length, 1);
    assert.match(batch.plan.requirements[0].id, /^[a-z0-9][a-z0-9-]{0,47}$/);
    assert.equal(batch.plan.requirements[0].version, 2);
    assert.equal(batch.expiresAt, batch.plan.closesAt);
    const status = batch.state === "SUCCEEDED" ? "COMPLETED" : "OPEN";
    assert.equal(batch.planStatus, status);
    await page.locator('[data-plan-status="' + status + '"]').first().waitFor();
    report.execution.planStatus = status;
    report.execution.reviewedVersion = batch.plan.requirements[0].version;
  };
  // A preview must reread the same batch and retrieve only the selected
  // instance. A healthy-looking row cannot stand in for deployment evidence.
  if (action === "compose-start" || action === "compose-verify") {
    const deployed = action === "compose-verify";
    const requests = [];
    const observe = request => {
      const url = new URL(request.url());
      if (url.pathname.endsWith("/release-impact")) requests.push(request.method() + " " + url.pathname + url.search);
    };
    page.on("request", observe);
    for (const candidate of view.candidates) {
      const item = page.locator(`details[data-pipeline-id="${candidate.pipelineId}"]`);
      const toggle = item.locator(":scope > summary");
      await toggle.click();
      const target = "/api/platform/paas/v1/deployments/" + candidate.deploymentId + "/release-impact";
      const [flowReply, impactReply] = await Promise.all([
        observed("GET"), page.waitForResponse(r => new URL(r.url()).pathname === target),
        item.locator('button[data-action="release-impact"]').click()
      ]);
      const reread = await accept(flowReply, view.state);
      assert.equal(reread.version, view.version);
      assert.equal(reread.digest, view.digest);
      assert.deepEqual(reread.candidates, view.candidates);
      assert.equal(impactReply.status(), 200);
      const evidence = await impactReply.json();
      assert.equal(evidence.applicationId, candidate.applicationId);
      assert.equal(evidence.deploymentId, candidate.deploymentId);
      assert.equal(evidence.generation, deployed ? candidate.handoff.generation : candidate.generation);
      assert.equal(evidence.resourceVersion, deployed ? candidate.handoff.observedResourceVersion : candidate.resourceVersion);
      const component = evidence.components.find(c => c.name === candidate.component);
      assert.ok(component);
      if (deployed) {
        assert.equal(evidence.revisionId, candidate.handoff.applicationRevisionId);
        assert.equal(component.artifactDigest, candidate.manifestDigest);
      }
      const details = page.locator(`dialog[open] [data-release-impact="${candidate.pipelineId}"][data-impact-status="ready"]`);
      await details.locator(`[data-impact-comparison="${deployed ? "deployed" : "original"}"]`).waitFor();
      await details.locator('[data-impact-scope="unknown"]').waitFor();
      await details.locator("details > summary").click();
      await details.getByText(evidence.digest, { exact: true }).waitFor();
      await page.keyboard.press("Escape");
      await details.waitFor({state:"detached"});
      await toggle.click();
    }
    page.off("request", observe);
    assert.deepEqual(requests, view.candidates.map(c => "GET /api/platform/paas/v1/deployments/" + c.deploymentId + "/release-impact"));
    report.execution.impactChecks = requests.length;
  }
  if (action !== "compose-start") await checkPlan(view);
  if (action === "compose-start") {
    for (const id of ids) {
      const held = await page.evaluate(async (id) => {
        const transport = { "Matrix-Browser-Transport": "cookie" };
        const session = await (await fetch("/api/iam/v1/auth/browser-session", { headers: transport })).json();
        const r = await fetch("/api/platform/devops/v1/pipelines/" + id + "/delivery?view=workbench",
          { headers: { ...transport, Authorization: "MatrixSession " + session.browserCredential } });
        const data = await r.json();
        return r.ok && data.deploymentHeld && data.flows.some((f) => f.runId === data.deliveries[0].candidate.runId &&
          f.reason === "JOINT_RELEASE_PENDING" && f.stages.some((s) => s.key === "DEPLOY" && s.state === "BLOCKED"));
      }, id);
      assert.ok(held);
    }
    const pending = await command("START", "WAITING_APPROVAL");
    await checkPlan(pending);
    assert.deepEqual(pending.candidates, view.candidates);
    assert.equal(pending.steps.filter((s) => s.state === "SUCCEEDED").length, 4);
    assert.equal(pending.steps.find((s) => s.nodeId === "stop").state, "SKIPPED");
    phase("reject-self-approval");
    for (const decision of ["APPROVE", "REJECT"]) {
      assert.ok(await page.locator('[data-release-state="WAITING_APPROVAL"] button[data-action="' + decision + '"]').isDisabled());
    }
    const denied = await page.evaluate(async ({ path, expectedVersion, digest }) => {
      const transport = { "Matrix-Browser-Transport": "cookie" };
      const session = await (await fetch("/api/iam/v1/auth/browser-session", { headers: transport })).json();
      const r = await fetch(path, {method:"POST", headers: { ...transport, Authorization:"MatrixSession " + session.browserCredential,
        "Content-Type":"application/json", "Idempotency-Key":crypto.randomUUID() },
        body: JSON.stringify({ action:"APPROVE",expectedVersion,digest,reason:"self review" }) });
      return r.status;
    }, {path,expectedVersion:pending.version,digest:pending.digest});
    assert.equal(denied, 403);
    report.execution.selfApproval = denied;
    report.execution.batch = pending.digest;
  } else if (action === "compose-approve") {
    const approved = await command("APPROVE", "APPROVED", "Verified all three OCI receipts after VM failover");
    assert.ok(approved.approvedBy && approved.approvedBy !== approved.startedBy && approved.approvedBy !== approved.author);
    assert.equal(approved.digest, view.digest);
    assert.equal(approved.version, view.version + 1);
    report.execution.batch = approved.digest;
  } else if (action === "compose-release") {
    const released = await command("RELEASE", "RELEASING");
    assert.equal(released.digest, view.digest);
    report.execution.batch = released.digest;
  } else {
    assert.ok(["compose-verify", "compose-accept"].includes(action));
    assert.equal(view.steps.filter((s) => s.state === "SUCCEEDED").length, 6);
    assert.equal(view.steps.filter((s) => s.state === "SKIPPED").length, 1);
    report.execution.batch = view.digest;
    report.execution.members = view.candidates.length;
    report.execution.manifests = view.candidates.map((c) => c.manifestDigest).sort();
  }
  if (action === "compose-verify") {
    await press("back");
    report.execution.inventoryChecks = await inspectPublishedInventories(page, view.projectId, view.candidates);
  }
  if (action === "compose-accept") {
    await press("back");
    await checkoutRequirement("ACCEPT", view.candidates, phase);
    const [current] = await Promise.all([observed("GET"), (async () => {
      await press("back");
      await press("back");
      await openSection(page, "workflows");
      await press("compose");
    })()]);
    const completed = await accept(current, "SUCCEEDED");
    assert.equal(completed.digest, view.digest);
    assert.deepEqual(completed.plan, view.plan);
    await checkPlan(completed);
  }
  phase(action);
}

async function openDeliveryProduct(target) {
  const directory = target.locator('#console-product-navigation a[href="/console/?view=products"]:visible').first();
  await directory.waitFor();
  const routeRequests = [];
  const trackRoute = request => {
    const url = new URL(request.url());
    if (url.origin === origin && url.pathname.startsWith("/console/") &&
        (request.isNavigationRequest() || url.searchParams.has("_rsc"))) routeRequests.push(url.pathname);
  };
  target.on("request", trackRoute);
  // Layout shifts following a click are excluded from CLS. Sample the actual
  // workspace inset through both transitions, including intermediate frames.
  const capture = await target.evaluateHandle(() => {
    const offsets = [];
    // The member and installed products are fixed for this scenario. Compare
    // the actual row, glyph and label, not just the width of the outer shell.
    const nodes = new WeakMap();
    let serial = 0;
    function positions() {
      const rows = document.querySelectorAll("#console-product-navigation nav :is(a[href], button, p)");
      return Array.from(rows, row => {
        if (!nodes.has(row)) nodes.set(row, ++serial);
        const coords = [row, row.querySelector("svg"), row.children[1]].flatMap(element => {
          const box = element?.getBoundingClientRect();
          return box ? [box.x, box.y] : [];
        });
        return { node: nodes.get(row), href: row.getAttribute("href"), coords };
      });
    }
    const baseline = positions();
    let moved;
    let loadingStripe = false;
    let frame;
    function record() {
      if (!moved && !new URLSearchParams(location.search).has("service")) {
        const current = positions();
        if (baseline.length !== current.length || baseline.some(({ node, href, coords }, i) =>
          current[i].node !== node || current[i].href !== href || current[i].coords.length !== coords.length ||
          coords.some((n, j) => Math.abs(current[i].coords[j] - n) > 1))) moved = { baseline, current };
      }
      const main = document.querySelector("main");
      const body = main?.querySelector("[data-page-scroll]");
      if (!body) return;
      const box = body.getBoundingClientRect();
      // An overlay can flash above the scroll area without shifting any rows.
      if (body.parentElement && !loadingStripe) {
        loadingStripe = ["::before", "::after"].some(pseudo => {
          const edge = getComputedStyle(body.parentElement, pseudo);
          return edge.content !== "none" && edge.top === "0px" && Number(edge.opacity) > 0 &&
            parseFloat(edge.width) >= box.width * 0.9 && parseFloat(edge.height) <= 4;
        });
      }
      const style = getComputedStyle(body);
      const x = box.left + parseFloat(style.paddingLeft);
      const y = box.top + parseFloat(style.paddingTop);
      if (offsets.at(-1)?.x !== x || offsets.at(-1)?.y !== y) offsets.push({ x, y });
    }
    function sample() {
      record();
      frame = requestAnimationFrame(sample);
    }
    sample();
    return () => {
      cancelAnimationFrame(frame);
      record();
      return { offsets, rows: baseline.length, moved, loadingStripe };
    };
  });
  const home = target.locator('#console-product-navigation a[href="/console/"]:visible').first();
  const product = target.locator('main a[href="/console/?service=devops"]:visible').first();
  // Cross a page boundary as well as changing query parameters. The visual
  // selection precedes the committed page, which owns aria-current.
  await target.locator('#console-product-navigation a[href="/console/access/sessions/"]:visible').first().click();
  await target.waitForURL(origin + "/console/access/sessions/");
  await target.locator('#console-product-navigation a[href="/console/access/sessions/"][aria-current="page"]').waitFor();
  await home.click();
  await target.waitForURL(origin + "/console/");
  await target.locator('#console-product-navigation a[href="/console/"][aria-current="page"]').waitFor();
  for (let visit = 0; visit < 3; visit++) {
    if (visit) {
      await home.click();
      await target.waitForURL(origin + "/console/");
    }
    await directory.click();
    await target.waitForURL(origin + "/console/?view=products");
    await product.waitFor();
  }
  await product.click();
  await target.waitForURL((url) => url.searchParams.get("service") === "devops");
  await target.locator("[data-my-work], [data-project-directory=ready]").first().waitFor();
  target.off("request", trackRoute);
  assert.deepEqual(routeRequests, [], "Workspace selection must not fetch another document or server-component route");
  const { offsets, rows, moved, loadingStripe } = await capture.evaluate(finish => finish());
  await capture.dispose();
  assert.equal(loadingStripe, false, "Navigation painted a loading stripe under the header");
  assert.ok(rows > 0, "Missing workspace navigation");
  assert.equal(moved, undefined, `Portal sidebar moved or remounted: ${JSON.stringify(moved)}`);
  for (const axis of ["x", "y"]) {
    const values = offsets.map(point => point[axis]);
    assert.ok(values.length && Math.max(...values) - Math.min(...values) <= 1,
      `Workspace moved on ${axis} during catalog and DevOps navigation (CSS px): ${values.join(" → ")}`);
  }
  if (process.env.MATRIX_CONSOLE_ACTION === "compose-approve") {
    await target.locator('[data-inbox="ready"] [data-work-review="phase1-project"]').waitFor();
  }
  if (process.env.MATRIX_CONSOLE_ACTION === "compose-release") {
    const desk = target.locator('[data-inbox="ready"]');
    await desk.waitFor();
    const releases = desk.locator('[data-work-tab="releases"]');
    if (await releases.count()) await releases.click();
    await desk.locator('[data-work-release="phase1-project"]').waitFor();
    assert.equal(await desk.locator('[data-work-review="phase1-project"]').count(), 0);
  }
  await openSection(target, "projects");
  await target.locator('button[data-action="projects"]').click();
  if (!["enroll", "create"].includes(process.env.MATRIX_CONSOLE_ACTION)) await enterDeliveryProject(target);
}
async function enterDeliveryProject(target) {
  await target.locator('button[data-enter-project="phase1-project"]').click();
  await waitForDeliveryProject(target);
}
async function waitForDeliveryProject(target) {
  await target.locator('[data-project-home] [data-directory="pipelines"][data-state="ready"]').waitFor({ state: "attached" });
  await target.locator('[data-project-home] [data-directory="source-connections"][data-state="ready"]').waitFor({ state: "attached" });
}
async function openInstalledProducts() {
  await page.locator('a[href="/console/?view=products"]:visible').first().click();
  await page.waitForURL(origin + "/console/?view=products");
}
// Keep the signed-in reader independent of the installer. Only the two
// empty synchronization files and aggregate counts leave the session.
async function observeDirectoryChange() {
  const product = process.env.MATRIX_DYNAMIC_SERVICE.toLowerCase().replaceAll("_", "-");
  const previous = mode === "directory-rollback" ? "v1.3.1" : "v1.3.0";
  const committed = mode === "directory-upgrade" ? "v1.3.1" : "v1.3.0";
  const signal = path.join(path.dirname(retentionPath), mode);
  const samples = report.directoryReads = { before: 0, paused: 0, restored: 0 };
  const runtime = (id) => ["application-paas", "devops"].includes(id) ? id : "managed";
  let baseline;
  for (;;) {
    // Sample after the command exits as well, including after compensation.
    const finished = existsSync(signal + ".done");
    const list = await page.evaluate(async () => {
      const headers = { "Matrix-Browser-Transport": "cookie" };
      const session = await fetch("/api/iam/v1/auth/browser-session", { headers });
      if (session.status !== 200) throw new Error("missing session");
      headers.Authorization = "MatrixSession " + (await session.json()).browserCredential;
      const result = await fetch("/api/platform/v1/installed-products", { headers, cache: "no-store" });
      if (result.status !== 200 || !result.headers.get("cache-control")?.split(/,\s*/).includes("no-store")) {
        throw new Error("directory unavailable");
      }
      return result.json();
    });
    assert.deepEqual(list.products, []);
    const changing = Object.hasOwn(list, "pausedServices");
    const active = list.services ?? [];
    const paused = changing ? list.pausedServices : [];
    const all = [...active, ...paused].sort((a, b) => a.id.localeCompare(b.id));
    if (!baseline) {
      assert.ok(!changing && all.some(entry => entry.id === product));
      baseline = all;
    }
    const phase = changing ? "paused" : samples.paused ? "restored" : "before";
    if (changing) {
      assert.equal(samples.restored, 0);
      assert.ok(paused.some(entry => entry.id === product));
      assert.ok(paused.every(entry => runtime(entry.id) === runtime(product)));
      assert.ok(active.every(entry => runtime(entry.id) !== runtime(product)));
    }
    const version = phase === "restored" ? committed : previous;
    assert.deepEqual(all, baseline.map(entry => entry.id === product ? { ...entry, version } : entry));
    samples[phase]++;
    if (finished) {
      assert.ok(samples.paused > 0 && phase === "restored");
      return;
    }
    if (samples.before === 1 && !samples.paused) {
      await writeFile(signal + ".ready", "", { flag: "wx", mode: 0o600 });
    }
    await delay(500);
  }
}

const origin = process.env.MATRIX_PHASE1_EDGE || "http://127.0.0.1:8080";
const products = (redisOnly ? [{ id: "redis", name: "Redis 接入示例" }] : firstUse || controlPlane ? [] : [
  { id: "elasticsearch", name: "Elasticsearch 接入示例" },
  { id: "logstash", name: "Logstash 接入示例" },
  { id: "kibana", name: "Kibana 接入示例" },
  { id: "redis", name: "Redis 接入示例" },
]).map((product) => ({ ...product, instance: `handbook-browser-${product.id}` }));
const report = {
  kind: controlPlane ? "matrix-control-plane-browser-acceptance-v1" : "matrix-signed-product-browser-acceptance-v1",
  status: "FAILED",
  startedAt: new Date().toISOString(),
  completedAt: null,
  stage: "private-input",
  checks: [],
  ...(controlPlane ? { tenantRequests: 0 } : {}),
  ...(redisOnly ? { selection: "redis" } : {}),
  pageErrors: 0,
  serverErrors: 0,
  observedFailurePhase: null,
  failure: null,
};
let browser;
let page;
let password;
let replacementPassword;

async function step(name, action) {
  report.stage = name;
  process.stdout.write(JSON.stringify({ browserStage: name }) + "\n");
  await action();
  report.checks.push(name);
}

async function visit(product, view = "") {
  // Follow the launcher and sidebar as a user. Reload persistence has its own
  // authority-bound gate below; navigation must not manufacture another login.
  await closeWorkspace();
  const productPath = `/console/products/${product.id}/`;
  if (!new URL(page.url()).pathname.startsWith(productPath)) {
    await page.getByRole("button", { name: "打开产品与服务", exact: true }).click();
    const launcher = page.getByRole("dialog", { name: "云产品入口", exact: true });
    await launcher.getByRole("searchbox", { name: "搜索产品与服务", exact: true }).fill(product.id);
    await launcher.locator(`a[href="${productPath}"]`).click();
    await page.waitForURL(`${origin}${productPath}`);
    await launcher.waitFor({ state: "detached" });
  }
  const destination = `${productPath}${view ? `${view}/` : ""}`;
  if (new URL(page.url()).pathname !== destination) {
    await page.locator("#console-product-navigation").locator(`a[href="${destination}"]`).click();
    await page.waitForURL(`${origin}${destination}`);
  }
  assert.equal(await page.locator("#login-form").count(), 0);
  if (view === "instances" && await detail().isVisible()) {
    await detail().getByRole("button", { name: "返回服务实例", exact: true }).click();
  }
}

async function closeWorkspace() {
  const close = page.locator("#console-workspace").getByRole("button", { name: "关闭上下文面板", exact: true });
  if (await close.isVisible()) {
    await close.click();
    await close.waitFor({ state: "hidden" });
  }
}

async function readQuota(purchased, used, available) {
  for (const [label, count] of [["已激活", purchased], ["使用中", used], ["可用", available]]) {
    await waitText(page.locator("small").filter({ hasText: new RegExp(`^${label}$`) }).locator("..").locator("strong"), String(count));
  }
}

async function choose(label, option) {
  await page.getByRole("combobox", { name: label, exact: true }).click();
  await page.getByRole("option", { name: option }).click();
}

async function waitText(locator, expected, timeout = 30_000) {
  await locator.waitFor({ state: "visible", timeout });
  const deadline = Date.now() + timeout;
  let lastObservedPhase = null;
  while (Date.now() < deadline) {
    const text = (await locator.innerText()).trim();
    if (text === expected) return;
    if (["排队中", "安装中", "就绪", "安装失败", "回滚失败", "等待终止", "终止中", "终止失败", "已终止"].includes(text)) {
      lastObservedPhase = text;
    }
    if (["安装失败", "回滚失败", "终止失败"].includes(text)) {
      report.observedFailurePhase = text;
      throw new Error("terminal-phase");
    }
    await delay(500);
  }
  report.observedFailurePhase = lastObservedPhase;
  throw new Error("observation-timeout");
}

function detail() {
  return page.locator('section[aria-labelledby="managed-service-installation-detail-title"]');
}

function installationRow(product) {
  return page.getByRole("table", { name: "服务实例列表", exact: true }).getByRole("row")
    .filter({ has: page.getByRole("button", { name: product.name, exact: true }) });
}

async function verifyIdentifier(label, expected) {
  const information = detail().getByRole("complementary", { name: "实例信息", exact: true });
  const value = information.getByText(label, { exact: true }).locator("..").locator("dd");
  await value.waitFor({ state: "visible" });
  const summary = value.locator("details:not([open]) > summary");
  if (await summary.count()) await summary.click();
  await value.getByText(expected, { exact: true }).waitFor({ state: "visible" });
}

function lifecyclePhase() {
  return detail().getByRole("article", { name: "实例生命周期", exact: true }).locator("header [data-status]");
}

function endpointValue() {
  return detail().getByRole("article")
    .filter({ has: page.getByRole("heading", { name: "端点", exact: true }) }).locator("code");
}

async function screenshot(product, state) {
  assert.equal(new URL(page.url()).origin, origin);
  assert.equal(new URL(page.url()).pathname, `/console/products/${product.id}/instances/`);
  assert.equal(await page.locator('input[type="password"]:visible').count(), 0);
  assert.equal((await page.locator("body").innerText()).includes(password), false);
  await page.screenshot({ path: path.join(evidencePath, `${product.id}-${state}.jpg`), type: "jpeg", quality: 80, fullPage: true });
}

async function readInstance(product, phase) {
  await visit(product, "instances");
  const row = installationRow(product);
  await waitText(row.locator('td[data-label="状态"] [data-status]'), phase, 210_000);
  if (mode === "redis-closed") {
    assert.equal(await page.getByRole("button", { name: "安装服务", exact: true }).count(), 0);
  }
  await row.getByRole("button", { name: product.name, exact: true }).click();
  await verifyIdentifier("实例 ID", product.instance);
  await waitText(lifecyclePhase(), phase);
}

try {
  assert.ok(process.argv.length === 5 || (process.argv.length === 6 && (firstUse || controlPlane || redisOnly)));
  assert.equal(process.platform, "linux");
  assert.equal(new URL(origin).hostname, "127.0.0.1");
  assert.ok(["http:", "https:"].includes(new URL(origin).protocol));
  assert.ok(path.isAbsolute(retentionPath) && path.isAbsolute(playwrightPath) && path.isAbsolute(evidencePath));
  const file = await open(retentionPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = await file.stat();
    assert.ok(info.isFile() && info.uid === process.getuid() && (info.mode & 0o777) === 0o600 && info.size <= 65_536);
    const contents = await file.readFile();
    try {
      const retained = JSON.parse(contents.toString("utf8"));
      assert.equal(typeof retained.AdministratorPassword, "string");
      const decoded = Buffer.from(retained.AdministratorPassword, "base64");
      try {
        assert.ok(decoded.length >= 12 && decoded.length <= 128);
        password = decoded.toString("utf8");
      } finally { decoded.fill(0); }
      if (firstUse) {
        const replacement = Buffer.from(retained.NewPassword, "base64");
        try {
          assert.ok(replacement.length >= 12 && replacement.length <= 128);
          replacementPassword = replacement.toString("utf8");
        } finally { replacement.fill(0); }
      }
    } finally { contents.fill(0); }
  } finally { await file.close(); }
  await mkdir(evidencePath, { mode: 0o700 });

  await step("browser-launch", async () => {
    const { chromium } = await import(pathToFileURL(playwrightPath).href);
    const args = ["--no-sandbox", "--disable-dev-shm-usage"];
    if (new URL(origin).protocol === "https:") {
      // Trust only this run's disposable certificate, not all HTTPS errors.
      const certificate = new X509Certificate(await readFile(process.env.SSL_CERT_FILE));
      const spki = certificate.publicKey.export({ type: "spki", format: "der" });
      args.push(`--ignore-certificate-errors-spki-list=${createHash("sha256").update(spki).digest("base64")}`);
    }
    browser = await chromium.launch({ channel: "chromium", headless: true, args });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: "zh-CN" });
    page = await context.newPage();
    page.setDefaultTimeout(30_000);
    page.setDefaultNavigationTimeout(30_000);
    if (controlPlane) page.on("request", (request) => {
      const url = new URL(request.url());
      if (url.origin === origin && /^\/api\/(paas|devops|managed-services)\//.test(url.pathname)) report.tenantRequests += 1;
    });
    page.on("pageerror", () => { report.pageErrors += 1; });
    page.on("response", (response) => {
      if (new URL(response.url()).origin === origin && response.status() >= 500) report.serverErrors += 1;
    });
  });
  await step(firstUse ? "initial-administrator-ui-login" : "retained-administrator-ui-login", async () => {
    await page.goto(`${origin}/console/`);
    await page.locator("#login-name").fill("admin");
    await page.locator("#login-password").fill(password);
    await page.getByRole("button", { name: "登录控制台", exact: true }).click();
    await page.waitForURL(`${origin}/console/`);
    await page.locator("#login-form").waitFor({ state: "detached" });
  });

  if (firstUse) {
    await step("first-password-change-enters-console", async () => {
      const form = page.locator("#password-change-form");
      await form.locator('[name="currentPassword"]').fill(password);
      await form.locator('[name="newPassword"]').fill(replacementPassword);
      await form.locator('[name="confirmedPassword"]').fill(replacementPassword);
      await form.getByRole("button", { name: "保存并进入控制台", exact: true }).click();
      await form.waitFor({ state: "detached" });
      await signedIn(page).waitFor();
      assert.equal(await page.locator("#login-form").count(), 0);
      password = replacementPassword;
      replacementPassword = undefined;
      assert.equal(await page.locator('input[type="password"]:visible').count(), 0);
      assert.equal((await page.locator("body").innerText()).includes(password), false);
      await page.screenshot({ path: path.join(evidencePath, "https-first-use-console.jpg"), type: "jpeg", quality: 80, fullPage: true });
    });
    await step("administrator-ui-logout", async () => {
      await signedIn(page).click();
      await page.getByRole("menuitem", { name: "注销并撤销 IAM 会话", exact: true }).click();
      await page.locator("#login-form").waitFor();
      await page.reload();
      await page.locator("#login-form").waitFor();
    });
    await step("new-password-ui-relogin", async () => {
      await page.locator("#login-name").fill("admin");
      await page.locator("#login-password").fill(password);
      await page.getByRole("button", { name: "登录控制台", exact: true }).click();
      await page.locator("#login-form").waitFor({ state: "detached" });
      await signedIn(page).waitFor();
      assert.equal(await page.locator("#password-change-form").count(), 0);
    });
  }

  await step("same-session-reload-and-new-tab", async () => {
    const current = async (target) => target.evaluate(async () => {
      const response = await fetch("/api/iam/v1/auth/browser-session", { headers: { "Matrix-Browser-Transport": "cookie" } });
      const body = await response.json();
      if (response.status !== 200 || typeof body.session?.id !== "string" || Object.hasOwn(body, "credential")) throw new Error("Invalid browser session restoration");
      return body.session.id;
    });
    await signedIn(page).waitFor();
    const original = await current(page);
    const secure = new URL(origin).protocol === "https:";
    const cookie = (await page.context().cookies(origin)).find((value) => value.name === (secure ? "__Host-matrix-session" : "matrix-session"));
    assert.equal(cookie?.httpOnly, true);
    assert.equal(cookie?.secure, secure);
    assert.equal(cookie?.sameSite, "Lax");
    assert.equal(cookie?.path, "/");
    assert.ok(cookie.expires > Date.now() / 1000);
    await page.reload();
    await signedIn(page).waitFor();
    assert.equal(await current(page), original);
    assert.equal(await page.evaluate(() => [...Object.values(localStorage), ...Object.values(sessionStorage)].some((value) => /mx1\.[A-Za-z0-9_-]{43}/.test(value))), false);
    const sibling = await page.context().newPage();
    try {
      await sibling.goto(`${origin}/console/`);
      await signedIn(sibling).waitFor();
      assert.equal(await current(sibling), original);
    } finally { await sibling.close(); }
  });

  if (dynamicService) {
    await step("live-admission-and-tenant-authority", async () => {
      const closed = ["dynamic-closed", "dynamic-terminate", "dynamic-maintained", "dynamic-reattached"].includes(mode);
      const version = mode === "dynamic-upgrade" ? "v1.3.1" : "v1.3.0";
      const product = process.env.MATRIX_DYNAMIC_SERVICE.toLowerCase().replaceAll("_", "-");
      assert.ok(["application-paas", "devops", "mysql", "postgresql", "rabbitmq", "elasticsearch", "logstash", "kibana", "redis", "gitea", "keycloak", "zot"].includes(product));
      await openInstalledProducts();
      await page.locator("main").getByText(product, { exact: true }).first().waitFor();
      const replaySource = process.env.MATRIX_REPLAY_SOURCE;
      if (replaySource) {
        assert.equal(product, "devops");
        assert.match(replaySource, /^pipeline-run-[a-f0-9]{48}$/);
      }
      const composed = process.env.MATRIX_COMPOSE_DELIVERY === "1";
      const hostingInstalled = process.env.MATRIX_CONSOLE_HOSTING === "1";
      const { receipt, ...facts } = await page.evaluate(async ({ product, mode, closed, version, composed, replaySource, hostingInstalled }) => {
        const transport = { "Matrix-Browser-Transport": "cookie" };
        const restore = await fetch("/api/iam/v1/auth/browser-session", { headers: transport });
        const session = await restore.json();
        const headers = { ...transport, Authorization: "MatrixSession " + session.browserCredential };
        const root = "/api/platform/managed-services/v1/";
        const result = { stage: "authority", status: 0 };
        const demand = (condition) => { if (!condition) throw new Error("unexpected result"); };
        try {
          demand(restore.status === 200);
          const shell = await fetch("/api/platform/v1/installed-products", { headers });
          const list = await shell.json();
          const ids = composed ? (product === "devops" ? ["devops","gitea","zot"] : ["gitea","zot"]) :
            product === "kibana" ? ["elasticsearch", product] : [product];
          if (hostingInstalled) ids.push("application-paas");
          demand(shell.status === 200 && list.products.length === 0 && list.services?.length === ids.length);
          for (const id of ids) {
            const entry = list.services.find((item) => item.id === id);
            demand(entry?.version === (id === product ? version : "v1.3.0") && entry.salesClosed === (id === product && closed));
          }
          const verifyDenied = async (url) => {
            // Prove an authenticated, ungranted identity cannot read the
            // administrator's resource. Keep both sessions inside Chromium.
            const iam = async (route, expected, auth, payload) => {
              result.stage = "restricted-" + route.split("/").pop();
              const response = await fetch("/api/iam/v1/" + route, {
                method: "POST", headers: { ...auth, "Content-Type": "application/json" },
                credentials: auth === headers ? "same-origin" : "omit", body: JSON.stringify(payload)
              });
              result.status = response.status;
              demand(response.status === expected);
              return response.json();
            };
            const random = () => "Mx1!" + crypto.randomUUID() + "-z9Q";
            const initial = random(), updated = random();
            const account = await iam("users", 201, headers, {
              loginName: "isolated", displayName: "Product acceptance", initialPassword: initial,
              permissionBoundary: null, requestId: "live-create-reader"
            });
            const loginName = account.loginName + "@" + account.accountId;
            const first = await iam("auth/login", 200, {}, { loginName, password: initial, requestId: "live-reader-first" });
            await iam("auth/password", 200, { Authorization: "Bearer " + first.credential }, {
              currentPassword: initial, newPassword: updated, requestId: "live-reader-change"
            });
            const user = await iam("auth/login", 200, {}, { loginName, password: updated, requestId: "live-reader-login" });
            demand(!user.mustChangePassword && Boolean(user.credential) && user.session.principalId === account.id);
            result.stage = "restricted-instance";
            const denied = await fetch(url, { credentials: "omit", headers: { Authorization: "Bearer " + user.credential } });
            result.status = denied.status;
            demand(denied.status === 403);
            if (product === "devops") {
              const endpoints = ["devops/v1/projects", "devops/v1/pipelines", "devops/v1/source-connections"];
              if (hostingInstalled) endpoints.push("paas/v1/deployments");
              for (const path of endpoints) {
                const restricted = await fetch("/api/platform/" + path, {
                  credentials: "omit", headers: { Authorization: "Bearer " + user.credential }
                });
                demand(restricted.status === 403);
              }
              result.ungrantedDiscoveryDenied = endpoints.length;
            }
            result.ungrantedIdentityDenied = true;
          };
          if (product === "application-paas" || product === "devops") {
            const hosting = product === "application-paas";
            const url = "/api/platform/" + (hosting ? "paas/v1/deployments/phase1-deployment" : "devops/v1/pipelines/phase1-pipeline");
            demand((await fetch(url)).status === 401);
            demand((await fetch(root + "services", { headers })).status === (composed ? 200 : 404));
            if (mode !== "dynamic-order") {
              result.stage = "existing-work";
              const response = await fetch(url, { headers });
              result.status = response.status;
              demand(response.status === 200);
              const item = await response.json();
              demand(item.metadata.id === (hosting ? "phase1-deployment" : "phase1-pipeline"));
              if (mode === "dynamic-closed") await verifyDenied(url);
              if (replaySource) {
                const runs = "/api/platform/devops/v1/runs/";
                const read = async (id) => {
                  demand(/^pipeline-run-[a-f0-9]{48}$/.test(id));
                  const response = await fetch(runs + id, { headers, cache: "no-store" });
                  result.status = response.status;
                  demand(response.status === 200 && response.headers.has("ETag"));
                  const run = await response.json();
                  demand(run.id === id);
                  return { run, etag: response.headers.get("ETag") };
                };
                const waitFor = async (id, state) => {
                  result.stage = "replay-wait-" + state;
                  for (let i = 0; i < 240; i++) {
                    const current = await read(id);
                    if (current.run.status.state === state) return current;
                    demand(!current.run.status.completedAt);
                    await new Promise((resolve) => setTimeout(resolve, 500));
                  }
                  throw new Error("run did not advance");
                };
                const command = async ({ run, etag }, action, key) => {
                  result.stage = "run-" + action;
                  const response = await fetch(runs + run.id + "/" + action, {
                    method: "POST", headers: { ...headers, "If-Match": etag, "Idempotency-Key": key }
                  });
                  result.status = response.status;
                  demand(response.status === (action === "replay" ? 201 : 200));
                  const child = await response.json();
                  if (action === "replay") {
                    demand(child.id !== run.id && child.replay.sourceRunId === run.id);
                    demand(child.inputDigest === run.inputDigest && JSON.stringify(child.input) === JSON.stringify(run.input));
                    demand(Date.parse(child.createdAt) > Date.parse(run.createdAt));
                    demand(response.headers.get("Location") === runs + child.id);
                  } else demand(child.id === run.id && child.status.cancellationRequestedAt);
                  return child;
                };
                result.stage = "original-completed";
                const source = await read(replaySource);
                if (source.run.replay) {
                  demand(source.run.status.cancellationRequestedAt);
                  const cancelled = await waitFor(replaySource, "CANCELLED");
                  await command(cancelled, "replay", "accept-replay-resume");
                  result.replayCancelled = true;
                  result.stage = "passed";
                  return result;
                }
                demand(source.run.status.state === "SUCCEEDED");
                if (closed) {
                  result.stage = "new-replay-denied";
                  const denied = await fetch(runs + replaySource + "/replay", {
                    method: "POST", headers: { ...headers, "If-Match": source.etag, "Idempotency-Key": "accept-closed-replay" }
                  });
                  result.status = denied.status;
                  demand(denied.status === 409 && (await denied.json()).title === "Sales closed");
                  result.replayDenied = true;
                  result.stage = "passed";
                  return result;
                }
                const first = await command(source, "replay", "accept-replay-first");
                demand((await command(source, "replay", "accept-replay-first")).id === first.id);
                const active = await waitFor(first.id, "VERIFYING");
                await command(active, "cancel", "accept-replay-cancel");
                demand(JSON.stringify(await read(replaySource)) === JSON.stringify(source));
                result.cancellationRequested = true;
              }
            }
            result.stage = "passed";
            return result;
          }
          demand((await fetch(root + "services")).status === 401);
          const call = async (collection, expected, key, payload, action) => {
            const label = action ?? collection.split("/")[0] + (key ? "-command" : "-read");
            // A socket failure must never inherit a previous response's HTTP status.
            result.status = 0;
            result.stage = label + "-transport";
            const response = await fetch(root + collection, {
              method: key ? "POST" : "GET", cache: "no-store",
              headers: { ...headers, ...(key ? { "Idempotency-Key": key } : {}), ...(payload ? { "Content-Type": "application/json" } : {}) },
              body: payload ? JSON.stringify(payload) : undefined
            });
            result.status = response.status;
            result.stage = label + "-status";
            demand(response.status === expected);
            result.stage = label + "-decode";
            const body = await response.json();
            result.stage = label + "-contract";
            return body;
          };
          const services = (await call("services", 200)).items;
          const offers = (await call("offerings", 200)).items;
          demand(services.length === ids.length && offers.length === ids.length);
          const purchase = (id) => {
            const offer = offers.find((entry) => entry.service.id === id);
            const state = closed && id === product ? "UNAVAILABLE" : "AVAILABLE";
            demand(services.find((s) => s.id === id)?.state === state && offer?.state === state);
            const shape = offer.quotaShapes.find((shape) => shape.id.endsWith("-small"));
            return { offeringId: offer.id, quotaShapeId: shape.id, instanceCount: 1 };
          };
          const quota = purchase(product);
          const endpoint = "service-installations/live-" + product;
          const waitPhase = async (url, phase) => {
            for (let i = 0; i < 180; ++i) {
              const instance = await call(url, 200, undefined, undefined, phase === "READY" ? "ready-read" : "termination-read");
              if (instance.phase === phase) return instance;
              // Never expose arbitrary provider or tenant text in job evidence.
              demand(["PENDING", "PROVISIONING", "FAILED", "ROLLBACK_FAILED", "TERMINATION_PENDING",
                "TERMINATING", "TERMINATION_FAILED", "TERMINATED", "READY"].includes(instance.phase));
              result.stage = "instance-" + instance.phase;
              demand(!instance.phase.includes("FAILED"));
              await new Promise((resolve) => setTimeout(resolve, 1500));
            }
            demand(false);
          };
          const verifyTerminated = (item, id) => {
            result.stage = "termination-identity";
            demand(item.id === id && item.phase === "TERMINATED" &&
              item.operation.kind === "TERMINATE" && item.operation.phase === "READY" && Boolean(item.operation.id));
            result.stage = "termination-access-revocation";
            demand(item.endpoint === null && item.credentialReference === null);
          };
          const usage = async (count) => {
            const items = (await call("quota-entitlements", 200)).items;
            demand(items.length === ids.length);
            for (const id of ids) {
              const expected = purchase(id);
              const item = items.find((q) => q.offeringId === expected.offeringId);
              demand(item.quotaShapeId === expected.quotaShapeId && item.purchasedCount === 1 &&
                item.reservedCount === 0 && item.consumedCount === count);
            }
          };
          if (mode === "dynamic-reattached" || mode === "dynamic-reopened") {
            const historical = await call(endpoint, 200);
            verifyTerminated(historical, "live-" + product);
            await usage(0);
            if (closed) await call("quota-entitlements", 409, "live-reattached", quota);
            result.retainedAuthority = true;
            result.stage = "passed";
            return result;
          }
          const instances = [];
          for (const id of ids) {
            const name = "live-" + id;
            if (mode === "dynamic-order") {
              const { revision, contentDigest } = services.find((s) => s.id === id);
              await call("service-activations", 201, name + "-activate", { service: { id, revision, contentDigest } });
              const order = purchase(id);
              const entitlement = await call("quota-entitlements", 201, name + "-buy", order);
              const dependency = id === "kibana" ? { elasticsearch: {
                installationId: instances[0].id, resourceVersion: instances[0].resourceVersion
              } } : {};
              await call("service-installations", 202, name + "-create", {
                id: name, name: "Independent " + id, offeringId: order.offeringId,
                quotaEntitlementId: entitlement.id, regionId: "local-primary", ...dependency
              });
            }
            const instance = await waitPhase("service-installations/" + name, "READY");
            demand(instance.id === name && instance.offeringId === purchase(id).offeringId &&
              Boolean(instance.endpoint) && Boolean(instance.credentialReference));
            if (id === "kibana") demand(instance.elasticsearch.installationId === instances[0].id &&
              instance.elasticsearch.resourceVersion === instances[0].resourceVersion);
            instances.push(instance);
          }
          if (mode === "dynamic-order") {
            demand(Boolean(session.session.organizationId));
            result.receipt = { tenant: session.session.organizationId, instances };
          }
          await usage(1);
          if (mode === "dynamic-closed") {
            await call("quota-entitlements", 409, "live-closed", quota);
            await verifyDenied(root + endpoint);
            await usage(1);
          }
          if (mode === "dynamic-terminate") {
            for (const instance of instances.reverse()) {
              const url = "service-installations/" + instance.id;
              const remove = (status) => call(url + "/termination", status, instance.id + "-remove",
                undefined, status === 202 ? "termination-submit" : "termination-replay");
              const pending = await remove(202);
              demand(pending.id === instance.id && pending.phase === "TERMINATION_PENDING" &&
                pending.operation.kind === "TERMINATE" && Boolean(pending.operation.id));
              const terminated = await waitPhase(url, "TERMINATED");
              verifyTerminated(terminated, instance.id);
              result.stage = "termination-completion";
              demand(terminated.operation.id === pending.operation.id && terminated.resourceVersion > pending.resourceVersion);
              const replayed = await remove(200);
              verifyTerminated(replayed, instance.id);
              result.stage = "termination-idempotency";
              demand(replayed.operation.id === terminated.operation.id && replayed.resourceVersion === terminated.resourceVersion);
            }
            await usage(0);
          }
          result.stage = "passed";
        } catch { /* Return safe coordinates only. */ }
        return result;
      }, { product, mode, closed, version, composed, replaySource, hostingInstalled });
      report.execution = { ...facts, product, version, closed };
      assert.equal(facts.stage, "passed");
      if (product === "devops" && composed && process.env.MATRIX_CONSOLE_ACTION) {
        const title = /流水线控制台|Pipeline console/;
        const phase = (value) => { report.execution.consoleStage = value; };
        const calls = [];
        const observe = (response) => {
          const route = new URL(response.url()).pathname;
          if (!route.startsWith("/api/platform/devops/v1/") && !route.startsWith("/api/platform/paas/v1/")) return;
          const action = route.split("/").at(-1);
          if (["projects","source-connections","repository-bindings","pipelines","activate","executor","executors","delivery","phase1-deployment","release-flow","release-review","capacity","pool","register","applications","configurations","configuration-revisions","application-revisions","deployments","rollback"].includes(action)) {
            const marker = [response.request().method(),action,response.status()].join(" ");
            if (calls.at(-1) !== marker) calls.push(marker);
          }
        };
        report.execution.consoleRequests = calls;
        page.on("response", observe);
        await enterDelivery(phase);
        if (process.env.MATRIX_CONSOLE_ACTION === "enroll") {
          phase("tenant-enrolled");
          await page.locator('input[name="project-name"]').waitFor();
          page.off("response", observe);
          return;
        }
        phase("open");
        if (process.env.MATRIX_CONSOLE_ACTION === "create") {
          phase("enable-product");
          await page.locator('input[name="project-name"]').fill("交付验收");
          await page.locator('[data-action="advanced-options"]').click();
          await page.locator('input[name="project-id"]').fill("phase1-project");
          await page.getByRole("button", {name:/开通并创建项目|Enable and create project/}).click();
          await waitForDeliveryProject(page);
        }
        await page.locator('select[name="project"]').selectOption("phase1-project");
        assert.equal(await page.locator('input[name="project-name"]').count(), 0);
        for (const list of ["projects", "pipelines", "source-connections"]) assert.ok(calls.includes("GET " + list + " 200"));
        const workspace = page.getByRole("region", { name: title });
        const button = (name) => workspace.getByRole("button", { name });
        const fill = (name,value) => workspace.locator('input[name="'+name+'"]').fill(value);
        const select = async (name, value) => {
          assert.equal(await workspace.locator('input[name="'+name+'"]').count(),0);
          await workspace.locator('select[name="'+name+'"]').selectOption(value);
        };
        const provision = async (deployment, rediscover) => {
          phase("provision-" + deployment);
          await button(/创建托管目标|Create hosting target/).click();
          const ready = workspace.locator('input[name="hostTarget"][value="'+deployment+'/web"]');
          await ready.waitFor({ timeout: 135000 });
          if (rediscover) {
            const [response] = await Promise.all([
              page.waitForResponse((r) => new URL(r.url()).pathname.endsWith("/paas/v1/deployments") && r.request().method() === "GET"),
              button(/关联已有|Link existing/).click()
            ]);
            assert.equal(response.status(),200);
            const list = await response.json();
            assert.ok(list.items.some((d) => d.metadata.id === deployment && d.status.phase === "READY"));
            await page.waitForFunction(() => document.querySelector('form[aria-busy="false"] input[name="hostTarget"]'));
          }
          assert.ok(!await workspace.locator('input[name="authorizeRepository"]').isChecked());
          await ready.check();
          await workspace.locator('input[name="authorizeRepository"]').check();
        };
        const savePool = async (parallelism,paused,version) => {
          const [ack] = await Promise.all([
            page.waitForResponse((r) => new URL(r.url()).pathname.endsWith("/phase1-source/pool") && r.request().method()==="POST"),
            button(/^保存执行器池$|^Save pool$/).click()
          ]);
          assert.equal(ack.status(),200);
          const saved = await ack.json();
          const policy={id:"commerce",parallelism,paused,version};
          if(version>1){
            const nodes=await workspace.locator('input[name="poolNode"]:checked').evaluateAll(list=>list.map(n=>n.value).sort());
            assert.equal(nodes.length,4);
            assert.equal(new Set(nodes).size,4);
            Object.assign(policy,{nodeIds:nodes.join(","),recycleSeconds:30});
            if (version<6) Object.assign(policy,{minNodes:1});
          }
          assert.deepEqual(saved,policy);
          report.execution.poolPolicy=saved;
          await workspace.getByText(paused ? /^执行器池已暂停$|^Pool paused$/ : /^执行器池已启用$|^Pool enabled$/).waitFor();
        };
        const inspect = async (action) => {
          const [reply] = await Promise.all([
            page.waitForResponse((r) => new URL(r.url()).pathname === "/api/platform/devops/v1/pipelines/phase1-pipeline/executor" && r.request().method() === "POST", { timeout: 120000 }),
            action()
          ]);
          assert.equal(reply.status(),200);
          const receipt = await reply.json();
          assert.equal(receipt.command.executorId,"runner-one");
          assert.equal(receipt.command.package,"./cmd/orders");
          assert.equal(receipt.command.deploy,true);
          return receipt;
        };
        if (process.env.MATRIX_CONSOLE_ACTION.startsWith("compose-")) {
          await jointRelease(process.env.MATRIX_CONSOLE_ACTION, phase);
        } else if (process.env.MATRIX_CONSOLE_ACTION === "create") {
          phase("authorized-capacity");
          const create = button(/^创建流水线$|^Create pipeline$/);
          assert.equal(await create.isEnabled(), true);
          await create.click();
          phase("discover");
          await select("connection","phase1-source");
          await button(/查找仓库|Find repositories/).click();
          await workspace.getByText("matrix_owner/service",{exact:true}).waitFor();
          phase("create-pool");
          await fill("poolId","commerce");
          await savePool(1,false,1);
          phase("register");
          await fill("executorId","runner-one");
          await select("repository","team/sum");
          phase("verify-consent");
          const register = button(/授权并注册执行器|Authorize and register executor/);
          assert.ok(await register.isDisabled());
          await workspace.locator('input[name="repositoryId"][value="1"]').check();
          assert.ok(await register.isDisabled());
          await workspace.locator('input[name="authorizeRepository"]').check();
          await button(/新建应用和部署|Create application and deployment/).click();
          await fill("applicationId","phase1-application");
          await fill("deploymentId","phase1-deployment");
          await fill("component","web");
          phase("verify-private-inputs");
          assert.equal(await workspace.locator('input[type="password"]').count(),0);
          phase("verify-register-width");
          await page.setViewportSize({ width: 360, height: 800 });
          const layout = await workspace.evaluate((el) => ({ width:el.clientWidth,content:el.scrollWidth }));
          report.execution.registrationLayout=layout;
          assert.ok(layout.content <= layout.width+1);
          await page.setViewportSize({ width: 1280, height: 900 });
          await provision("phase1-deployment", true);
          phase("register-approved");
          await register.click();
          await workspace.locator('input[name="new-binding"]').waitFor({timeout:135000});
          for (const route of ["applications","configurations","configuration-revisions","application-revisions"]) {
            assert.equal(calls.filter((entry) => entry === "POST " + route + " 201").length,1);
          }
          assert.equal(calls.filter((row) => row === "POST deployments 202").length,1);
          assert.equal(calls.filter((row) => row === "POST register 200").length,1);
          phase("configure");
          assert.equal(await page.locator('select[name="project"]').inputValue(),"phase1-project");
          await fill("new-binding","phase1-repository");
          await fill("new-pipeline","phase1-pipeline");
          await fill("go-entry","./cmd/orders");
          await button(/发布后自动部署|Automatically deploy/).click();
          await workspace.getByText("phase1-application / phase1-deployment / web",{exact:true}).waitFor();
          assert.equal(await workspace.locator('input[type="password"]').count(),0);
          await page.setViewportSize({ width: 360, height: 800 });
          assert.ok(await workspace.evaluate((el) => el.scrollWidth <= el.clientWidth+1));
          await page.setViewportSize({ width: 1280, height: 900 });
          phase("create");
          const first = await inspect(() => button(/创建并启用|Create and enable/).click());
          assert.equal(first.version,1);
          for (const route of ["projects","source-connections","repository-bindings","pipelines","activate"]) {
            assert.equal(calls.filter((entry) => entry === "POST " + route + " 201").length,1);
          }
          phase("webhook");
          await workspace.getByText(/^已就绪$|^Ready$/).first().waitFor({timeout:70000});
          phase("pause");
          const paused = await inspect(() => button(/暂停执行器|Pause executor/).click());
          assert.ok(paused.command.paused && paused.version === 2 && !paused.ready);
          await button(/恢复执行器|Resume executor/).waitFor();
          phase("workspace-views");
          const tabs = page.getByRole("navigation", { name: /DevOps 导航|DevOps navigation/ });
          await openSection(page, "environments");
          await tabs.locator('[data-destination="environments"]').click();
          await page.getByText("phase1-deployment / web", { exact:true }).waitFor();
          await openSection(page, "pipelines");
          await tabs.locator('[data-destination="pipelines"]').click();
          await workspace.locator('button[data-pipeline-row="phase1-pipeline"]').getByText("phase1-pipeline", { exact: true }).click();
          await button(/恢复执行器|Resume executor/).waitFor();
          report.execution.workspaceViews = true;
          phase("paused");
        } else if (process.env.MATRIX_CONSOLE_ACTION==="join-pool") {
          for(const service of ["freight","tax","packing"]) {
            phase("discover-"+service);
            await button(/^创建流水线$|^Create pipeline$/).click();
            await select("connection","phase1-source");
            await button(/查找仓库|Find repositories/).click();
            await button(/^向池中添加流水线$|^Add pipeline to pool$/).click();
            await workspace.getByText(/^执行器池已启用$|^Pool enabled$/).waitFor();
            assert.equal(await workspace.locator('input[name="poolId"]').inputValue(),"commerce");
            await fill("executorId",service+"-route");
            await select("repository","team/"+service);
            await workspace.getByRole("radio",{name:new RegExp("matrix_owner/"+service)}).check();
            assert.ok(!(await workspace.locator('input[name="authorizeRepository"]').isChecked()));
            await workspace.locator('input[name="authorizeRepository"]').check();
            await button(/新建应用和部署|Create application and deployment/).click();
            await fill("applicationId",service+"-app");
            await fill("deploymentId",service+"-deploy");
            await fill("component","web");
            await provision(service+"-deploy", service === "freight");
            phase("register-"+service);
            await button(/授权并注册执行器|Authorize and register executor/).click();
            await workspace.locator('input[name="new-binding"]').waitFor({timeout:135000});
            assert.equal(await page.locator('select[name="project"]').inputValue(),"phase1-project");
            await fill("new-binding",service+"-binding");
            await fill("new-pipeline",service+"-pipeline");
            await fill("go-entry",".");
            await button(/发布后自动部署|Automatically deploy/).click();
            phase("enable-"+service);
            const [receipt]=await Promise.all([
              page.waitForResponse((r)=>new URL(r.url()).pathname.endsWith("/"+service+"-pipeline/executor") && r.request().method()==="POST",{timeout:120000}),
              button(/创建并启用|Create and enable/).click()
            ]);
            assert.equal(receipt.status(),200);
            const executor=await receipt.json();
            assert.equal(executor.id,service+"-route");
            assert.equal(executor.command.deploy,true);
            await workspace.getByText(/^已就绪$|^Ready$/).first().waitFor({timeout:75000});
          }
          assert.equal(calls.filter(x=>x==="POST register 200").length,3);
          assert.equal(calls.filter(x=>x==="POST deployments 202").length,3);
          phase("joined");
        } else if (["pool-stop","pool-resume","pool-expand","pool-reduce","pool-idle","pool-zero"].includes(process.env.MATRIX_CONSOLE_ACTION)) {
          const action=process.env.MATRIX_CONSOLE_ACTION;
          phase("manage");
          await button(/^管理执行器池$|^Manage executor pool$/).click();
          await select("connection","phase1-source");
          await button(/^打开执行器池$|^Open pool$/).click();
          for(const name of ["phase1","freight","tax","packing"]) await workspace.getByText(name+"-pipeline",{exact:true}).waitFor();
          await page.setViewportSize({width:360,height:800});
          assert.ok(await workspace.evaluate((el)=>el.scrollWidth<=el.clientWidth+1));
          await page.setViewportSize({width:1280,height:900});
          if(action==="pool-stop"){
            for (const label of ["east","west","north","south"]) await workspace.getByRole("checkbox",{name:new RegExp(label)}).check();
            await button(/^30 秒后回收$|^Reclaim after 30s$/).click();
            await button(/^暂停整个池$|^Pause pool$/).click();
            await savePool(1,true,2);
          }else if(action==="pool-reduce"){
            await button(/^1 个名额$|^1 concurrent$/).click();
            await savePool(1,false,4);
          }else if(action==="pool-zero"){
            await button(/^空闲时归零$|^Scale to zero$/).click();
            await savePool(3,false,6);
          }else if(action==="pool-idle"){
            const [r]=await Promise.all([
              page.waitForResponse(x=>new URL(x.url()).pathname.endsWith("/phase1-source/capacity")),
              button(/^刷新节点$|^Refresh nodes$/).click()
            ]);
            const current=await r.json();
            assert.deepEqual(current.capacity.nodes.map(n=>n.state).sort(),["OFFLINE","OFFLINE","OFFLINE","READY"]);
            assert.deepEqual(current.capacity.nodes.map(n=>n.power).sort(),["COLD","COLD","COLD","RUNNING"]);
            assert.equal(current.capacity.nodes.filter(n=>n.instanceId).length,1);
            assert.equal(current.policy.recycleSeconds,30);
            assert.equal(current.policy.minNodes,1);
            assert.equal(current.policy.parallelism,3);
            report.execution.poolPolicy=current.policy;
            report.execution.nodes=current.capacity.nodes.map(({name,state,power,instanceId})=>({name,state,power,instanceId}));
          }else{
            if(action==="pool-resume") await button(/^恢复整个池$|^Resume pool$/).click();
            await button(/^3 个名额$|^3 concurrent$/).click();
            await savePool(3,false,action==="pool-resume"?3:5);
          }
          phase(action);
        } else if (process.env.MATRIX_CONSOLE_ACTION==="rollback") {
          phase("observe-deployment");
          const second = await page.context().newPage();
          try {
            await second.goto(origin+"/console/");
            await openDeliveryProduct(second);
            const prepare = async (p) => {
              const region = p.getByRole("region",{name:title});
              await region.locator('select[name="pipeline"]').selectOption("phase1-pipeline");
              const [response] = await Promise.all([
                p.waitForResponse((reply) => new URL(reply.url()).pathname.endsWith("/phase1-pipeline/delivery")),
                region.locator('button[type="submit"]').click()
              ]);
              await inspectDelivery(region, response, "DEPLOYED");
              const open = region.getByRole("button",{name:/^回滚部署$|^Roll back deployment$/});
              await open.click();
              const confirm = region.getByRole("group",{name:/确认回滚|Confirm rollback/});
              await confirm.getByText("phase1-application-r1",{exact:true}).waitFor();
              return confirm.getByRole("button",{name:/确认回滚|Confirm rollback/});
            };
            const first = await prepare(page);
            const retry = await prepare(second);
            phase("confirm-rollback");
            const confirm = async (p,action) => {
              const [ack]=await Promise.all([
                p.waitForResponse((r)=>new URL(r.url()).pathname.endsWith("/phase1-pipeline/delivery/rollback") && r.request().method()==="POST"),
                action.click()
              ]);
              assert.equal(ack.status(),200);
              const body=await ack.json();
              assert.equal(body.generation,2);
              assert.equal(body.previousRevisionId,"phase1-application-r1");
              return body;
            };
            const ack=await confirm(page,first);
            phase("observe-restored-generation");
            await inspectRestored(workspace, ack.runId);
            phase("replay-confirmation");
            assert.deepEqual(await confirm(second,retry),ack);
            report.execution.rollbackRequests=2;
            phase("rolled-back");
          }finally{await second.close();}
        } else {
          assert.equal(process.env.MATRIX_CONSOLE_ACTION,"resume");
          phase("resume");
          await select("pipeline","phase1-pipeline");
          await workspace.locator('button[type="submit"]').click();
          const resumed = await inspect(() => button(/恢复执行器|Resume executor/).click());
          assert.ok(!resumed.command.paused && resumed.version === 3);
          for (let tick=0;tick<30;tick++){
            const [reply] = await Promise.all([
              page.waitForResponse((r) => new URL(r.url()).pathname.endsWith("/phase1-pipeline/delivery")),
              button(/^刷新$|^Refresh$/).click()
            ]);
            const state = await reply.json();
            if (state.executor.ready) break;
            await new Promise((resolve) => setTimeout(resolve,1200));
          }
          await workspace.getByText(/^已就绪$|^Ready$/).first().waitFor();
          phase("ready");
        }
        page.off("response",observe);
      }
      if (product === "devops" && composed && mode === "dynamic-reattached") {
        const digest = process.env.MATRIX_VERIFY_LEDGER;
        assert.match(digest, /^sha256:[a-f0-9]{64}$/);
        const title = /流水线控制台|Pipeline console/;
        await enterDelivery((value) => { report.execution.ledgerStage = value; });
        report.execution.ledgerStage = "open";
        const workspace = page.getByRole("region", { name: title });
        report.execution.ledgerStage = "select-pipeline";
        assert.equal(await page.locator('input[name="project-name"]').count(),0);
        await workspace.locator('select[name="pipeline"]').selectOption("phase1-pipeline");
        report.execution.ledgerStage = "read-timeline";
        const [loaded] = await Promise.all([
          page.waitForResponse((response) => new URL(response.url()).pathname === "/api/platform/devops/v1/pipelines/phase1-pipeline/delivery"),
          workspace.locator('button[type="submit"]').click()
        ]);
        const timeline = await inspectDelivery(workspace, loaded, "ROLLED_BACK");
        report.execution.receipts = timeline.deliveries.length;
        report.execution.versions = timeline.artifacts.length;
        assert.equal(timeline.artifacts.length, 1);
        assert.equal(timeline.artifacts[0].manifestDigest, digest);
        assert.equal(timeline.deliveries.length, 1);
        assert.equal(timeline.deliveries[0].artifact.manifestDigest, digest);
        report.execution.ledgerStage = "open-artifact";
        const entry = workspace.locator("details").filter({ hasText: "team/sum" });
        await entry.locator("summary").click();
        report.execution.ledgerStage = "verify-digest";
        await entry.getByText(digest, { exact: true }).waitFor();
        report.execution.ledgerStage = "verify-status";
        await inspectRestored(workspace, timeline.deliveries[0].candidate.runId);
        await page.setViewportSize({ width: 360, height: 800 });
        assert.ok(await workspace.evaluate((el) => el.scrollWidth <= el.clientWidth + 1));
        report.execution.ledgerStage = "project-receipts";
        await inspectProjectReceipt(page, timeline);
        report.execution.ledgerStage = "passed";
        report.execution.ledgerVerified = true;
      }
      if (mode === "dynamic-order" && receipt) {
        await writeFile(path.join(path.dirname(retentionPath), "instances.json"), JSON.stringify(receipt), { flag: "wx", mode: 0o600 });
      }
    });
  }
  if (directoryChange) {
    await step(mode, observeDirectoryChange);
  } else if (controlPlane && !dynamicService) {
    await step("empty-authorized-service-list", async () => {
      await openInstalledProducts();
      await page.locator("main").getByText("尚未安装业务产品", { exact: true }).waitFor();
      assert.equal(await page.locator('a[href^="/console/products/"],a[href^="/console/devops/"],a[href^="/console/catalog/"]').count(), 0);
      assert.equal(await page.evaluate(async () => (await fetch("/api/platform/v1/installed-products")).status), 401);
      assert.equal(await page.evaluate(async () => {
        const transport = { "Matrix-Browser-Transport": "cookie" };
        const session = await (await fetch("/api/iam/v1/auth/browser-session", { headers: transport })).json();
        const headers = { ...transport, Authorization: "MatrixSession " + session.browserCredential };
        return (await fetch("/api/platform/managed-services/v1/services", { headers })).status;
      }), 404);
      await page.setViewportSize({ width: 360, height: 800 });
      await signedIn(page).waitFor();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
      await page.setViewportSize({ width: 1440, height: 900 });
    });
    await step("control-plane-access", async () => {
      // The installation administrator owns the platform. Tenant IAM is
      // available only after authenticating in the tenant.
      await page.goto(origin + "/console/access/");
      await page.getByText("当前身份无法访问此页面", { exact: true }).waitFor();
      assert.equal(report.tenantRequests, 0);
    });
    await step("control-plane-audit", async () => {
      await page.goto(origin + "/console/audit/");
      await page.getByRole("heading", { name: "平台操作记录", level: 1, exact: true }).waitFor();
      assert.equal(report.tenantRequests, 0);
    });
    await step("uninstalled-routes-not-found", async () => {
      // The independent Node request client has no browser SPKI pin. Probe
      // through Chromium using the same pinned origin on a separate page.
      const probe = await page.context().newPage();
      try {
        await probe.goto(origin + "/ready");
        for (const route of ["/console/products/mysql/", "/console/devops/", "/api/paas/ready", "/api/devops/ready"]) {
          const status = await probe.evaluate(async (path) => (await fetch(path, { redirect: "manual" })).status, route);
          assert.equal(status, 404);
        }
      } finally { await probe.close(); }
    });
  }
  if (redisOnly) {
    await step("only-authorized-redis-and-offering", async () => {
      const inventory = await page.evaluate(async () => {
        const transport = { "Matrix-Browser-Transport": "cookie" };
        const restore = await fetch("/api/iam/v1/auth/browser-session", { headers: transport });
        const session = await restore.json();
        if (restore.status !== 200 || !/^mxb1\.s\.[0-9a-f]{64}$/.test(session.browserCredential)) throw new Error("missing browser session");
        const headers = { ...transport, Authorization: `MatrixSession ${session.browserCredential}` };
        const shell = await fetch("/api/platform/v1/installed-products", { headers });
        if (shell.status !== 200) throw new Error("product inventory request failed");
        const products = (await shell.json()).products.map(({ id, version, state }) => [id, version, state]);
        const read = async (collection) => {
          const response = await fetch("/api/managed-services/v1/" + collection, { headers });
          if (response.status !== 200) throw new Error("service inventory request failed");
          return (await response.json()).items.map(({ id, state }) => [id, state]);
        };
        return [products, await read("services"), await read("offerings")];
      });
      const state = mode === "redis-closed" ? "UNAVAILABLE" : "AVAILABLE";
      assert.deepEqual(inventory, [[["APPLICATION_PAAS", "v1.1.0", "READY"]], [["redis", state]], [["redis-8.2", state]]]);
      report.salesState = state;
    });
    if (!firstUse) {
      await step("retained-redis-visible", async () => {
        await readInstance(products[0], "就绪");
        await screenshot(products[0], mode === "redis-closed" ? "retired" : "restored");
      });
    }
  }
  for (const product of redisOnly && !firstUse ? [] : products) {
    await step(`${product.id}-service-activation`, async () => {
      await visit(product);
      await page.getByRole("button", { name: "开通服务", exact: true }).click();
      await page.getByRole("link", { name: "配置配额", exact: true }).waitFor();
    });
    await step(`${product.id}-quota-activation`, async () => {
      await visit(product, "quotas");
      await page.getByRole("button", { name: "激活配额", exact: true }).click();
      await choose("资源规格", /开发型/);
      await page.getByRole("spinbutton", { name: "实例数量", exact: true }).fill("1");
      await page.getByRole("button", { name: "确认激活配额", exact: true }).click();
      // Successful quota reconciliation may close the form automatically.
      // Observe the server-backed quota card instead of its transient notice.
      await readQuota(1, 0, 1);
      await closeWorkspace();
    });
    await step(`${product.id}-installation-submit`, async () => {
      await visit(product, "instances");
      await page.getByRole("button", { name: "安装服务", exact: true }).click();
      await page.getByRole("textbox", { name: "实例 ID", exact: true }).fill(product.instance);
      await page.getByRole("textbox", { name: "显示名称", exact: true }).fill(product.name);
      if (product.id === "kibana") await choose("Elasticsearch 实例", /handbook-browser-elasticsearch/);
      await screenshot(product, "install");
      await page.getByRole("button", { name: "提交安装任务", exact: true }).click();
      await installationRow(product).waitFor({ state: "visible" });
    });
    await step(`${product.id}-ready-detail`, async () => {
      await readInstance(product, "就绪");
      const endpoint = (await endpointValue().innerText()).trim();
      assert.match(endpoint, /127\.0\.0\.1:[0-9]+/);
      if (product.id === "kibana") await verifyIdentifier("关联 Elasticsearch", "handbook-browser-elasticsearch");
      await screenshot(product, "running");
    });
  }

  // Kibana must finish cleanup before its exact Elasticsearch dependency.
  for (const product of redisOnly && mode !== "redis-restored" ? [] : [...products].reverse()) {
    await step(`${product.id}-termination`, async () => {
      await readInstance(product, "就绪");
      await detail().getByRole("button", { name: "审阅终止实例", exact: true }).click();
      await page.getByRole("textbox", { name: "输入实例 ID 以确认", exact: true }).fill(product.instance);
      await page.getByRole("button", { name: "确认终止实例", exact: true }).click();
      await detail().getByText("平台已完成实例终止并归还关联配额。有查看权限的用户仍可查看这条终止记录。", { exact: true }).waitFor({ timeout: 210_000 });
      await waitText(lifecyclePhase(), "已终止");
      await waitText(endpointValue(), "尚未分配");
      await screenshot(product, "terminated");
    });
    await step(`${product.id}-quota-returned`, async () => {
      await visit(product, "quotas");
      await readQuota(1, 0, 1);
    });
  }
  await step("browser-health", async () => {
    assert.equal(report.pageErrors, 0);
    assert.equal(report.serverErrors, 0);
  });
  report.status = "PASSED";
} catch (failure) {
  // Closed diagnostics deliberately exclude text, URLs, response bodies,
  // exception messages and stacks. Only known error names and UI facts leave.
  report.failure = {
    kind: ["TimeoutError", "AssertionError"].includes(failure?.name) ? failure.name : "Error",
  };
  if (page && !page.isClosed()) {
    report.failure.loginVisible = await page.locator("#login-form").isVisible().catch(() => null);
    report.failure.activationVisible = await page.getByRole("button", { name: "开通服务", exact: true }).isVisible().catch(() => null);
    report.failure.quotaEntryVisible = await page.getByRole("link", { name: "配置配额", exact: true }).isVisible().catch(() => null);
  }
  process.exitCode = 1;
} finally {
  password = undefined;
  replacementPassword = undefined;
  if (browser) await browser.close().catch(() => { report.status = "FAILED"; process.exitCode = 1; });
  report.completedAt = new Date().toISOString();
  const encoded = JSON.stringify(report, null, 2) + "\n";
  if (evidencePath && path.isAbsolute(evidencePath)) {
    await mkdir(evidencePath, { mode: 0o700, recursive: true });
    await writeFile(path.join(evidencePath, "report.json"), encoded, { mode: 0o600 });
  }
  process.stdout.write(encoded);
}
