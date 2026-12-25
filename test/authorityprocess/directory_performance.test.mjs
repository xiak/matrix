import assert from "node:assert/strict";
import test from "node:test";
import { evaluate, isInboxRenewal, journeyRounds, samplesPerMode } from "./directory_performance.mjs";

test("local search permits only a serial renewal of the unchanged inbox observation", () => {
  const origin = "http://127.0.0.1:3000";
  const watch = "/api/iam/v1/auth/notifications:watch";
  const snapshot = { through: "cursor", unreadCount: 0 };
  const allowed = ({ path = watch, method = "POST", completed = true, body = snapshot } = {}) =>
    isInboxRenewal({ url: () => origin + path, method: () => method, postDataJSON: () => body }, origin, completed, snapshot);
  assert.equal(allowed(), true);
  for (const attempt of [
    { completed: false }, { method: "GET" }, { path: "/api/iam/v1/users" },
    { path: "/api/iam/v1/auth/notifications/unread-count" }, { path: watch + "?q=name" },
    { body: null }, { body: { ...snapshot, q: "name" } }, { body: { ...snapshot, through: "other" } },
    { body: { ...snapshot, unreadCount: 1 } },
  ]) assert.equal(allowed(attempt), false);
});

const healthy = () => Array.from({ length: samplesPerMode }, () => ({
  filter: 7, filterInput: 4, clear: 10, clearInput: 5, clearFrames: 40,
}));

test("tail and median are independent nearest-rank budgets", () => {
  const rows = healthy();
  rows[0].clear = 57;
  rows[1].clear = 54;
  assert.deepEqual(evaluate(rows).failures, []);
  rows[2].clear = 51;
  const result = evaluate(rows);
  assert.deepEqual(result.results.clear, [10, 51]);
  assert.match(result.failures.join(), /clear p95/);
  const slower = healthy().map(row => ({ ...row, clear: 25 }));
  assert.match(evaluate(slower).failures.join(), /clear p50/);
});

test("fast row commits cannot conceal input lag or delayed presentation", () => {
  for (const name of ["filter", "filterInput", "clearInput", "clearFrames"]) {
    const rows = healthy().map(row => ({ ...row, clear: 2, [name]: 150 }));
    assert(evaluate(rows).failures.some(failure => failure.startsWith(name + " p95")));
  }
});

test("missing and invalid observations cannot pass the gate", () => {
  assert.throws(() => evaluate(healthy().slice(1)), /incomplete/);
  for (const value of [NaN, Infinity, -1, undefined]) {
    const rows = healthy();
    rows[3].clearInput = value;
    assert.throws(() => evaluate(rows), /invalid timing/);
  }
});

test("slow individual keys fail even when batch input passes", () => {
  const typing = Array.from({ length: 102 }, () => ({ keyInput: 5 }));
  assert.deepEqual(evaluate(typing, "typing").failures, []);
  for (const observation of typing.slice(0, 6)) observation.keyInput = 40;
  assert.match(evaluate(typing, "typing").failures.join(), /keyInput p95/);
});

test("navigation, resource, trust and policy journeys reject independent tail regressions", () => {
  const journeys = {
    users: ["rows", "ready", "rowsRender", "picker", "expand", "expandFrames", "next", "back"],
    resources: ["rows", "next", "last", "back", "rowsHTTP", "nextHTTP", "lastHTTP", "backHTTP", "rowsRender", "nextRender", "lastRender", "backRender"],
    trust: ["match", "reset", "review"],
    policy: ["open", "openFrames", "choose", "review"],
  };
  for (const [mode, metrics] of Object.entries(journeys)) {
    const samples = Array.from({ length: journeyRounds }, () => Object.fromEntries(metrics.map(metric => [metric, 3])));
    assert.deepEqual(evaluate(samples, mode).failures, []);
    assert.throws(() => evaluate(samples.slice(1), mode), /incomplete/);
    for (const metric of metrics) {
      const slow = samples.map((sample, i) => i < 2 ? { ...sample, [metric]: 2000 } : sample);
      assert.deepEqual(evaluate(slow, mode).results[metric], [3, 2000]);
      assert(evaluate(slow, mode).failures.some(failure => failure.startsWith(metric + " p95")));
    }
  }
  assert.throws(() => evaluate(healthy(), "misspelled"), /unknown/);
});

test("a return of the 28.5 ms first expansion tail fails despite a fast median", () => {
  const samples = Array.from({ length: journeyRounds }, (_, i) => ({
    rows: 270, ready: 275, rowsRender: 20, picker: 7, expand: i < 2 ? 28.5 : 10, expandFrames: 32, next: 9, back: 4,
  }));
  assert.match(evaluate(samples, "users").failures.join(), /expand p95/);
});

test("an application HTTP regression cannot hide behind a fast table and median", () => {
  const samples = Array.from({ length: journeyRounds }, (_, i) => ({
    rows: 381, next: i < 2 ? 580 : 291, last: 207, back: 288,
    rowsHTTP: 281, nextHTTP: i < 2 ? 565 : 275, lastHTTP: 196, backHTTP: 279,
    rowsRender: 10, nextRender: 8, lastRender: 5, backRender: 7,
  }));
  const failures = evaluate(samples, "resources").failures;
  assert.equal(failures.length, 1);
  assert.match(failures[0], /nextHTTP p95/);
});
