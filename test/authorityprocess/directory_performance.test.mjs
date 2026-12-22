import assert from "node:assert/strict";
import test from "node:test";
import { evaluate, samplesPerMode } from "./directory_performance.mjs";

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
