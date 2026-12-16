#!/usr/bin/env bash
set -euo pipefail
cd "$BUILD_WORKSPACE_DIRECTORY/app/ui/platform/_frontend"

mode="${1:-full}"
shard="${2:-1/1}"
stage="${3:-integration}"
base="${4:-}"
task="${5:-all}"
if [[ $mode == build ]]; then
  exec npm run build:embedded
fi
[[ $stage == integration || $stage == development ]]
[[ $shard == 1/1 || ( $mode == full && $shard =~ ^[123]/3$ ) ]]
[[ $mode == full || $mode == related || $mode == export ]]
case "$task" in
  all) ;;
  checks|export) [[ $shard == 1/1 ]] ;;
  vitest) [[ $mode != export ]] ;;
  *) exit 2 ;;
esac

if [[ $task == checks || ( $task == all && $shard == 1/* && $mode != export ) ]]; then
  npm run typecheck
  if [[ $mode != export ]]; then
    npm run check:architecture
    npm run check:styles
  fi
fi
if [[ $task == vitest || ( $task == all && $mode != export ) ]]; then
  node --input-type=module - "$mode" "$base" "$shard" <<'JS'
import { execFileSync } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

const [mode, base, shard] = process.argv.slice(2);
const vitest = "node_modules/vitest/vitest.mjs";
const list = (...args) => JSON.parse(execFileSync(process.execPath,
  [vitest, "list", "--filesOnly", "--json", ...args], {encoding: "utf8"}));
const paths = entries => entries.map(({file}) => relative(process.cwd(), file));
const inventory = paths(list());
const total = inventory.length;
let filters = inventory;
if (mode === "related") {
  if (!/^[0-9a-f]{40}$/.test(base)) throw new Error("Invalid diff base");
  filters = paths(list("--changed", base));
} else if (shard !== "1/1") {
  // Estimate jsdom setup, TSX rendering and interactions independently of
  // test count. A big table of pure parser cases only costs one environment.
  const [index, count] = shard.split("/").map(Number);
  const bins = Array.from({length: count}, () => ({files: [], weight: 0}));
  const weighted = inventory.sort().map(file => {
    const source = readFileSync(file, "utf8");
    const interactions = source.match(/\bawait\s+user\./g)?.length ?? 0;
    const kib = Buffer.byteLength(source) / 1024;
    return {file, weight: 16 + interactions + (file.endsWith(".tsx") ? kib : kib / 8)};
  });
  for (const test of weighted.sort((a, b) => b.weight - a.weight)) {
    const bin = bins.reduce((a, b) => a.weight <= b.weight ? a : b);
    bin.files.push(test.file);
    bin.weight += test.weight;
  }
  filters = bins[index - 1].files;
  if (!filters.length) throw new Error("Empty Vitest shard");
}
if (filters.some(file => !file || file.startsWith("..") || file.startsWith("-"))) {
  throw new Error("Invalid console test path");
}
const fallback = filters.length === 0;
const temp = mkdtempSync(join(tmpdir(), "matrix-vitest-"));
try {
  const report = join(temp, "results.json");
  const start = performance.now();
  execFileSync(process.execPath, [vitest, "run", ...filters, "--reporter=default",
    "--reporter=json", `--outputFile.json=${report}`], {stdio: "inherit"});
  const elapsed = ((performance.now() - start) / 1000).toFixed(2);
  const {testResults, numTotalTests, numPassedTests, numPendingTests, numTodoTests} =
    JSON.parse(readFileSync(report, "utf8"));
  const expected = new Set(fallback ? inventory : filters);
  for (const result of testResults) {
    if (!expected.delete(relative(process.cwd(), result.name))) {
      throw new Error("Vitest ran a duplicate or unselected test file");
    }
  }
  if (expected.size) throw new Error("Vitest omitted selected test files");
  const summary = [
    `### Vitest · ${fallback ? "no match, full fallback" : mode} · ${shard}`,
    `Selected ${testResults.length}/${total} files. ${numPassedTests}/${numTotalTests} passed, ${numPendingTests} skipped, ${numTodoTests} todo. Elapsed ${elapsed}s.`,
    ...testResults.map(result => `- \`${relative(process.cwd(), result.name).replace(/[^a-zA-Z0-9_./-]/g, "_")}\` (${result.assertionResults.length})`),
  ].join("\n");
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + "\n");
} finally {
  rmSync(temp, {recursive: true, force: true});
}
JS
fi
if [[ $task == checks && $stage == integration ]]; then
  npm run lint
fi
if [[ $task == export || ( $task == all && $shard == 1/* ) ]]; then
  node --test scripts/*.test.mjs
  if [[ $task == export ]]; then
    export MATRIX_CONSOLE_PARALLEL_TYPECHECK=1
  elif [[ $stage == integration ]]; then
    npm run lint
  fi
  if [[ $stage == integration ]]; then
    npm run check:embedded
  else
    npm run build
    node scripts/check-embedded-export.mjs
  fi
fi
git diff --exit-code -- . ../cmd/matrix-ui/assets ../cmd/matrix-control-ui/assets
