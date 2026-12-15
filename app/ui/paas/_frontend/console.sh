#!/usr/bin/env bash
set -euo pipefail
cd "$BUILD_WORKSPACE_DIRECTORY/app/ui/paas/_frontend"

mode="${1:-full}"
shard="${2:-1/1}"
stage="${3:-integration}"
base="${4:-}"
if [[ $mode == build ]]; then
  exec npm run build:embedded
fi
[[ $stage == integration || $stage == development ]]
[[ $shard == 1/1 || ( $mode == full && $shard =~ ^[123]/3$ ) ]]

if [[ $shard == 1/* && $mode != export ]]; then
  npm run typecheck
  npm run check:architecture
  npm run check:styles
fi
case "$mode" in
  related)
    [[ $base =~ ^[0-9a-f]{40}$ ]]
    node --input-type=module - "$base" <<'JS'
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { relative } from "node:path";

const vitest = "node_modules/vitest/vitest.mjs";
const listing = execFileSync(process.execPath,
  [vitest, "list", "--changed", process.argv[2], "--filesOnly", "--json"], {encoding: "utf8"});
const files = JSON.parse(listing).map(({file}) => relative(process.cwd(), file));
if (files.some(file => !file || file.startsWith("..") || file.startsWith("-"))) {
  throw new Error("Invalid console test path");
}
const summary = ["### Vitest dependencies", ...(files.length ? files : ["No match. Run the full console suite."])].join("\n\n");
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + "\n");
execFileSync(process.execPath, [vitest, "run", ...files], {stdio: "inherit"});
JS
    ;;
  full) node node_modules/vitest/vitest.mjs run "--shard=$shard" ;;
  export) ;;
  *) exit 2 ;;
esac
if [[ $shard == 1/* ]]; then
  node --test scripts/*.test.mjs
  if [[ $stage == integration ]]; then
    npm run lint
    npm run check:embedded
  else
    npm run build
    node scripts/check-embedded-export.mjs
  fi
fi
git diff --exit-code -- . ../internal/web/assets
