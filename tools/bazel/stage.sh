#!/usr/bin/env bash
# Runtime gates need a real checkout, host services and fresh processes.
# Copy only declared executables, never a runfiles tree or cached test result.
set -euo pipefail
configuration=$1
destination=$2
shift 2
[[ $configuration == normal || $configuration == race || $configuration == release ]]
[[ $destination == /* && $# -gt 0 ]]
flags=(--config=ci)
if [[ $configuration != normal ]]; then
  flags+=("--config=$configuration")
fi

bazel build "${flags[@]}" "$@"
manifest=$(bazel cquery "${flags[@]}" "set($*)" --output=starlark \
  --starlark:expr='target.label.package + "/" + target.label.name + " " + target.files.to_list()[0].path')
count=0
while read -r name binary; do
  [[ $name =~ ^(app|deploy|test)/[a-zA-Z0-9/_-]+$ && $binary == bazel-out/* && -x $binary ]]
  install -D -m 0755 "$binary" "$destination/$name"
  count=$((count + 1))
done <<< "$manifest"
test "$count" -eq "$#"
