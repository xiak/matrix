#!/usr/bin/env bash
# Sourced only inside the offline runner's disposable network and mount namespaces.
# The owner supplies the engine, phase recorder, private inputs and cleanup trap.
set -euo pipefail
[[ "$MATRIX_CONTROL_ONLY" == 1 && "$MATRIX_PHASE1_ROOT" == "$work/installation" ]]
[[ -z "$(ip route show default)" && -z "$(docker ps -aq)" && -z "$(docker image ls -q)" && -z "$(docker volume ls -q)" ]]
export MATRIX_PHASE1_EDGE="${MATRIX_PHASE1_EDGE:-http://127.0.0.1:8080}"
for bundle in "$MATRIX_PHASE1_RELEASE_A" "$MATRIX_PHASE1_RELEASE_B"; do
  jq -e '.kind == "OfflineControlPlaneRelease" and (.products // []) == [] and
    ([.images[].component] | sort) == ["apisix","audit","iam","matrix-ui","platform","postgres"]' "$bundle/release.json" >/dev/null
  [[ ! -e "$bundle/runner" ]]
done
initial_id=$(jq -er '.release.id' "$MATRIX_PHASE1_RELEASE_A/release.json")
successor_id=$(jq -er '.release.id' "$MATRIX_PHASE1_RELEASE_B/release.json")
[[ -n "$initial_id" && "$initial_id" != "$successor_id" ]]

platform_command() {
  local action=$1 expected=$2 start=$SECONDS
  shift 2
  local result="$work/private/$action.json"
  if ! timeout 12m "$executable" --format json platform "$action" --root "$MATRIX_PHASE1_ROOT" "$@" >"$result" 2>"$work/private/$action.stderr"; then
    # Only a closed fault code may leave the namespace.
    jq -r '.error.code | select(type=="string" and test("^[A-Za-z0-9._-]{1,100}$"))' "$result" || true
    return 1
  fi
  [[ ! -s "$work/private/$action.stderr" ]]
  jq -e --arg action "${action^^}" --arg id "$expected" '
    .kind == "PlatformCommandResult" and .action == $action and .status == "SUCCEEDED" and
    (.result.releaseId == $id or $action == "BACKUP") and
    (.result.state == "READY" or ($action == "STATUS" and .result.state == "NOT_READY"))' "$result" >/dev/null
  printf 'TIMING %s %ds\n' "$action" "$((SECONDS-start))"
}

assert_control_plane() {
  local expected=$1
  platform_command status "$expected"
  jq -e '.result.state == "READY" and .result.changed == false' "$work/private/status.json" >/dev/null
  platform_command verify "$expected"
  # Inspect every actual container, including stopped ones. No tenant runtime
  # may be created temporarily, and the console must not get the host engine.
  docker container ls -aq | xargs -r docker inspect | jq -se '
    add | length > 0 and all(.[]; .HostConfig.Privileged == false and
    all(.Mounts[]; (.Source | endswith("docker.sock") | not)) and
    (.Config.Image | test("paas|devops|rabbitmq|redis|mysql|elasticsearch|logstash|kibana") | not))' >/dev/null
}

control_browser() {
  local check=$1 mode=$2
  timeout 4m "$MATRIX_BROWSER_NODE" "$MATRIX_BROWSER_SCRIPT" \
    "$work/private/$mode.json" "$work/browser/node_modules/playwright/index.mjs" \
    "$work/evidence/$check" "$mode"
  jq -e '.status == "PASSED" and .tenantRequests == 0' "$work/evidence/$check/report.json" >/dev/null
}

next_phase control-install
executable="$MATRIX_PHASE1_RELEASE_A/bin/mx"
platform_command install "$initial_id" --bundle "$MATRIX_PHASE1_RELEASE_A" \
  --trust-key "$MATRIX_PHASE1_TRUST_KEY" --security-mail-configuration "$MATRIX_PHASE1_SECURITY_MAIL_CONFIGURATION" \
  --northbound-origin "$MATRIX_PHASE1_EDGE"
assert_control_plane "$initial_id"

next_phase control-first-use
python3 - "$work" <<'PY'
import base64, json, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
initial = (root/'installation/secrets/operator/initial-admin-password').read_bytes()
password = ('mxp1.' + secrets.token_urlsafe(32) + '-Aa1!').encode()
for profile, fields in [('control-first-use', dict(AdministratorPassword=initial, NewPassword=password)),
                        ('control-plane', dict(AdministratorPassword=password))]:
    with (root/'private'/(profile+'.json')).open('x') as target:
        json.dump({key: base64.b64encode(value).decode() for key, value in fields.items()}, target)
PY
control_browser first-use control-first-use

next_phase control-backup
executable="$MATRIX_PHASE1_RELEASE_B/bin/mx"
platform_command backup "$initial_id"
backup=$(jq -er '.result.backupId | select(length>0)' "$work/private/backup.json")
next_phase control-upgrade
platform_command upgrade "$successor_id" --bundle "$MATRIX_PHASE1_RELEASE_B" \
  --security-mail-configuration "$MATRIX_PHASE1_SECURITY_MAIL_CONFIGURATION"
assert_control_plane "$successor_id"
control_browser upgraded control-plane

next_phase control-rollback
platform_command rollback "$initial_id"
assert_control_plane "$initial_id"
next_phase control-recovery
platform_command recover "$initial_id" --backup "$backup"
assert_control_plane "$initial_id"

next_phase engine-restart
stop_engine
start_engine
next_phase retained-control-plane
for attempt in $(seq 1 90); do
  platform_command status "$initial_id"
  jq -e '.result.changed == false and (.result.previousId // "") == ""' "$work/private/status.json" >/dev/null
  if jq -e '.result.state == "READY"' "$work/private/status.json" >/dev/null; then break; fi
  sleep 2
done
assert_control_plane "$initial_id"
control_browser retained control-plane
printf 'PASS signed-control-plane-lifecycle\n'
