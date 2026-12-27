#!/usr/bin/env bash
# Restricted to scoped acceptance in the offline runner's disposable namespaces.
# The owner supplies the engine, phase recorder, private inputs and cleanup trap.
set -euo pipefail
[[ "$MATRIX_PHASE1_ROOT" == "$work/installation" ]]
case "$MATRIX_ACCEPTANCE_PROFILE" in
  control-plane|dynamic) first_mode=control-first-use; upgraded_mode=control-plane; retained_mode=control-plane ;;
  redis) first_mode=redis-first-use; upgraded_mode=redis-closed; retained_mode=redis-restored ;;
  *) exit 2 ;;
esac
[[ -z "$(ip route show default)" && -z "$(docker ps -aq)" && -z "$(docker image ls -q)" && -z "$(docker volume ls -q)" ]]
export MATRIX_PHASE1_EDGE="${MATRIX_PHASE1_EDGE:-http://127.0.0.1:8080}"
for bundle in "$MATRIX_PHASE1_RELEASE_A" "$MATRIX_PHASE1_RELEASE_B"; do
  if [[ "$MATRIX_ACCEPTANCE_PROFILE" != redis ]]; then
    jq -e '.kind == "OfflineControlPlaneRelease" and (.products // []) == [] and
      ([.images[].component] | sort) == ["apisix","audit","iam","matrix-ui","platform","postgres"]' "$bundle/release.json" >/dev/null
  else
    closed=false
    if [[ "$bundle" == "$MATRIX_PHASE1_RELEASE_B" ]]; then closed=true; fi
    jq -e --argjson closed "$closed" '.kind == "OfflineRelease" and
      [.products[].id] == ["APPLICATION_PAAS","redis"] and
      (.products[1].salesClosed // false) == $closed and
      ([.images[].component] | sort) == ["apisix","audit","iam","matrix-ui","paas","platform","postgres","redis","verification"]' "$bundle/release.json" >/dev/null
  fi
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
    jq -r '.error.code | select(type=="string" and test("^[A-Za-z0-9._-]{1,100}$"))' "$work/private/$action.stderr" || true
    if [[ "$MATRIX_ACCEPTANCE_PROFILE" == dynamic ]]; then
      docker events --since 3m --until "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --filter type=container --format '{{json .}}' |
        jq -r '[.Actor.Attributes["com.xiak.matrix.role"],.Action,.Actor.Attributes.exitCode] | @tsv' |
        grep -E '^[a-z-]+[[:space:]]+(create|start|stop|destroy|die|health_status: [a-z]+)[[:space:]]*[0-9]*$' | tail -45 || true
    fi
    return 1
  fi
  [[ ! -s "$work/private/$action.stderr" ]]
  jq -e --arg action "${action^^}" --arg id "$expected" '
    .kind == "PlatformCommandResult" and .action == $action and .status == "SUCCEEDED" and
    (.result.releaseId == $id or $action == "BACKUP") and
    (.result.state == "READY" or ($action == "STATUS" and .result.state == "NOT_READY"))' "$result" >/dev/null
  printf 'TIMING %s %ds\n' "$action" "$((SECONDS-start))"
}

assert_selection() {
  local expected=$1
  platform_command status "$expected"
  jq -e '.result.state == "READY" and .result.changed == false' "$work/private/status.json" >/dev/null
  platform_command verify "$expected"
  if [[ "$MATRIX_ACCEPTANCE_PROFILE" == redis ]]; then
    docker container ls -aq | xargs -r docker inspect | jq -se '
      add | length > 0 and all(.[]; .HostConfig.Privileged == false and
      (.Config.Image | test("devops|rabbitmq|mysql|elasticsearch|logstash|kibana|keycloak") | not)) and
      ([.[] | select(.Config.Labels["com.docker.compose.service"] == "paas-worker") |
        .Config.Env[] | select(startswith("MATRIX_PAAS_WORKER_MANAGED_")) | split("=")[0]] | sort)
        == ["MATRIX_PAAS_WORKER_MANAGED_PRODUCT_ENDPOINT_IMAGE_IDS","MATRIX_PAAS_WORKER_MANAGED_REDIS_IMAGE_IDS"]' >/dev/null
    return
  fi
  # Inspect every actual container, including stopped ones. No tenant runtime
  # may be created temporarily, and the console must not get the host engine.
  docker container ls -aq | xargs -r docker inspect | jq -se '
    add | length > 0 and all(.[]; .HostConfig.Privileged == false and
    all(.Mounts[]; (.Source | endswith("docker.sock") | not)) and
    (.Config.Image | test("paas|devops|rabbitmq|redis|mysql|elasticsearch|logstash|kibana|keycloak") | not))' >/dev/null
}

selection_browser() {
  local check=$1 mode=$2 private=retained
  if [[ "$check" == first-use ]]; then private=initial; fi
  timeout 12m "$MATRIX_BROWSER_NODE" "$MATRIX_BROWSER_SCRIPT" \
    "$work/private/$private.json" "$work/browser/node_modules/playwright/index.mjs" \
    "$work/evidence/$check" "$mode"
  if [[ "$MATRIX_ACCEPTANCE_PROFILE" != redis ]]; then
    jq -e '.status == "PASSED" and .tenantRequests == 0' "$work/evidence/$check/report.json" >/dev/null
  else
    jq -e '.status == "PASSED" and .selection == "redis"' "$work/evidence/$check/report.json" >/dev/null
  fi
}

# The credential stays inside the one disposable provider container.
# A real protocol read proves persistence separately from UI readiness.
redis_probe() {
  if [[ "$MATRIX_ACCEPTANCE_PROFILE" == control-plane ]]; then return; fi
  local phase=$1 container
  for attempt in $(seq 1 45); do
    container="$(docker ps -q --filter label=com.docker.compose.service=redis --filter health=healthy)"
    if [[ "$container" =~ ^[a-f0-9]{12}$ ]]; then break; fi
    sleep 2
  done
  [[ "$container" =~ ^[a-f0-9]{12}$ ]]
  timeout 20s docker exec "$container" sh -euc '
    export REDISCLI_AUTH="$(cat /run/secrets/redis-password)"
    if [ "$1" = initial ]; then
      redis-cli --user matrix --no-auth-warning --raw SET matrix-acceptance "$2" NX | grep -qx OK
    fi
    redis-cli --user matrix --no-auth-warning --raw GET matrix-acceptance | grep -Fxq "$2"
  ' sh "$phase" "$initial_id"
  printf 'PASS redis-record-%s\n' "$phase"
}

next_phase selected-install
executable="$MATRIX_PHASE1_RELEASE_A/bin/mx"
platform_command install "$initial_id" --bundle "$MATRIX_PHASE1_RELEASE_A" \
  --trust-key "$MATRIX_PHASE1_TRUST_KEY" --security-mail-configuration "$MATRIX_PHASE1_SECURITY_MAIL_CONFIGURATION" \
  --northbound-origin "$MATRIX_PHASE1_EDGE"
assert_selection "$initial_id"

next_phase selected-first-use
python3 - "$work" <<'PY'
import base64, json, pathlib, secrets, sys
root = pathlib.Path(sys.argv[1])
initial = (root/'installation/secrets/operator/initial-admin-password').read_bytes()
password = ('mxp1.' + secrets.token_urlsafe(32) + '-Aa1!').encode()
for profile, fields in [('initial', dict(AdministratorPassword=initial, NewPassword=password)),
                        ('retained', dict(AdministratorPassword=password))]:
    with (root/'private'/(profile+'.json')).open('x') as target:
        json.dump({key: base64.b64encode(value).decode() for key, value in fields.items()}, target)
PY
selection_browser first-use "$first_mode"
if [[ "$MATRIX_ACCEPTANCE_PROFILE" == dynamic ]]; then
  service="$MATRIX_DYNAMIC_SERVICE"
  native=false
  api=matrix-managed-api
  database=product-db
  project=mx-services
  schema=managedservice
  product_root=runtime
  case "$service" in
    APPLICATION_PAAS) native=true; api=paas-api; database=paas-db; project=mx-paas; schema=paas; product_root=hosting ;;
    DEVOPS) native=true; api=devops-api; database=devops-db; project=mx-devops; schema=delivery; product_root=devops ;;
    mysql|postgresql|rabbitmq|redis|elasticsearch|logstash|kibana|gitea|keycloak|zot) ;;
    *) exit 2 ;;
  esac
  offset=0
  # Compare actual IDs, start times, images and restart counters. Observe the
  # operator project alone so user Redis cannot be mistaken for platform DB.
  control_project="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project"}}' "$(docker ps -q --filter label=com.docker.compose.service=platform-api)")"
  [[ "$control_project" =~ ^matrix-[0-9a-f]{32}$ ]]
  capture_control() {
    docker ps -q --filter "label=com.docker.compose.project=$control_project" | xargs -r docker inspect |
      jq -eS 'if length < 6 then error("missing control processes") else
        map({role:.Config.Labels["com.docker.compose.service"],id:.Id,image:.Image,started:.State.StartedAt,restarts:.RestartCount}) | sort_by(.role) end'
  }
  capture_control > "$work/evidence/platform-before.json"
  check_product_status() {
    local generation=$1
    timeout 1m "$executable" --format json product status --root "$MATRIX_PHASE1_ROOT" >"$work/private/product-status.json"
    jq -e --argjson generation "$generation" '.kind=="ProductInventory" and
      .inventory.generation==$generation and .inventory.pending==null' "$work/private/product-status.json" >/dev/null
  }
  product() {
    local action=$1 generation=$(($2 + offset)) expected=$3 start=$SECONDS
    local selected=${product_id:-$service}
    shift 3
    local output="$work/private/product-result.json"
    local code=0
    timeout 6m "$executable" --format json product "$action" --root "$MATRIX_PHASE1_ROOT" \
      --service-id "$selected" --expected-generation "$generation" "$@" >"$output" 2>"$work/private/product-stderr" || code=$?
    if [[ "$expected" == success ]]; then
      if [[ "$code" != 0 ]]; then
        jq -r '.error.code | select(type=="string" and test("^[A-Z0-9_]+$"))' "$work/private/product-stderr" || true
        docker events --since 5m --until "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --filter type=container --format '{{json .}}' |
          jq -r 'select(.Actor.Attributes["com.xiak.matrix.role"] // "" | test("^(managed-|matrix-managed-|product-db|migration-|devops-|paas-)")) |
            [.Actor.Attributes["com.xiak.matrix.role"],.Action,.Actor.Attributes.exitCode] | @tsv' |
          grep -E '^[a-z-]+[[:space:]]+(create|start|stop|destroy|die|health_status: [a-z]+)[[:space:]]*[0-9]*$' | tail -30 || true
        docker ps -a --format '{{.Label "com.docker.compose.service"}} {{.Status}}' | grep -E '^(product-db|matrix-managed-api|managed-worker|managed-audit|devops-[a-z-]+) ' || true
        return 1
      fi
      [[ ! -s "$work/private/product-stderr" && -s "$output" ]]
      jq -e --argjson n "$((generation+1))" '.kind=="ProductInventory" and .inventory.generation==$n and
        .inventory.pending==null and .inventory.last.outcome=="SUCCEEDED"' "$output" >/dev/null
    else
      [[ "$code" != 0 && ! -s "$output" && -s "$work/private/product-stderr" ]]
      jq -e --arg error "$expected" '.kind=="ProductCommandFailure" and .error.code==$error' "$work/private/product-stderr" >/dev/null
    fi
    if [[ "$expected" == success || "$expected" == PRODUCT_CHANGE_ROLLED_BACK ]]; then
      check_product_status "$((generation+1))"
      if [[ "$expected" == success ]]; then
        cmp "$output" "$work/private/product-status.json"
      else
        jq -e '.inventory.last.outcome=="ROLLED_BACK"' "$work/private/product-status.json" >/dev/null
      fi
    fi
    capture_control > "$work/evidence/platform-current.json"
    cmp "$work/evidence/platform-before.json" "$work/evidence/platform-current.json"
    printf 'PASS product %s %s at generation %s %s %ds\n' "$selected" "$action" "$generation" "$expected" "$((SECONDS-start))"
  }
  candidate=(--bundle "$work/$service-v1.3.1" --trust-key "$work/$service-trust.json")
  initial=(--bundle "$work/$service-v1.3.0" --trust-key "$work/$service-trust.json")
  wrong="$work/wrong-trust.json"
  runtime=()
  if [[ "$native" == false ]]; then
    runtime=(--runtime-bundle "$work/runtime")
    wrong="$work/trust.json"
  fi
  initial+=("${runtime[@]}")
  next_phase dynamic-admission
  check_product_status 0
  product install 0 PRODUCT_BUNDLE_INVALID --bundle "$work/$service-v1.3.0" --trust-key "$wrong" "${runtime[@]}"
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    [[ "$service" == DEVOPS && -d "$work/gitea-v1.3.0" && -d "$work/zot-v1.3.0" ]]
    for managed in gitea zot; do
      product_id="$managed" product install 0 success --bundle "$work/$managed-v1.3.0" \
        --trust-key "$work/$managed-trust.json" --runtime-bundle "$work/runtime"
      offset=$((offset+1))
    done
    MATRIX_DYNAMIC_SERVICE=gitea selection_browser composed-order dynamic-order
  fi
  if [[ "$service" == kibana ]]; then
    product install 0 INSTALLATION_PRECONDITION_FAILED "${initial[@]}"
    product_id=elasticsearch product install 0 success --bundle "$work/elasticsearch-v1.3.0" \
      --trust-key "$work/elasticsearch-trust.json" --runtime-bundle "$work/runtime"
    offset=1
  fi
  product install 0 success "${initial[@]}"
  product install 0 success "${initial[@]}"
  product close-sales 0 INSTALLATION_COMMAND_CONFLICT
  check_product_status "$((1+offset))"
  selection_browser dynamic-order dynamic-order
  platform_command status "$initial_id"
  probe_product() {
    MATRIX_PRODUCT_PROBE="$1" timeout 6m "$work/phase1.test" -test.v -test.count=1 -test.timeout=5m -test.run '^TestIndependentProductProtocol$' \
      > "$work/private/probe.log" 2>&1 || {
        grep -Eo 'phase1 gate failed at [a-z0-9-]+' "$work/private/probe.log" | tail -3 || true
        return 1
      }
    grep -q -- '--- PASS: TestIndependentProductProtocol' "$work/private/probe.log"
    printf 'PASS retained-record %s %s\n' "$service" "$1"
  }
  capture_instances() {
    if [[ "$native" == true && -z "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
      local label=com.xiak.matrix.deployment-id
      if [[ "$service" == DEVOPS ]]; then label=com.xiak.matrix.test.gitea; fi
      docker ps -q --filter "label=$label" | xargs -r docker inspect |
        jq -eS 'select(length==1) | map({id:.Id,image:.Image,started:.State.StartedAt,restarts:.RestartCount})'
      return
    fi
    local instance="$service"
    if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then instance=gitea; fi
    docker ps -q --filter label=com.xiak.matrix.managedservice.installation | xargs -r docker inspect |
      jq -eS --arg id "live-$instance" 'map({owner:.Config.Labels["com.xiak.matrix.managedservice.installation"],role:.Config.Labels["com.docker.compose.service"],id:.Id,image:.Image,started:.State.StartedAt,restarts:.RestartCount}) |
        sort_by(.id) | select(any(.[]; .owner==$id))'
  }
  if [[ "$service" == DEVOPS ]]; then
    source "$(dirname "$MATRIX_SELECTION_GATE")/accept-devops-delivery.sh"
    setup_source
    prepare_runner
    if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then prepare_console; fi
  fi
  probe_product initial
  capture_instances > "$work/evidence/instances-before.json"
  # Start the change only after a real browser has read the previous
  # admission. Keep sampling until mx verifies the final product receipt.
  observe_product_change() (
    local mode="directory-$1" observer
    shift
    local signal="$work/private/$mode"
    [[ ! -e "$signal.ready" && ! -e "$signal.done" ]]
    selection_browser "$mode" "$mode" &
    observer=$!
    trap ': > "$signal.done"; wait "$observer" || true' EXIT
    for ((tick=0; tick<600; tick++)); do
      [[ -f "$signal.ready" ]] && break
      kill -0 "$observer"
      sleep 0.2
    done
    [[ -f "$signal.ready" ]]
    product "$@"
    : > "$signal.done"
    wait "$observer"
    trap - EXIT
    jq -c '.directoryReads' "$work/evidence/$mode/report.json"
  )
  next_phase dynamic-compensation
  # Drop the new API once after a real Compose cutover. Only this isolated
  # test client receives the fault injector. Restoration must use A again.
  export MATRIX_REAL_DOCKER MATRIX_FAULT_FLAG MATRIX_FAULT_API="$api" MATRIX_FAULT_PROJECT="$project"
  MATRIX_REAL_DOCKER="$(command -v docker)"
  MATRIX_FAULT_FLAG="$work/private/fault-observed"
  mkdir -m 700 "$work/private/inject"
  cat > "$work/private/inject/docker" <<'FAULT'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == compose && "$3" == "$MATRIX_FAULT_PROJECT"-* && "$6" == up && "${!#}" == never && ! -e "$MATRIX_FAULT_FLAG" ]]; then
  "$MATRIX_REAL_DOCKER" "$@"
  target="$("$MATRIX_REAL_DOCKER" ps -q --filter "label=com.docker.compose.service=$MATRIX_FAULT_API" --filter "label=com.docker.compose.project=$3")"
  [[ "$target" =~ ^[0-9a-f]{12}$ ]]
  "$MATRIX_REAL_DOCKER" stop --time 10 "$target" >/dev/null
  printf 'fault\n' > "$MATRIX_FAULT_FLAG"
  exit 1
fi
exec "$MATRIX_REAL_DOCKER" "$@"
FAULT
  chmod 700 "$work/private/inject/docker"
  PATH="$work/private/inject:$PATH" observe_product_change compensation upgrade 1 PRODUCT_CHANGE_ROLLED_BACK "${candidate[@]}"
  [[ -s "$MATRIX_FAULT_FLAG" ]]
  selection_browser dynamic-compensated dynamic-retained
  probe_product compensation
  next_phase dynamic-upgrade
  observe_product_change upgrade upgrade 2 success "${candidate[@]}"
  selection_browser dynamic-upgrade dynamic-upgrade
  probe_product upgrade
  observe_product_change rollback rollback 3 success
  selection_browser dynamic-rollback dynamic-retained
  probe_product rollback
  if [[ "$service" == DEVOPS ]]; then submit_change; fi
  next_phase dynamic-sales
  product close-sales 4 success
  selection_browser dynamic-sales dynamic-closed
  jq -e '.execution.ungrantedIdentityDenied==true' "$work/evidence/dynamic-sales/report.json" >/dev/null
  if [[ "$native" == true ]]; then probe_product closed; fi
  # Uninstall must compensate while a previously admitted MR still needs work.
  if [[ "$service" == DEVOPS ]]; then
    [[ "$(delivery_sql 'SELECT state FROM delivery.pipeline_runs')" == VERIFYING ]]
  fi
  product uninstall 5 PRODUCT_CHANGE_ROLLED_BACK
  probe_product protected
  if [[ "$service" == DEVOPS ]]; then run_delivery; fi
  capture_instances > "$work/evidence/instances-current.json"
  cmp "$work/evidence/instances-before.json" "$work/evidence/instances-current.json"
  # The host has remained unchanged through every product-only operation.
  # Exercise the reverse direction in its own explicit maintenance window.
  cp "$work/evidence/platform-before.json" "$work/evidence/platform-unchanged.json"
  next_phase dynamic-platform-maintenance
  capture_product_data() {
    if [[ "$native" == true ]]; then
      docker ps -q --filter "label=com.docker.compose.project=$project-${control_project#matrix-}" |
        xargs -r docker inspect | jq -eS --arg db "$database" '
          map({role:.Config.Labels["com.docker.compose.service"],id:.Id,image:.Image,started:.State.StartedAt,restarts:.RestartCount}) |
          map(select(.role==$db or (.role | endswith("-worker")))) | sort_by(.role) |
          select(length==2 and any(.[]; .role==$db) and any(.[]; .role | endswith("-worker")))'
      return
    fi
    docker ps --format '{{.ID}} {{.Label "com.docker.compose.service"}}' | awk '$2 ~ /^(product-db|managed-worker)$/ { print $1 }' |
      xargs -r docker inspect | jq -eS 'map({role:.Config.Labels["com.docker.compose.service"],id:.Id,image:.Image,started:.State.StartedAt,restarts:.RestartCount}) |
        sort_by(.role) | select(map(.role)==["managed-worker","product-db"])'
  }
  verify_maintenance() {
    platform_command verify "$2"
    capture_product_data > "$work/evidence/product-$1.json"
    cmp "$work/evidence/product-before.json" "$work/evidence/product-$1.json"
    capture_instances > "$work/evidence/instances-current.json"
    cmp "$work/evidence/instances-before.json" "$work/evidence/instances-current.json"
    check_product_status "$((6+offset))"
    probe_product "platform-$1"
    if [[ "$service" == DEVOPS ]]; then retained_run | cmp "$work/evidence/run-before.sha256" -; fi
    selection_browser "platform-$1" dynamic-maintained
  }
  # The host cleanup inventory includes migration containers sharing the
  # host owner label. No persistent product process may be selected by it.
  process_count=4
  if [[ "$service" == DEVOPS ]]; then process_count=8; fi
  docker ps -aq --filter "label=com.docker.compose.project=$project-${control_project#matrix-}" |
    xargs -r docker inspect | jq -e --argjson count "$process_count" --arg installation "mxi-${control_project#matrix-}" '
      length==$count and all(.[]; .Config.Labels["com.xiak.matrix.product-installation"]==$installation
        and .Config.Labels["com.xiak.matrix.installation"]==null)' >/dev/null
  capture_product_data > "$work/evidence/product-before.json"
  executable="$MATRIX_PHASE1_RELEASE_B/bin/mx"
  platform_command backup "$initial_id"
  backup=$(jq -er '.result.backupId | select(length>0)' "$work/private/backup.json")
  platform_command upgrade "$successor_id" --bundle "$MATRIX_PHASE1_RELEASE_B" \
    --security-mail-configuration "$MATRIX_PHASE1_SECURITY_MAIL_CONFIGURATION"
  verify_maintenance upgrade "$successor_id"
  platform_command rollback "$initial_id"
  verify_maintenance rollback "$initial_id"
  platform_command recover "$initial_id" --backup "$backup"
  verify_maintenance recovery "$initial_id"
  next_phase dynamic-engine-restart
  stop_engine
  start_engine
  for attempt in $(seq 1 90); do
    if [[ "$(docker ps -q --filter health=healthy --filter "label=com.docker.compose.service=$api")" =~ ^[a-f0-9]{12}$ ]]; then break; fi
    sleep 2
  done
  capture_control > "$work/evidence/platform-restarted.json"
  cp "$work/evidence/platform-restarted.json" "$work/evidence/platform-before.json"
  if [[ "$service" == APPLICATION_PAAS ]]; then
    capture_instances > "$work/evidence/instances-restarted.json"
    jq -e --slurpfile before "$work/evidence/instances-before.json" '
      .[0].id == $before[0][0].id and .[0].image == $before[0][0].image and
      .[0].started != $before[0][0].started' "$work/evidence/instances-restarted.json" > /dev/null
  fi
  probe_product restart
  selection_browser dynamic-terminate dynamic-terminate
  if [[ "$native" == true ]]; then probe_product terminate; fi
  if [[ -z "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    [[ -z "$(docker ps -aq --filter label=com.xiak.matrix.managedservice.installation)" ]]
  fi
  if [[ "$service" == DEVOPS ]]; then
    retained_run | cmp "$work/evidence/run-before.sha256" -
    docker network disconnect "$source_network" "${source_ingress:-independent-source}"
  fi
  next_phase dynamic-retire
  for attempt in $(seq 1 30); do
    pending="$(docker exec "$(docker ps -q --filter "label=com.docker.compose.service=$database")" psql -U matrix -d matrix -Atc "SELECT count(*) FROM $schema.audit_outbox WHERE status <> 'DELIVERED'")"
    if [[ "$pending" == 0 ]]; then break; fi
    sleep 2
  done
  [[ "$pending" == 0 ]]
  if [[ "$service" == kibana ]]; then
    product_id=elasticsearch product close-sales 6 success
    product_id=elasticsearch product uninstall 7 INSTALLATION_PRECONDITION_FAILED
    product_id=elasticsearch product open-sales 7 success
    offset=$((offset+2))
  fi
  product uninstall 6 success
  jq -e --arg id "$service" 'all(.inventory.bindings[]; .id!=$id) and .inventory.retained[$id]!=null' "$work/private/product-result.json" >/dev/null
  [[ -d "$MATRIX_PHASE1_ROOT/products/$product_root/data/postgres" ]]
  if [[ "$service" != kibana && -z "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    assert_selection "$initial_id"
    selection_browser dynamic-empty control-plane
  fi
  next_phase dynamic-reattach
  # A retired product keeps its existing tenant authority and starts closed.
  # Reopening is explicit, and cannot resurrect a terminated resource.
  product install 7 success "${initial[@]}"
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    MATRIX_VERIFY_LEDGER="$(jq -er '.manifestDigest' "$work/evidence/artifact.json")" selection_browser dynamic-reattach dynamic-reattached
    jq -e '.execution.ledgerVerified == true' "$work/evidence/dynamic-reattach/report.json" >/dev/null
    echo 'PASS pipeline console retained the exact Zot artifact on reattach'
  else
    selection_browser dynamic-reattach dynamic-reattached
  fi
  if [[ "$native" == true ]]; then probe_product reattached; fi
  if [[ "$service" == DEVOPS ]]; then retained_run | cmp "$work/evidence/run-before.sha256" -; fi
  product open-sales 8 success
  selection_browser dynamic-reopen dynamic-reopened
  if [[ "$native" == true ]]; then probe_product reopened; fi
  product close-sales 9 success
  product uninstall 10 success
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    probe_retained_delivery
    product_id=gitea product close-sales 11 success
    MATRIX_DYNAMIC_SERVICE=gitea selection_browser composed-terminate dynamic-terminate
    [[ -z "$(docker ps -aq --filter label=com.xiak.matrix.managedservice.installation)" ]]
    product_id=gitea product uninstall 12 success
    product_id=zot product close-sales 13 success
    product_id=zot product uninstall 14 success
    unset MATRIX_COMPOSE_DELIVERY
  fi
  if [[ "$service" == kibana ]]; then
    product_id=elasticsearch product close-sales 11 success
    product_id=elasticsearch product uninstall 12 success
  fi
  jq -e '.inventory.bindings==[]' "$work/private/product-result.json" >/dev/null
  assert_selection "$initial_id"
  selection_browser dynamic-final control-plane
  printf 'PASS independent-%s-lifecycle\n' "$service"
  return 0
fi
redis_probe initial

# Exercise failure isolation only inside the empty, private engine verified
# above. Both the release and Compose service must match one running target.
if [[ "$MATRIX_ACCEPTANCE_PROFILE" == redis ]]; then
  tls=()
  if [[ "$MATRIX_PHASE1_EDGE" == https://* ]]; then tls=(--cacert "$SSL_CERT_FILE"); fi
  for target in paas-api platform-api; do
    next_phase "selected-$target-outage"
    container="$(docker ps -q --filter "label=com.docker.compose.service=$target" --filter "label=com.xiak.matrix.release=$initial_id")"
    [[ "$container" =~ ^[0-9a-f]{12}$ ]]
    timeout 30s docker stop --time 10 "$container" >/dev/null
    [[ "$(docker inspect -f '{{.State.Running}}' "$container")" == false ]]
    if [[ "$target" == paas-api ]]; then
      curl --fail --silent --max-time 10 "${tls[@]}" "$MATRIX_PHASE1_EDGE/api/platform/ready" |
        jq -e --arg id "$initial_id" '.state == "READY" and .releaseId == $id' >/dev/null
      printf 'PASS platform-ready-during-hosting-outage\n'
    fi
    redis_probe "$target-outage"
    timeout 30s docker start "$container" >/dev/null
    for attempt in $(seq 1 45); do
      if [[ "$(docker inspect -f '{{.State.Health.Status}}' "$container")" == healthy ]]; then break; fi
      sleep 2
    done
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "$container")" == healthy ]]
  done
fi

next_phase selected-backup
executable="$MATRIX_PHASE1_RELEASE_B/bin/mx"
platform_command backup "$initial_id"
backup=$(jq -er '.result.backupId | select(length>0)' "$work/private/backup.json")
next_phase selected-upgrade
platform_command upgrade "$successor_id" --bundle "$MATRIX_PHASE1_RELEASE_B" \
  --security-mail-configuration "$MATRIX_PHASE1_SECURITY_MAIL_CONFIGURATION"
assert_selection "$successor_id"
redis_probe sales-closed
selection_browser upgraded "$upgraded_mode"

next_phase selected-rollback
platform_command rollback "$initial_id"
assert_selection "$initial_id"
redis_probe rollback
next_phase selected-recovery
platform_command recover "$initial_id" --backup "$backup"
assert_selection "$initial_id"

redis_probe recovery
next_phase engine-restart
stop_engine
start_engine
next_phase retained-selection
for attempt in $(seq 1 90); do
  platform_command status "$initial_id"
  jq -e '.result.changed == false and (.result.previousId // "") == ""' "$work/private/status.json" >/dev/null
  if jq -e '.result.state == "READY"' "$work/private/status.json" >/dev/null; then break; fi
  sleep 2
done
assert_selection "$initial_id"
redis_probe restart
selection_browser retained "$retained_mode"
printf 'PASS signed-%s-lifecycle\n' "$MATRIX_ACCEPTANCE_PROFILE"
