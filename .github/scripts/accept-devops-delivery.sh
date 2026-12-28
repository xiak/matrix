#!/usr/bin/env bash
# Only sourced by the cold, disconnected DevOps acceptance job.
set -Eeuo pipefail
trap 'printf "DevOps gate failed at %s line %d\n" "${FUNCNAME[0]:-selection}" "$LINENO" >&2' ERR
[[ "$MATRIX_DYNAMIC_SERVICE" == DEVOPS && "$MATRIX_PHASE1_ROOT" == "$work/installation" ]]
[[ -z "$(ip route show default)" ]]
delivery="$work/private/delivery"
mkdir -m 700 "$delivery"
source_network="mx-devops-${control_project#matrix-}_source"
origin=https://gitea.phase1.invalid:3000
owner=matrix
repo=/api/v1/repos/matrix/service

delivery_sql() {
  docker exec "$(docker ps -q --filter label=com.docker.compose.service=devops-db)" psql -U matrix -d matrix -v ON_ERROR_STOP=1 -Atc "$1"
}

devops_command() {
  "$executable" --format json devops "$@" >"$delivery/mx.json" 2>"$delivery/error.json" || {
    jq -r '.error.code | select(type=="string" and test("^[A-Z0-9_]+$"))' "$delivery/error.json" || true
    return 1
  }
}

gitea() {
  local login=()
  if [[ -f "$delivery/login" ]]; then login=(--netrc-file "${source_login:-$delivery/login}"); fi
  curl --silent --show-error --fail --max-time 25 --noproxy '*' --cacert "$delivery/trust.crt" \
    --connect-to gitea.phase1.invalid:3000:127.0.0.1:13000 "${login[@]}" \
    -H 'Content-Type: application/json' "${public_origin:-$origin}$1" "${@:2}"
}

setup_external_source() {
  (cd "$work/private" && sha256sum --check gitea.sha256)
  docker load -i "$work/private/gitea.tar" > /dev/null
  local image
  image="$(docker image inspect --format '{{.Id}}' matrix.local/test-gitea:1.27.3)"
  [[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
  mkdir "$delivery/provider"
  (
    cd "$delivery/provider"
    openssl req -new -newkey rsa:2048 -nodes -x509 -days 30 -subj '/CN=Matrix disposable source CA' \
      -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
      -keyout ../ca.key -out ../trust.crt 2>/dev/null
    openssl req -new -newkey rsa:2048 -nodes -subj '/CN=gitea.phase1.invalid' -keyout server.key -out ../leaf.csr 2>/dev/null
    printf 'subjectAltName=DNS:gitea.phase1.invalid\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > ../extensions
    openssl x509 -req -days 14 -in ../leaf.csr -CA ../trust.crt -CAkey ../ca.key -CAcreateserial -extfile ../extensions -out server.crt 2>/dev/null
    cat > app.ini <<'INI'
APP_NAME = Matrix acceptance
RUN_MODE = prod
RUN_USER = git
WORK_PATH = /var/lib/gitea
[server]
DOMAIN = gitea.phase1.invalid
ROOT_URL = https://gitea.phase1.invalid:3000/
PROTOCOL = https
HTTP_PORT = 3000
CERT_FILE = /fixture/server.crt
KEY_FILE = /fixture/server.key
DISABLE_SSH = true
OFFLINE_MODE = true
APP_DATA_PATH = /var/lib/gitea/data
[database]
DB_TYPE = sqlite3
PATH = /var/lib/gitea/gitea.db
[repository]
ROOT = /var/lib/gitea/git/repositories
[service]
DISABLE_REGISTRATION = true
[actions]
ENABLED = false
[security]
INSTALL_LOCK = true
INI
    printf 'SECRET_KEY = %s\nINTERNAL_TOKEN = %s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 64)" >> app.ini
    chown 1000:1000 . app.ini server.crt server.key
  )
  docker run -d --name independent-source --label com.xiak.matrix.test.gitea=true --pull never --restart unless-stopped \
    --network "$source_network" --network-alias gitea.phase1.invalid -p 127.0.0.1:13000:3000 \
    --mount "type=bind,src=$delivery/provider,dst=/fixture" --entrypoint /usr/local/bin/gitea \
    "$image" web --config /fixture/app.ini > /dev/null
  local password
  password="Mx1!$(openssl rand -hex 24)"
  for _ in $(seq 1 60); do
    if gitea /api/v1/version 2>/dev/null | jq -e '.version=="1.27.3"' >/dev/null; then break; fi
    sleep 1
  done
  gitea /api/v1/version | jq -e '.version=="1.27.3"' >/dev/null
  docker exec independent-source /usr/local/bin/gitea admin user create --config /fixture/app.ini --username matrix \
    --password "$password" --email ci@matrix.invalid --must-change-password=false >"$delivery/create.log" 2>&1
  printf 'machine gitea.phase1.invalid login matrix password %s\n' "$password" > "$delivery/login"
  unset password
}

setup_hosted_source() {
  local engine port fingerprint alias
  source_ingress="$(docker ps -q --filter label=com.xiak.matrix.managedservice.installation=live-gitea --filter label=com.docker.compose.service=gitea-endpoint)"
  engine="$(docker ps -q --filter label=com.xiak.matrix.managedservice.installation=live-gitea --filter label=com.docker.compose.service=gitea)"
  [[ "$engine" =~ ^[0-9a-f]{12}$ && "$source_ingress" =~ ^[0-9a-f]{12}$ ]]
  port="$(docker port "$source_ingress" 13306/tcp | sed -n 's/^127\.0\.0\.1://p')"
  [[ "$port" =~ ^[23][0-9]{4}$ ]]
  public_origin="https://127.0.0.1:$port"
  owner=matrix_owner
  repo="/api/v1/repos/$owner/service"
  docker cp "$engine:/run/matrix/server.crt" "$delivery/trust.crt"
  chmod 600 "$delivery/trust.crt"
  fingerprint="$(openssl x509 -in "$delivery/trust.crt" -outform der | sha256sum | cut -c1-48)"
  alias="git-$port-$fingerprint.managed.matrix.invalid"
  origin="https://$alias:13306"
  # Only the unprivileged TLS ingress joins this network. Never attach the
  # engine, mount its data or hand its owner password to a DevOps process.
  docker network connect --alias "$alias" "$source_network" "$source_ingress"
  { printf 'machine 127.0.0.1 login matrix_owner password '; docker exec "$engine" cat /run/matrix/password; printf '\n'; } > "$delivery/login"
  chmod 600 "$delivery/login"
  gitea /api/v1/version | jq -e '.version=="1.27.3"' >/dev/null
}

setup_source() {
  next_phase devops-source
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then setup_hosted_source; else setup_external_source; fi
  gitea /api/v1/user/repos -d '{"name":"service","auto_init":true,"private":true,"default_branch":"main"}' > "$delivery/repo"
  jq -e --arg name "$owner/service" '.id==1 and .full_name==$name and .default_branch=="main"' "$delivery/repo" >/dev/null
  openssl rand -hex 32 | tr -d '\n' > "$delivery/webhook"
  local permission purpose
  for purpose in fetch report; do
    permission=read
    if [[ "$purpose" == report ]]; then permission=write; fi
    jq -nc --arg p "$purpose" --arg s "$permission:repository" '{name:$p,scopes:[$s,"read:user"]}' |
      gitea "/api/v1/users/$owner/tokens" --data-binary @- | jq -jer '.sha1 | select(length>=32)' > "$delivery/$purpose"
  done
  devops_command source-trust apply --root "$MATRIX_PHASE1_ROOT" --tenant organization-default \
    --endpoint-origin "$origin" --from-file "$delivery/trust.crt"
  for purpose in webhook fetch report; do
    devops_command source-credential apply --root "$MATRIX_PHASE1_ROOT" --tenant organization-default \
      --purpose "${purpose^^}" --reference "phase1-$purpose" --from-file "$delivery/$purpose"
  done
  echo 'PASS real Gitea 1.27.3 and scoped source authority'
}

enable_native_events() {
  local api engine private control image
  api="$(docker ps -q --filter label=com.docker.compose.service=devops-api)"
  engine="$(docker ps -q --filter label=com.xiak.matrix.managedservice.installation=live-gitea --filter label=com.docker.compose.service=gitea)"
  [[ "$api" =~ ^[0-9a-f]{12}$ && "$engine" =~ ^[0-9a-f]{12}$ ]]
  private="$(docker inspect "$engine" | jq -er '.[0].NetworkSettings.Networks | keys | select(length==1 and (.[0]|endswith("_private"))) | .[0]')"
  control="${source_network%_source}_control"
  docker inspect "$api" | jq -e --arg name "$control" '.[0].NetworkSettings.Networks[$name].Aliases | index("devops-api") != null' >/dev/null
  image="$(docker inspect --format '{{.Image}}' "$api")"
  # No operator token, signing material, socket, host mount or published port.
  native_relay="$(docker create --pull never --network "$control" --read-only --user 65532:65532 \
    --cap-drop ALL --security-opt no-new-privileges=true --pids-limit 48 --memory 96m --cpus 0.5 \
    --sysctl net.ipv4.ip_forward=0 --sysctl net.ipv6.conf.all.forwarding=0 --no-healthcheck \
    --entrypoint /matrix/bin/matrix-devops "$image" webhook-relay organization-default phase1-source)"
  [[ "$native_relay" =~ ^[0-9a-f]{64}$ ]]
  docker start "$native_relay" >/dev/null
  docker network connect --alias matrix-events "$private" "$native_relay"
  # Prove the private listener is reachable from Gitea before creating a
  # one-shot provider event. The GET is rejected and cannot admit a run.
  local engine_pid relay_ip probe
  engine_pid="$(docker inspect -f '{{.State.Pid}}' "$engine")"
  relay_ip="$(docker inspect "$native_relay" | jq -er --arg n "$private" '.[0].NetworkSettings.Networks[$n].IPAddress')"
  [[ "$engine_pid" =~ ^[1-9][0-9]*$ && "$relay_ip" =~ ^[0-9.]+$ ]]
  probe="$(nsenter -t "$engine_pid" -n curl -sS --max-time 3 --retry 10 --retry-connrefused --retry-delay 1 \
    --noproxy '*' -o /dev/null -w '%{http_code}' "http://$relay_ip:8181/gitea")"
  [[ "$probe" == 404 ]]
  echo 'PASS private webhook listener reachable from Gitea'
}

flush_source() {
  local engine
  engine="$(docker ps -q --filter label=com.xiak.matrix.managedservice.installation=live-gitea --filter label=com.docker.compose.service=gitea)"
  # Complete queued pushes from fixture setup before opening the MR. A late
  # branch update can otherwise notify a PR that did not exist at push time.
  timeout 75s docker exec -e SSL_CERT_FILE=/run/matrix/server.crt "$engine" \
    gitea manager flush-queues --config /tmp/gitea/active.ini --timeout 60s >/dev/null
  echo 'PASS Gitea processed branch setup before MR creation'

}

seed_prices() {
  # Put the existing pricing behavior on the default branch first.
  printf 'package main\nfunc Payable(cents int) int { return cents }\n' | base64 -w0 |
    jq -Rsc '{branch:"main",content:.,message:"Baseline order pricing"}' |
    gitea "$repo/contents/cmd/orders/pricing.go" --data-binary @- > "$delivery/price-base"
}

submit_change() {
  next_phase devops-admission
  local source_ready state
  for _ in $(seq 1 90); do
    source_ready="$(delivery_sql "SELECT string_agg(document#>>'{status,health}',',') FROM (SELECT document FROM delivery.source_connections UNION ALL SELECT document FROM delivery.repository_bindings) AS observations")"
    if [[ "$source_ready" == READY,READY ]]; then break; fi
    sleep 2
  done
  if [[ "$source_ready" != READY,READY ]]; then
    delivery_sql "SELECT document#>>'{status,reason}' FROM delivery.source_connections UNION ALL SELECT document#>>'{status,reason}' FROM delivery.repository_bindings" | grep -E '^[A-Z_]+$' || true
    return 1
  fi
  if [[ -z "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then seed_prices; fi
  local price_sha
  price_sha="$(jq -er '.content.sha | select(test("^[0-9a-f]{40}$"))' "$delivery/price-base")"
  local branch=main name path
  for name in go.mod sum.go sum_test.go; do
    path="cmd/orders/$name"
    if [[ "$name" == go.mod ]]; then path="$name"; fi
    case "$name" in
      go.mod) printf 'module example.invalid/sum\n\ngo 1.26\n' ;;
      sum.go) cat <<'GO'
package main

import ("fmt"; "os"; "net/http"; "strconv"; "time")

func Add(a, b int) int { return a+b }
func main() {
 if os.Getenv("MATRIX_GENERATION")=="" {fmt.Println(Add(4,7));return}
 mux:=http.NewServeMux()
 mux.HandleFunc("GET /quote", func(w http.ResponseWriter,r *http.Request){
  n,err:=strconv.Atoi(r.URL.Query().Get("cents"))
  if err!=nil||n<0||n>100000000 {http.Error(w,"invalid amount",400);return}
  fmt.Fprint(w,Payable(n))
 })
 mux.HandleFunc("GET /ready",func(w http.ResponseWriter,r *http.Request){fmt.Fprint(w,"ok")})
 server:=http.Server{Addr:":8080",Handler:mux,ReadHeaderTimeout:3*time.Second}
 if server.ListenAndServe()!=nil{os.Exit(1)}
}
GO
      ;;
      sum_test.go) printf 'package main\n\nimport ("testing"; "os"; "net"; "time")\n\nfunc TestSum(t *testing.T) {\n\tif Payable(4999)!=4999 || Payable(5000)!=4500 || Payable(12345)!=11111 || Payable(20000)!=18000 || Payable(25000)!=23000 || Add(4, 7) != 11 {t.Fatal("sum")}\n\tfor _,p:=range []string{"/run/delivery.sock","/var/run/docker.sock","/workspace/registry-writer","/workspace/src/../gateway-token"} { if _,e:=os.Stat(p);!os.IsNotExist(e){t.Fatal("privileged mount")} }\n\tif c,e:=net.DialTimeout("tcp","127.0.0.1:5000",time.Second);e==nil {c.Close();t.Fatal("registry visible")}\n}\n' ;;
    esac | base64 -w0 | jq -Rsc --arg branch "$branch" '{branch:$branch,content:.,message:"Verify sum"} + (if $branch=="main" then {new_branch:"feat/sum"} else {} end)' |
      gitea "$repo/contents/$path" --data-binary @- > /dev/null
    branch=feat/sum
  done
  printf 'package main\nfunc Payable(cents int) int { if cents<5000{return cents};return cents-min(cents/10,2000) }\n' |
    base64 -w0 | jq -Rsc --arg sha "$price_sha" '{branch:"feat/sum",sha:$sha,content:.,message:"Cap the qualifying order discount at twenty dollars"}' |
    gitea "$repo/contents/cmd/orders/pricing.go" -X PUT --data-binary @- >/dev/null
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then flush_source; start_runner; fi
  gitea "$repo/pulls" -d '{"base":"main","head":"feat/sum","title":"Apply 10% from 5000 cents with a 2000 cent discount cap"}' > "$delivery/pull"
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    for _ in $(seq 1 45); do
      if [[ "$(delivery_sql 'SELECT count(*) FROM delivery.pipeline_runs')" == 1 ]]; then break; fi
      [[ "$(docker inspect -f '{{.State.Running}}' "$native_relay")" == true ]]
      sleep 1
    done
    if [[ "$(delivery_sql 'SELECT count(*) FROM delivery.source_events')" != 1 ]]; then
      gitea "$repo/hooks/$(cat "$delivery/hook-id")" |
        jq -c '{active, last_status: (.last_status | select(.=="success" or .=="failure" or .==""))}' || true
      delivery_sql "SELECT 'events',count(*) FROM delivery.source_events UNION ALL SELECT 'runs',count(*) FROM delivery.pipeline_runs"
      delivery_sql "SELECT document#>>'{input,change,action}',left(document#>>'{input,change,headCommit}',12),count(*) FROM delivery.pipeline_runs GROUP BY 1,2" |
        grep -E '^[A-Z_]+\|[a-f0-9]{12}\|[0-9]+$' || true
      docker logs "$native_relay" 2>&1 | grep -Eo 'webhook response [1-5][0-9]{2}' | tail -4 || true
      return 1
    fi
    echo 'PASS native Gitea MR signature, private relay and admission'
  else
    replay_external_event
  fi
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.pipeline_runs')" == 1 ]]
  for _ in $(seq 1 60); do
    state="$(delivery_sql 'SELECT state FROM delivery.pipeline_runs')"
    if [[ "$state" == VERIFYING ]]; then break; fi
    sleep 2
  done
  printf 'DevOps admitted %s\n' "$state"
  [[ "$state" == VERIFYING ]]
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then
    # Require a healthy runner across a complete 10 s idle poll with work pending.
    curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-connrefused --retry-delay 1 \
      --max-time 3 http://127.0.0.1:18987/ready >/dev/null
    sleep 12
    kill -0 "$runner_pid"
    curl --noproxy '*' --fail --silent --show-error --max-time 3 http://127.0.0.1:18987/ready >/dev/null
    # The first claim creates the VERIFY task. Before it, only the run exists.
    [[ "$(delivery_sql 'SELECT state FROM delivery.pipeline_runs')" == VERIFYING ]]
    [[ "$(delivery_sql "SELECT count(*) FROM delivery.pipeline_run_tasks WHERE stage='VERIFY'")" == 0 ]]
    # Drain the verification slot for product maintenance. The independent
    # delivery agent stays online and must acknowledge the console resume.
    kill -TERM "$runner_pid"
    wait "$runner_pid"
    MATRIX_CONSOLE_ACTION=resume selection_browser resume-executor dynamic-retained
    jq -e '.execution.consoleStage=="ready"' "$work/evidence/resume-executor/report.json" >/dev/null
    [[ "$(delivery_sql 'SELECT count(*) FROM delivery.executor_assignments')" == 3 ]]
    [[ "$(delivery_sql 'SELECT state FROM delivery.pipeline_runs')" == VERIFYING ]]
    echo 'PASS paused with an online runner, resumed from console and queued for the same slot'
  fi
}

replay_external_event() {
  local state
  # Repeat one exact signed envelope to exercise deduplication on the external profile.
  python3 - "$delivery" <<'PY'
import hashlib,hmac,json,pathlib,sys,uuid
p=pathlib.Path(sys.argv[1])
r=json.loads((p/'repo').read_bytes())
pr=json.loads((p/'pull').read_bytes())
assert pr['base']['repo_id']==r['id'] and pr['head']['sha']!=pr['base']['sha']
body=json.dumps(dict(action='opened',number=pr['number'],pull_request=pr,repository=r),separators=(',',':')).encode()
(p/'body').write_bytes(body)
signature=hmac.new((p/'webhook').read_bytes(),body,hashlib.sha256).hexdigest()
(p/'headers').write_text('X-Gitea-Event: pull_request\nX-Gitea-Delivery: '+str(uuid.uuid4())+'\nX-Gitea-Signature: '+signature+'\n')
PY
  local tls=()
  if [[ "$MATRIX_PHASE1_EDGE" == https://* ]]; then tls=(--cacert "$SSL_CERT_FILE"); fi
  for _ in 1 2; do
    state="$(curl --silent --show-error --max-time 30 "${tls[@]}" --output "$delivery/response" -w '%{http_code}' \
      -H 'Content-Type: application/json' -H "@$delivery/headers" --data-binary "@$delivery/body" \
      "$MATRIX_PHASE1_EDGE/api/platform/devops/v1/source-ingress/organization-default/phase1-source")"
    printf 'DevOps source event HTTP %s\n' "$state"
    [[ "$state" == 204 ]]
  done
}

prepare_runner() {
  next_phase devops-enrollment
  local node="$delivery/node" binary="$delivery/export/runner/linux-amd64"
  devops_command runner-node export-release --root "$MATRIX_PHASE1_ROOT" --output "$delivery/export"
  local server runner
  server="$(jq -er '.result.serverCAFingerprint' "$delivery/mx.json")"
  runner="$(jq -er '.result.runnerCAFingerprint' "$delivery/mx.json")"
  devops_command runner-node request --root "$node" --release "$delivery/export" --trust-key "$work/trust.json" \
    --installation "mxi-${control_project#matrix-}" --node managed-slot-host --slots 1 --gateway-origin https://127.0.0.1:8444 \
    --server-ca-fingerprint "$server" --runner-ca-fingerprint "$runner"
  devops_command runner-node enroll --root "$MATRIX_PHASE1_ROOT" --request "$node/enrollment-request.json" --output "$delivery/issued.json"
  # Run the signed binary with the same isolated credential and storage
  # permissions as a service unit. This VM does not run systemd in its private namespace.
  mkdir -m 700 "$delivery/credentials"
  jq -er '.document.slots[0].certificate' "$delivery/issued.json" | base64 -d > "$delivery/credentials/client.crt"
  jq -er '.document.serverCA' "$delivery/issued.json" | base64 -d > "$delivery/credentials/server-ca.pem"
  cp "$node/secrets/slots/1/client.key" "$delivery/credentials/client.key"
  chmod 400 "$delivery/credentials/"*
  chmod 500 "$delivery/credentials"
  # Dedicated native engine with no bridge and an independent image store.
  cmp "$binary/runtime/gvisor-x86_64.tar.zstd" "$work/gvisor.tar.zstd"
  mkdir "$delivery/runtime"
  tar --zstd -xf "$binary/runtime/gvisor-x86_64.tar.zstd" -C "$delivery/runtime"
  chmod 755 "$delivery/runtime/runsc"
  printf '%s  %s\n' d6204aea92238e2453d5445c885b9d2e5eb8f82915568ec50edf9dbe12a3ac74 "$work/private/runner-engine.tgz" | sha256sum --check
  tar -xzf "$work/private/runner-engine.tgz" -C "$delivery/runtime"
  jq -n --arg runsc "$delivery/runtime/runsc" '{features:{"containerd-snapshotter":false},runtimes:{runsc:{path:$runsc}}}' > "$delivery/daemon.json"
  PATH="$delivery/runtime/docker:$PATH" dockerd --config-file "$delivery/daemon.json" --data-root "$delivery/engine" --exec-root /run/delivery \
    --pidfile /run/delivery.pid --host unix:///run/delivery.sock --bridge=none --iptables=false --ip6tables=false \
    --ip-masq=false --storage-driver overlay2 >"$delivery/daemon.log" 2>&1 &
  delivery_engine=$!
  (
    export PATH="$delivery/runtime/docker:$PATH" DOCKER_HOST=unix:///run/delivery.sock
    for _ in $(seq 1 45); do
      if docker info >/dev/null 2>&1; then break; fi
      kill -0 "$delivery_engine"
      sleep 1
    done
    docker info --format 'runner engine={{.ServerVersion}} cpu={{.NCPU}} memory={{.MemTotal}}'
    df -BG --output=avail "$node"
    docker load -i "$binary/images/go-1.26-offline-v1.tar" >/dev/null
    docker tag sha256:2e6f40580dfa8312d4aab4f49e5ab214d0daa5999ed51be6eb6fe1f246378e4f matrix.local/matrix-devops/go-1.26-offline-v1:07558d5472e9
  )
  echo 'PASS signed runner enrollment and offline toolchain'
}

start_runner() {
  local slot="$delivery/node/data/slots/1"
  (
    export CREDENTIALS_DIRECTORY="$delivery/credentials"
    export MATRIX_DEVOPS_RUNNER_STORAGE_ROOT="$slot"
    export MATRIX_DEVOPS_RUNNER_JOURNAL_ROOT="$slot/journal" MATRIX_DEVOPS_RUNNER_WORKSPACE_ROOT="$slot/workspace"
    export MATRIX_DEVOPS_RUNNER_DOCKER_SOCKET=/run/delivery.sock MATRIX_DEVOPS_RUNNER_LISTEN_ADDRESS=127.0.0.1:18987
    export MATRIX_DEVOPS_RUNNER_GATEWAY_ORIGIN=https://127.0.0.1:8444 MATRIX_DEVOPS_RUNNER_GATEWAY_SERVER_NAME=devops-executor-gateway
    MATRIX_DEVOPS_RUNNER_CLIENT_IDENTITY="$(jq -er '.document.slots[0].identity' "$delivery/issued.json")"
    MATRIX_DEVOPS_RUNNER_NAMESPACE="$(jq -er '.document.runnerNamespace' "$delivery/issued.json")"
    export MATRIX_DEVOPS_RUNNER_CLIENT_IDENTITY MATRIX_DEVOPS_RUNNER_NAMESPACE
    exec "$delivery/export/runner/linux-amd64/bin/matrix-devops-runner"
  ) >"$delivery/runner.log" 2>&1 &
  runner_pid=$!
}

run_delivery() {
  next_phase devops-execution
  local state check
  [[ "$(delivery_sql 'SELECT state FROM delivery.pipeline_runs')" == VERIFYING ]]
  start_runner
  for tick in $(seq 1 150); do
    state="$(delivery_sql 'SELECT state FROM delivery.pipeline_runs')"
    if [[ "$state" =~ ^(SUCCEEDED|FAILED|CANCELLED|MANUAL_INTERVENTION)$ ]]; then break; fi
    kill -0 "$runner_pid"
    sleep 2
  done
  printf 'DevOps completed %s\n' "$state"
  kill -TERM "$runner_pid"
  wait "$runner_pid" || true
  if [[ "$state" != SUCCEEDED ]]; then
    delivery_sql 'SELECT reason FROM delivery.pipeline_runs' | grep -E '^[A-Z_]+$' || true
    return 1
  fi
  local commit
  commit="$(jq -er '.head.sha | select(test("^[a-f0-9]{40}$"))' "$delivery/pull")"
  gitea "$repo/statuses/$commit" | jq -er 'select(length==1 and .[0].status=="success") | .[0].id' > "$delivery/status-id"
  retained_run > "$work/evidence/run-before.sha256"
  printf 'PASS real isolated Go verification and one provider status\n'
  next_phase devops-replay
  local original
  original="$(delivery_sql "SELECT id FROM delivery.pipeline_runs WHERE state='SUCCEEDED'")"
  [[ "$original" =~ ^pipeline-run-[a-f0-9]{48}$ ]]
  MATRIX_REPLAY_SOURCE="$original" selection_browser replay-denied dynamic-maintained
  jq -e '.execution.replayDenied==true' "$work/evidence/replay-denied/report.json" >/dev/null
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.pipeline_runs')" == 1 ]]
  product open-sales 6 success
  MATRIX_REPLAY_SOURCE="$original" selection_browser replay dynamic-reopened
  jq -e '.execution.cancellationRequested==true' "$work/evidence/replay/report.json" >/dev/null
  local child
  child="$(delivery_sql "SELECT id FROM delivery.pipeline_runs WHERE id <> '$original'")"
  [[ "$child" =~ ^pipeline-run-[a-f0-9]{48}$ ]]
  # A disconnected slot cannot report the outcome of an accepted task.
  # Restore the same enrolled runner before requiring a terminal receipt.
  start_runner
  MATRIX_REPLAY_SOURCE="$child" selection_browser replay-recover dynamic-reopened
  jq -e '.execution.replayCancelled==true' "$work/evidence/replay-recover/report.json" >/dev/null
  for _ in $(seq 1 150); do
    state="$(delivery_sql "SELECT state FROM delivery.pipeline_runs WHERE id <> '$original' AND state <> 'CANCELLED'")"
    if [[ "$state" =~ ^(SUCCEEDED|FAILED|CANCELLED|MANUAL_INTERVENTION)$ ]]; then break; fi
    kill -0 "$runner_pid"
    sleep 2
  done
  kill -TERM "$runner_pid"
  wait "$runner_pid" || true
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" && "$state" == SUCCEEDED ]]; then
    publish_mainline "$original"
    gitea "$repo/hooks/$(cat "$delivery/hook-id")" -X DELETE >/dev/null
    docker rm -f "$native_relay" >/dev/null
  fi
  kill -TERM "$delivery_engine"
  wait "$delivery_engine" || true
  printf 'DevOps replay completed %s\n' "$state"
  delivery_sql 'SELECT state,reason FROM delivery.pipeline_runs' | grep -E '^[A-Z_]+\|[A-Z_]*$' || true
  [[ "$state" == SUCCEEDED ]]
  local expected_runs=3
  if [[ -n "${MATRIX_COMPOSE_DELIVERY:-}" ]]; then expected_runs=6; fi
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.pipeline_runs WHERE pipeline_id='phase1-pipeline'")" == 3 ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.pipeline_runs')" == "$expected_runs" ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.source_archives')" == "$expected_runs" ]]
  delivery_sql "SELECT r.state, r.stage, COALESCE(b.conclusion,'NONE') FROM delivery.pipeline_runs r LEFT JOIN delivery.build_receipts b ON b.run_id=r.id" |
    grep -E '^[A-Z_]+\|[A-Z_]+\|[A-Z_]+$'
  delivery_sql "SELECT status, document->>'action', COALESCE(last_error_code,'OK'), count(*) FROM delivery.audit_outbox GROUP BY 1,2,3" |
    grep -E '^[A-Z_]+\|devops\.[a-z.-]+\|[A-Z_]+\|[0-9]+$'
  delivery_sql "SELECT r.state,t.stage,t.status FROM delivery.pipeline_run_tasks t JOIN delivery.pipeline_runs r ON r.id=t.run_id" |
    grep -E '^[A-Z_]+\|[A-Z_]+\|[A-Z_]+$'
  local healthy=1
  for check in build_worker_readiness source_fetcher_readiness check_reporter_readiness source_observer_readiness worker_readiness readiness; do
    state="$(delivery_sql "SELECT ready FROM delivery.$check()")"
    printf 'DevOps %s %s\n' "$check" "$state"
    if [[ "$state" != t ]]; then healthy=0; fi
  done
  [[ "$healthy" == 1 ]]
  [[ "$(docker inspect -f '{{.RestartCount}}' "$(docker ps -q --filter label=com.docker.compose.service=devops-source-fetcher)")" == 0 ]]
  retained_run | cmp "$work/evidence/run-before.sha256" -
  echo 'PASS original, cancellation and second-generation verification receipts'
  product close-sales 7 success
  offset=$((offset+2))
  echo 'PASS manual replay with stopped runner, cancellation, second-generation replay and original receipts'
}

prepare_console() {
  local node="$delivery/publication" registry api_container deployment digest
  mkdir -m 700 "$node"
  git_container="$(docker ps -q --filter label=com.xiak.matrix.managedservice.installation=live-gitea --filter label=com.docker.compose.service=gitea)"
  zot_ingress="$(docker ps -q --filter label=com.xiak.matrix.managedservice.installation=live-zot --filter label=com.docker.compose.service=zot-endpoint)"
  api_container="$(docker ps -q --filter label=com.docker.compose.service=devops-api)"
  [[ "$api_container" =~ ^[0-9a-f]{12}$ && "$git_container" =~ ^[0-9a-f]{12}$ && "$zot_ingress" =~ ^[0-9a-f]{12}$ ]]
  docker cp "$api_container:/matrix/bin/matrix-devops-mainline" "$delivery/mainline"
  chmod 500 "$delivery/mainline"
  zot_root="$(docker inspect "$zot_ingress" | jq -er '.[0].Mounts[] | select(.Destination=="/run/matrix/server.crt") | .Source | rtrimstr("/server.crt")')"
  [[ "$zot_root" == "$MATRIX_PHASE1_ROOT/"* ]]
  registry="https://$(docker port "$zot_ingress" 13306/tcp)"
  install -m 600 "$zot_root/server.crt" "$node/registry.crt"
  install -m 600 "$zot_root/zot-reader" "$node/registry-reader"
  install -m 600 "$delivery/trust.crt" "$node/git.crt"
  install -m 600 "$delivery/fetch" "$node/fetch"
  local tls=()
  if [[ "$MATRIX_PHASE1_EDGE" == https://* ]]; then
    tls=(--cacert "$SSL_CERT_FILE")
    install -m 600 "$SSL_CERT_FILE" "$node/gateway.crt"
  fi
  # Capacity belongs to a single IAM principal. Establish that tenant
  # principal before advertising the pool or issuing either scoped session.
  MATRIX_CONSOLE_ACTION=enroll selection_browser delivery-identity dynamic-order
  jq -c '{loginName,password,requestId:"mainline-admission"}' "$work/private/delivery-user.json" |
    curl --silent --show-error --fail --max-time 15 "${tls[@]}" -H 'Content-Type: application/json' --data-binary @- \
      "$MATRIX_PHASE1_EDGE/api/iam/v1/auth/login" | jq -jer '.credential | select(length>32)' > "$node/gateway-token"
  { printf 'Authorization: Bearer '; cat "$node/gateway-token"; printf '\n'; } > "$delivery/api-auth"
  digest="$(sha256sum "$node/registry.crt" | cut -d' ' -f1)"
  local worker_root
  next_phase devops-hosting
  product_id=APPLICATION_PAAS product install 1 success --bundle "$work/APPLICATION_PAAS-v1.3.0" --trust-key "$work/APPLICATION_PAAS-trust.json"
  offset=$((offset+1))
  export MATRIX_CONSOLE_HOSTING=1
  MATRIX_DYNAMIC_SERVICE=APPLICATION_PAAS probe_product starter
  worker="$(docker ps -q --filter label=com.docker.compose.service=paas-worker)"
  [[ "$worker" =~ ^[a-f0-9]{12}$ ]]
  worker_root="$(docker inspect "$worker" | jq -er '.[0].Config.Env[] | select(startswith("MATRIX_PAAS_WORKER_BINDING_ROOT=")) | split("=")[1]')"
  [[ "$worker_root" == "$MATRIX_PHASE1_ROOT/"* && -d "$worker_root" ]]
  install -d -m 700 "$worker_root/registry-grants"
  [[ ! -e "$worker_root/registry-grants/$digest.json" ]]
  net="mx-artifacts-${digest:0:16}"
  docker network create --internal "$net" >/dev/null
  docker network connect --alias "mx-oci-${digest:0:32}" "$net" "$zot_ingress"
  docker network connect "$net" "$worker"
  hosted="$MATRIX_PHASE1_EDGE/api/platform/paas/v1/deployments/phase1-deployment"
  for resource in applications/phase1-application deployments/phase1-deployment; do
    [[ "$(curl -sS "${tls[@]}" --max-time 20 -H "@$delivery/api-auth" --output /dev/null --write-out '%{http_code}' "$MATRIX_PHASE1_EDGE/api/platform/paas/v1/$resource")" == 404 ]]
  done
  jq -c '{loginName,password,requestId:"hosting-admission"}' "$work/private/delivery-user.json" |
    curl --silent --show-error --fail --max-time 15 "${tls[@]}" -H 'Content-Type: application/json' --data-binary @- \
      "$MATRIX_PHASE1_EDGE/api/iam/v1/auth/login" | jq -jer '.credential | select(length>32)' > "$node/hosting-token"
  chmod 600 "$node/hosting-token"
  echo 'PASS no application, deployment or scoped registry permission before the browser session'
  seed_prices
  enable_native_events
  flush_source
  # An account connector holds only infrastructure and product-scoped credentials.
  # The linked Gitea account and the template are independent of the user's choices.
  jq -nc --arg gateway "$MATRIX_PHASE1_EDGE" --arg registry "$registry" --arg grantRoot "$worker_root/registry-grants" \
    --arg origin "$origin" --slurpfile starter "$work/private/starter.json" '{
    gateway:$gateway,registry:$registry,artifactRepositories:["team/sum","team/freight","team/packing","team/tax"],runnerSocket:"/run/delivery.sock",registryGrantRoot:$grantRoot,starter:$starter[0],
    scope:{tenantId:"organization-default"},sourceConnectionId:"phase1-source",
    source:{adapterId:"source-adapter-gitea-v1",endpointOrigin:$origin,webhookSecretRef:"phase1-webhook",
      fetchCredentialRef:"phase1-fetch",reportCredentialRef:"phase1-report"}}' > "$node/environment.json"
  install -m 600 "$delivery/webhook" "$node/webhook"
  jq -nc '{name:"matrix-hook",scopes:["write:repository","read:user"]}' |
    gitea "/api/v1/users/$owner/tokens" --data-binary @- | jq -jer '.sha1 | select(length>=32)' > "$node/hook-token"
  openssl rand -hex 32 | tr -d '\n' > "$node/signer"
  openssl rand -hex 32 | tr -d '\n' > "$node/registry-writer"
  chmod 600 "$node/environment.json" "$node/gateway-token" "$node/signer" "$node/hook-token" "$node/registry-writer"
  "$delivery/mainline" serve "$node" 2>"$delivery/watcher-log" &
  watcher=$!
  for _ in $(seq 1 45); do
    kill -0 "$watcher"
    if [[ "$(delivery_sql 'SELECT count(*) FROM delivery.executor_capacity')" == 1 ]]; then break; fi
    sleep 1
  done
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.executor_capacity')" == 1 ]]
  [[ "$(delivery_sql 'SELECT (SELECT count(*) FROM delivery.projects)+(SELECT count(*) FROM delivery.source_connections)+(SELECT count(*) FROM delivery.repository_bindings)+(SELECT count(*) FROM delivery.pipelines)+(SELECT count(*) FROM delivery.mainline_enrollments)')" == 0 ]]
  [[ ! -e "$node/request.json" && ! -e "$node/pool.json" ]]
  [[ "$(delivery_sql 'SELECT (SELECT count(*) FROM delivery.delivery_executors)+(SELECT count(*) FROM delivery.executor_registrations)+(SELECT count(*) FROM delivery.rollback_requests)')" == 0 ]]
  gitea "$repo/hooks" | jq -e 'length==0' >/dev/null
  next_phase devops-console-setup
  MATRIX_CONSOLE_ACTION=create selection_browser create-pipeline dynamic-order || {
    tail -4 "$delivery/watcher-log" || true
    delivery_sql "SELECT (SELECT count(*) FROM delivery.projects),(SELECT count(*) FROM delivery.source_connections),(SELECT count(*) FROM delivery.repository_bindings),(SELECT count(*) FROM delivery.pipelines),(SELECT count(*) FROM delivery.mainline_enrollments),(SELECT count(*) FROM delivery.executor_assignments)"
    gitea "$repo/hooks" | jq -c 'map({active,branch_filter,events})'
    return 1
  }
  jq -e '.execution.consoleStage=="paused" and .execution.workspaceViews==true and (.execution.consoleRequests|index("GET deployments 200")!=null)' "$work/evidence/create-pipeline/report.json" >/dev/null
  echo "PASS DevOps product opening, project discovery, signed Gitea / Zot / pool grants and existing PaaS component selection in Chromium"
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.executor_registrations')" == 1 ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.delivery_executors')" == 1 ]]
  jq -e '.profile.id=="runner-one" and .profile.repository=="team/sum" and .profile.binding.repositoryPath=="matrix_owner/service" and .profile.target.deploymentId=="phase1-deployment"' "$node/pool.json" >/dev/null
  jq -e '.application=="phase1-application" and .deployment=="phase1-deployment" and .component=="web" and .repository=="team/sum"' "$worker_root/registry-grants/$digest-"*.json >/dev/null
  MATRIX_DYNAMIC_SERVICE=APPLICATION_PAAS probe_product baseline
  echo 'PASS browser registration, Gitea consent, new application generation 1 and scoped registry reader'
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.mainline_enrollments')" == 1 ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.executor_assignments')" == 2 ]]
  gitea "$repo/hooks" | jq -er 'select(length==1 and .[0].active==true) | .[0].id' > "$delivery/hook-id"
  [[ "$(cat "$delivery/hook-id")" =~ ^[1-9][0-9]*$ ]]
  echo 'PASS empty workspace to console-created project, Gitea source, binding, immutable build, trigger, signed executor and hosting'
}

publish_mainline() {
  local node="$delivery/publication" run="$1" head merge timeline="$MATRIX_PHASE1_EDGE/api/platform/devops/v1/pipelines/phase1-pipeline/delivery"
  local tls=()
  if [[ "$MATRIX_PHASE1_EDGE" == https://* ]]; then tls=(--cacert "$SSL_CERT_FILE"); fi
  kill -0 "$watcher"
  curl --silent --show-error --fail --max-time 15 "${tls[@]}" -H "@$delivery/api-auth" "$timeline" |
    jq -e '.enrollment.destination.repository=="team/sum" and .enrollment.destination.package=="./cmd/orders" and
      .executor.ready==true and .executor.version==3 and .executor.command.deploy==true and
      (.artifacts|length)==0 and (.deliveries|length)==0' >/dev/null
  echo 'PASS enrolled revision, no eligible publication from MR head alone'
  # First establish a real, independently reviewed merge. The checks must
  # already have been written by Matrix for this exact commit.
  head="$(jq -er '.head.sha' "$delivery/pull")"
  [[ "$run" =~ ^pipeline-run-[a-f0-9]{48}$ ]]
  gitea "$repo/statuses/$head" | jq -e --arg id "matrix/phase1-pipeline/$run" 'any(.[]; .context==$id and .status=="success")' >/dev/null
  { printf 'machine 127.0.0.1 login matrix_operator password '; docker exec "$git_container" cat /run/matrix/admin; printf '\n'; } > "$delivery/operator"
  openssl rand -hex 30 | tr -d '\n' > "$delivery/reviewer-password"
  printf '!1aA' >> "$delivery/reviewer-password"
  jq -nc --rawfile password "$delivery/reviewer-password" '{username:"matrix_reviewer",password:$password,email:"reviewer@matrix.invalid",must_change_password:false}' |
    source_login="$delivery/operator" gitea /api/v1/admin/users --data-binary @- > /dev/null
  { printf 'machine 127.0.0.1 login matrix_reviewer password '; cat "$delivery/reviewer-password"; printf '\n'; } > "$delivery/reviewer"
  approve_and_merge "$repo" "$head"
  echo 'PASS protected mainline and verified merge'
  next_phase devops-artifact-release
  local restored=0 delivery_state="" tick denied history
  for tick in $(seq 1 150); do
    kill -0 "$watcher" || return 1
    # A new build can be claimed before the next observation. The first
    # denial is durable even when BUILDING is already the latest phase.
    history="$(delivery_sql "SELECT phase,count(*) FILTER (WHERE phase='PUBLISH_FAILED') OVER () FROM delivery.mainline_history ORDER BY version DESC LIMIT 1")"
    IFS='|' read -r delivery_state denied <<<"$history"
    if [[ "$denied" == 1 && "$restored" == 0 ]]; then
      [[ "$(delivery_sql 'SELECT count(*) FROM delivery.artifact_versions')" == 0 ]]
      install -m 600 "$zot_root/zot-password" "$node/registry-writer"
      restored=1
      echo 'PASS denied publication left no confirmed artifact, restored registry credential'
    fi
    [[ "$delivery_state" != DEPLOYED ]] || break
    if [[ "$delivery_state" == DEPLOY_FAILED || "$delivery_state" == SUPERSEDED ]]; then
      printf 'Unexpected handoff phase %s\n' "$delivery_state"
      curl --silent --show-error --fail "${tls[@]}" --max-time 15 -H "@$delivery/api-auth" "$hosted" |
        jq -c '{generation, observed:.status.observedGeneration, phase:.status.phase}' || true
      return 1
    fi
    if [[ "$(( tick % 15 ))" == 0 ]]; then
      printf 'Mainline event count %s, phase %s\n' "$(delivery_sql 'SELECT count(*) FROM delivery.mainline_events')" "$delivery_state"
      tail -3 "$delivery/watcher-log" || true
    fi
    sleep 2
  done
  [[ "$delivery_state" == DEPLOYED && "$restored" == 1 && "$denied" == 1 ]]
  curl --silent --show-error --fail --max-time 15 "${tls[@]}" -H "@$delivery/api-auth" "$timeline" |
    jq -ec --arg run "$run" --arg merge "$merge" '
      select((.deliveries|length)==1 and .deliveries[0].attempt==2 and .deliveries[0].phase=="DEPLOYED" and .deliveries[0].handoff.generation==2 and
        (.artifacts|length)==1 and .artifacts[0]==.deliveries[0].artifact) | .artifacts[0] |
      select(.input.runId==$run and .input.mergeCommit==$merge and (.manifestDigest|test("^sha256:[0-9a-f]{64}$")))' > "$work/evidence/artifact.json"
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.mainline_events')" == 2 ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.mainline_history')" == 8 ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.artifact_versions')" == 1 ]]
  [[ "$(find "$node" -name 'artifact-*.json' -type f | wc -l)" == 1 ]]
  run_published_artifact
  next_phase devops-hosted-orders
  local app pid quote
  app="$(docker ps -q --filter label=com.xiak.matrix.deployment-id=phase1-deployment)"
  [[ "$app" =~ ^[a-f0-9]{12}$ ]]
  docker inspect "$app" | jq -e --arg id "$(jq -er .id "$work/evidence/artifact.json")" '
    .[0].Config.Labels["com.xiak.matrix.artifact"]==$id and .[0].Config.Labels["com.xiak.matrix.generation"]=="2" and
    (.[0].HostConfig.PortBindings | length)==0 and .[0].Config.User=="65532:65532"' >/dev/null
  pid="$(docker inspect -f '{{.State.Pid}}' "$app")"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]]
  for total in 4999 5000 12345 20000 25000; do
    quote="$(nsenter -t "$pid" -n curl --fail --silent --show-error --noproxy '*' --retry 5 --retry-connrefused --retry-delay 1 --max-time 5 "http://127.0.0.1:8080/quote?cents=$total")"
    case "$total" in
      4999) [[ "$quote" == 4999 ]] ;;
      5000) [[ "$quote" == 4500 ]] ;;
      12345) [[ "$quote" == 11111 ]] ;;
      20000) [[ "$quote" == 18000 ]] ;;
      25000) [[ "$quote" == 23000 ]] ;;
    esac
  done
  for total in -1 invalid 100000001; do
    [[ "$(nsenter -t "$pid" -n curl --silent --show-error --noproxy '*' --max-time 5 --output /dev/null \
      --write-out '%{http_code}' "http://127.0.0.1:8080/quote?cents=$total")" == 400 ]]
  done
  echo 'PASS hosted order discount threshold and 2000-cent cap, five prices on generation 2'
  echo 'PASS rejected negative, malformed and out-of-range order amounts'
  next_phase devops-hosted-rollback
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.rollback_requests')" == 0 ]]
  MATRIX_CONSOLE_ACTION=rollback selection_browser rollback-deployment dynamic-reopened
  jq -e '.execution.consoleStage=="rolled-back" and .execution.rollbackRequests==2' "$work/evidence/rollback-deployment/report.json" >/dev/null
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.rollback_requests')" == 1 ]]
  kill -TERM "$watcher"
  wait "$watcher"
  echo 'PASS two browser confirmations, one rollback request and one observed operation'
  [[ "$(delivery_sql 'SELECT phase FROM delivery.mainline_history ORDER BY version DESC LIMIT 1')" == ROLLED_BACK ]]
  [[ "$(delivery_sql 'SELECT count(*) FROM delivery.mainline_history')" == 10 ]]
  curl --silent --show-error --fail "${tls[@]}" --max-time 20 -H "@$delivery/api-auth" "$hosted" |
    jq -e '.generation==3 and .status.observedGeneration==3 and .status.phase=="READY" and
      .spec.applicationRevisionId=="phase1-application-r1" and .status.observedApplicationRevisionId=="phase1-application-r1"' >/dev/null
  MATRIX_DYNAMIC_SERVICE=APPLICATION_PAAS probe_product rollback-verified
  echo 'PASS rollback generation 3 served the original application, configuration and secret'
  verify_shared_pool
  docker network disconnect "$net" "$worker"
  docker network disconnect "$net" "$zot_ingress"
  docker network rm "$net" >/dev/null
  unset MATRIX_CONSOLE_HOSTING
  product_id=APPLICATION_PAAS product close-sales 7 success
  product_id=APPLICATION_PAAS product uninstall 8 success
  offset=$((offset+2))
  printf 'PASS native merge and push, automatic retry, one verified artifact %s\n' "$(jq -r .manifestDigest "$work/evidence/artifact.json")"
}

read_registry_object() {
  local node="$delivery/publication" registry kind=$1 digest=$2 target=$3
  registry="$(jq -er '.registry' "$node/request.json")"
  [[ "$registry" =~ ^https://127\.0\.0\.1:[23][0-9]{4}$ && "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
  [[ "$kind" == manifests || "$kind" == blobs ]]
  { printf 'machine 127.0.0.1 login matrix_reader password '; cat "$node/registry-reader"; printf '\n'; } > "$delivery/reader"
  curl --silent --show-error --fail --max-time 25 --max-filesize 34603008 --noproxy '*' --cacert "$node/registry.crt" \
    --netrc-file "$delivery/reader" -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/octet-stream' \
    "$registry/v2/${4:-team/sum}/$kind/$digest" > "$target"
  [[ "sha256:$(sha256sum "$target" | cut -d' ' -f1)" == "$digest" ]]
}

run_published_artifact() {
  local dir="$delivery/consumer" receipt="$work/evidence/artifact.json" config layer result loaded
  mkdir -m 700 "$dir"
  read_registry_object manifests "$(jq -er .manifestDigest "$receipt")" "$dir/manifest"
  config="$(jq -er '.config.digest' "$dir/manifest")"
  layer="$(jq -er 'select(.layers|length==1) | .layers[0].digest' "$dir/manifest")"
  read_registry_object blobs "$config" "$dir/config.json"
  read_registry_object blobs "$layer" "$dir/layer.tar"
  jq -e --arg layer "$layer" --arg merge "$(jq -er .input.mergeCommit "$receipt")" --arg id "$(jq -er .id "$receipt")" '
    .os=="linux" and .architecture=="amd64" and .rootfs.diff_ids==[$layer] and
    .config.User=="65532:65532" and .config.Entrypoint==["/app"] and
    .config.Labels["org.opencontainers.image.revision"]==$merge and .config.Labels["com.xiak.matrix.artifact"]==$id' \
    "$dir/config.json" >/dev/null
  # The isolated engine has no route to Zot. Supply the exact config and
  # layer under a Docker archive envelope, without credentials or tags.
  printf '%s\n' '[{"Config":"config.json","RepoTags":[],"Layers":["layer.tar"]}]' > "$dir/manifest.json"
  (
    export PATH="$delivery/runtime/docker:$PATH" DOCKER_HOST=unix:///run/delivery.sock
    loaded="$(tar -C "$dir" -cf - manifest.json config.json layer.tar | docker load | sed -n 's/^Loaded image ID: //p')"
    [[ "$loaded" =~ ^sha256:[0-9a-f]{64}$ ]]
    # Engine stores differ in whether the local ID addresses a config or
    # a manifest. Verify the unpacked rootfs and execution identity directly.
    docker image inspect "$loaded" | jq -e --arg layer "$layer" --arg id "$(jq -er .id "$receipt")" '
      length==1 and .[0].RootFS.Layers==[$layer] and .[0].Config.User=="65532:65532" and
      .[0].Config.Entrypoint==["/app"] and .[0].Config.Labels["com.xiak.matrix.artifact"]==$id' >/dev/null
    result="$(timeout 30s docker run --rm --pull=never --runtime=runsc --network=none --read-only --cap-drop=ALL \
      --security-opt=no-new-privileges=true --pids-limit=64 --memory=128m --cpus=1 "$loaded")"
    [[ "$result" == 11 ]]
  )
  echo 'PASS pulled sum application returned 11 without source, registry or host access'
}

probe_retained_delivery() {
  local merge
  merge="$(jq -er '.input.mergeCommit' "$work/evidence/artifact.json")"
  gitea "$repo/branches/main" | jq -e --arg merge "$merge" '.commit.id==$merge' >/dev/null
  read_registry_object manifests "$(jq -er .manifestDigest "$work/evidence/artifact.json")" "$delivery/retained-manifest"
  echo 'PASS independent Git branch and OCI digest after DevOps removal'
}

retained_run() {
  local commit status_id
  status_id="$(cat "$delivery/status-id")"
  [[ "$status_id" =~ ^[1-9][0-9]{0,15}$ ]] || return 1
  commit="$(jq -er '.head.sha | select(test("^[a-f0-9]{40}$"))' "$delivery/pull")"
  delivery_sql "SELECT r.id, b.content_digest, c.content_digest, c.head_commit FROM delivery.pipeline_runs r
      JOIN delivery.build_receipts b ON b.tenant_id=r.tenant_id AND b.run_id=r.id
      JOIN delivery.check_receipts c ON c.tenant_id=r.tenant_id AND c.run_id=r.id
      WHERE r.state='SUCCEEDED' AND r.tenant_id='organization-default' AND c.head_commit='$commit'
        AND b.conclusion='PASSED' AND b.executor_profile='MATRIX_NATIVE_ISOLATED_V1'
        AND c.provider_status_id=$status_id" |
    grep -E '^pipeline-run-[a-f0-9]{48}\|sha256:[a-f0-9]{64}\|sha256:[a-f0-9]{64}\|[a-f0-9]{40}$' | sha256sum
}

approve_and_merge() {
  local repo=$1 head=$2
  gitea "$repo/collaborators/matrix_reviewer" -X PUT -d '{"permission":"write"}' >/dev/null
  gitea "$repo/branch_protections" -d '{"rule_name":"main","enable_push":false,"required_approvals":1,"dismiss_stale_approvals":true}' >/dev/null
  jq -nc --arg head "$head" '{event:"APPROVED",body:"Verified service change",commit_id:$head}' |
    source_login="$delivery/reviewer" gitea "$repo/pulls/1/reviews" --data-binary @- >/dev/null
  # Updating branch protection schedules a new mergeability calculation.
  # Gitea 1.27 reports a transient 405 while that calculation is pending.
  # Never retry a rejected approval, a changed head or an ambiguous write.
  local merge_status
  jq -nc --arg head "$head" '{Do:"merge",head_commit_id:$head}' > "$delivery/merge.json"
  for _ in $(seq 1 15); do
    gitea "$repo/pulls/1" | jq -e --arg head "$head" '.merged==false and .head.sha==$head and .base.ref=="main"' >/dev/null
    gitea "$repo/pulls/1/reviews" | jq -e --arg head "$head" 'any(.[]; .state=="APPROVED" and .official==true and
      .user.login=="matrix_reviewer" and .commit_id==$head and (.stale|not) and (.dismissed|not))' >/dev/null
    merge_status="$(gitea "$repo/pulls/1/merge" --no-fail --data-binary "@$delivery/merge.json" \
      --output "$delivery/merge-response" -w '%{http_code}')"
    if [[ "$merge_status" == 200 || "$merge_status" == 204 ]]; then break; fi
    [[ "$merge_status" == 405 ]] && jq -e '.message=="Please try again later"' "$delivery/merge-response" >/dev/null || return 1
    sleep 2
  done
  [[ "$merge_status" == 200 || "$merge_status" == 204 ]]
  merge="$(gitea "$repo/pulls/1" | jq -er 'select(.merged==true) | .merge_commit_sha | select(test("^[0-9a-f]{40}$"))')"
  [[ "$merge" != "$head" && "$(gitea "$repo/branches/main" | jq -er .commit.id)" == "$merge" ]]
}

# Each service has a real main branch, a distinct pricing rule and an HTTP
# boundary. None of the pipeline or hosting resources are seeded here.
seed_service() {
  local name=$1 repo="/api/v1/repos/$owner/$1" baseline=$2
  jq -nc --arg name "$name" '{name:$name,auto_init:true,private:true,default_branch:"main"}' |
    gitea /api/v1/user/repos --data-binary @- | jq -e --arg name "$owner/$name" '.full_name==$name and .private' >/dev/null
  printf 'module example.invalid/%s\n\ngo 1.26\n' "$name" | base64 -w0 |
    jq -Rsc '{branch:"main",content:.,message:"Service module"}' | gitea "$repo/contents/go.mod" --data-binary @- >/dev/null
  printf 'package main\nfunc Quote(n int) int { return %s }\n' "$baseline" | base64 -w0 |
    jq -Rsc '{branch:"main",content:.,message:"Initial fee schedule"}' | gitea "$repo/contents/pricing.go" --data-binary @- |
    jq -er '.content.sha | select(test("^[a-f0-9]{40}$"))' > "$delivery/$name-base"
  cat <<'GO' | base64 -w0 | jq -Rsc '{branch:"main",content:.,message:"Expose fee quotes in cents"}' | gitea "$repo/contents/main.go" --data-binary @- >/dev/null
package main
import ("fmt"; "net/http"; "strconv"; "time")
func main(){
 mux:=http.NewServeMux()
 mux.HandleFunc("GET /ready",func(w http.ResponseWriter,r *http.Request){fmt.Fprint(w,"ok")})
 mux.HandleFunc("GET /quote",func(w http.ResponseWriter,r *http.Request){
   n,e:=strconv.Atoi(r.URL.Query().Get("cents"))
   if e!=nil||n<0||n>100000000 {http.Error(w,"invalid amount",400); return}
   fmt.Fprint(w,Quote(n))
 })
 srv:=http.Server{Addr:":8080",Handler:mux,ReadHeaderTimeout:3*time.Second}
 if srv.ListenAndServe()!=nil {panic("serve")}
}
GO
}

service_change() {
  local name=$1 repo="/api/v1/repos/$owner/$1" rule assertions
  case "$name" in
    freight) rule='if n>=12000{return 0};return 750'; assertions='Quote(9999)!=750 || Quote(10000)!=750 || Quote(11999)!=750 || Quote(12000)!=0 || Quote(12345)!=0' ;;
    packing) rule='if n==0{return 0};if n<5000{return 250};return 150'; assertions='Quote(0)!=0 || Quote(4999)!=250 || Quote(5000)!=150 || Quote(12345)!=150' ;;
    tax) rule='return (n*825+5000)/10000'; assertions='Quote(0)!=0 || Quote(50)!=4 || Quote(199)!=16 || Quote(200)!=17 || Quote(12345)!=1018' ;;
    *) return 1 ;;
  esac
  printf 'package main\nimport ("testing";"os")\nfunc TestFees(t *testing.T){if %s {t.Fatal("fee schedule")}; for _,p:=range []string{"/run/delivery.sock","/workspace/gateway-token","/workspace/registry-reader"}{if _,e:=os.Stat(p);!os.IsNotExist(e){t.Fatal("credential visible")}}}\n' "$assertions" |
    base64 -w0 | jq -Rsc '{branch:"main",new_branch:"feat/fees",content:.,message:"Add threshold and rounding cases"}' |
    gitea "$repo/contents/pricing_test.go" --data-binary @- >/dev/null
  printf 'package main\nfunc Quote(n int) int { %s }\n' "$rule" | base64 -w0 |
    jq -Rsc --arg sha "$(cat "$delivery/$name-base")" '{branch:"feat/fees",content:.,sha:$sha,message:"Apply revised checkout fees"}' |
    gitea "$repo/contents/pricing.go" -X PUT --data-binary @- >/dev/null
  flush_source
  jq -nc --arg name "$name" '{base:"main",head:"feat/fees",title:("Revise " + $name + " for checkout")}' |
    gitea "$repo/pulls" --data-binary @- | jq -er 'select(.number==1) | .head.sha | select(test("^[a-f0-9]{40}$"))' > "$delivery/$name-head"
}

pool_phases() {
  delivery_sql "SELECT pipeline_id,phase FROM (SELECT DISTINCT ON (pipeline_id) pipeline_id,phase FROM delivery.mainline_history
    WHERE pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline') ORDER BY pipeline_id,version DESC) latest ORDER BY pipeline_id"
}

check_service() {
  local name=$1 expected=$2 node="$delivery/publication" app pid actual digest receipt="$work/evidence/$1.json"
  local tls=()
  if [[ "$MATRIX_PHASE1_EDGE" == https://* ]]; then tls=(--cacert "$SSL_CERT_FILE"); fi
  curl -fsS "${tls[@]}" --max-time 20 -H "@$delivery/api-auth" "$MATRIX_PHASE1_EDGE/api/platform/devops/v1/pipelines/$name-pipeline/delivery" |
    jq -ec --arg id "$name" --arg head "$(cat "$delivery/$name-head")" --arg merge "$(cat "$delivery/$name-merge")" '
      select(.executor.id==$id+"-route" and .executor.ready and .pipelineId==$id+"-pipeline" and
        (.checks|length)==1 and .checks[0].headCommit==$head and .checks[0].state=="SUCCEEDED" and
        (.deliveries|length)==1 and .deliveries[0].phase=="DEPLOYED" and .deliveries[0].handoff.generation==2 and
        (.artifacts|length)==1 and .artifacts[0]==.deliveries[0].artifact and
        .artifacts[0].input.runId==.checks[0].runId and .artifacts[0].input.mergeCommit==$merge and
        .artifacts[0].input.destination.repository=="team/"+$id) | .artifacts[0]' > "$receipt"
  digest="$(jq -er .manifestDigest "$receipt")"
  [[ "$(awk -v digest="$digest" '$1=="manifest-put" && $2==digest {n++} END{print n+0}' "$delivery/watcher-log")" == 1 ]]
  echo "PASS $name one manifest PUT on the registry transport"
  read_registry_object manifests "$digest" "$delivery/$name-manifest" "team/$name"
  app="$(docker ps -q --filter label=com.xiak.matrix.deployment-id="$name-deploy")"
  [[ "$app" =~ ^[a-f0-9]{12}$ ]]
  docker inspect "$app" | jq -e --arg id "$(jq -er .id "$receipt")" '
    .[0].Config.Labels["com.xiak.matrix.artifact"]==$id and .[0].Config.Labels["com.xiak.matrix.generation"]=="2" and
    (.[0].HostConfig.PortBindings | length)==0 and .[0].Config.User=="65532:65532"' >/dev/null
  pid="$(docker inspect -f '{{.State.Pid}}' "$app")"
  actual="$(nsenter -t "$pid" -n curl -fsS --retry 4 --retry-connrefused --noproxy '*' --max-time 5 'http://127.0.0.1:8080/quote?cents=12345')"
  [[ "$actual" == "$expected" ]]
  printf 'PASS %s quote 12345 -> %s on generation 2 with isolated OCI artifact %s\n' "$name" "$actual" "$digest"
}

# Four approved identities. Only the production pool controller can create
# the actual VMs, from an immutable OS disk and per-slot private seeds.
prepare_pool_nodes() {
  local node="$delivery/publication" label keys machine prefix identity enrollment
  local namespace server runner
  source "$(dirname "$MATRIX_SELECTION_GATE")/devops-guest.sh"
  mkdir -m 700 "$cloud"
  guest_image "$cloud" "$delivery/runtime" "$delivery/export/runner/linux-amd64"
  namespace="$(jq -er '.document.runnerNamespace' "$delivery/issued.json")"
  server="$(jq -er '.authorityPins.serverCAFingerprint' "$delivery/node/enrollment-request.json")"
  runner="$(jq -er '.authorityPins.runnerCAFingerprint' "$delivery/node/enrollment-request.json")"
  prefix="$(printf '%s' organization-default | sha256sum | cut -c1-24)"
  openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -subj /CN=pool \
    -addext 'subjectAltName=IP:127.0.0.1,IP:10.0.2.2' -keyout "$node/pool-server.key" -out "$node/pool-server.crt" 2>/dev/null
  jq -er '.document.runnerCA' "$delivery/issued.json" | base64 -d > "$node/pool-runner-ca.pem"
  chmod 600 "$node"/pool-server.* "$node/pool-runner-ca.pem"
  for label in east west north south; do
    machine="$delivery/worker-$label"
    keys="$delivery/credentials-$label"
    enrollment="$delivery/enrollment-$label.json"
    devops_command runner-node request --root "$machine" --release "$delivery/export" --trust-key "$work/trust.json" \
      --installation "mxi-${control_project#matrix-}" --node "mxp-$prefix-$label" --slots 1 --gateway-origin https://10.0.2.2:8444 \
      --server-ca-fingerprint "$server" --runner-ca-fingerprint "$runner"
    devops_command runner-node enroll --root "$MATRIX_PHASE1_ROOT" --request "$machine/enrollment-request.json" --output "$enrollment"
    mkdir -m 700 "$keys"
    jq -er '.document.slots[0].certificate' "$enrollment" | base64 -d > "$keys/client.crt"
    jq -er '.document.serverCA' "$enrollment" | base64 -d > "$keys/server-ca.pem"
    cp "$machine/secrets/slots/1/client.key" "$keys/client.key"
    cp "$node/pool-server.crt" "$keys/pool-ca.pem"
    chmod 400 "$keys"/*
    chmod 500 "$keys"
    identity="$(jq -er '.document.slots[0].identity' "$enrollment")"
    jq -nc --arg name "$label" --arg identity "$identity" '{name:$name,identity:$identity}' >> "$delivery/nodes"
    pool_ids[$label]="pool-$prefix-$(printf 'matrix-devops-runner-identity-v1\0%s' "$identity" | sha256sum | cut -d' ' -f1)"
    mkdir -m 700 "$cloud/$label"
    printf '%s' "${pool_ids[$label]}" > "$cloud/$label/owner"
    chmod 700 "$keys"
    printf '%s' "$identity" > "$keys/identity"
    printf '%s' "$namespace" > "$keys/namespace"
    tar -C "$keys" -cf "$cloud/$label/seed.raw" .
    chmod 500 "$keys"
  done
  # A valid installation certificate for a different tenant must not
  # receive a ticket, even when there is queued work.
  machine="$delivery/worker-foreign"
  prefix="$(printf '%s' other-tenant | sha256sum | cut -c1-24)"
  devops_command runner-node request --root "$machine" --release "$delivery/export" --trust-key "$work/trust.json" \
    --installation "mxi-${control_project#matrix-}" --node "mxp-$prefix-east" --slots 1 --gateway-origin https://127.0.0.1:8444 \
    --server-ca-fingerprint "$server" --runner-ca-fingerprint "$runner"
  devops_command runner-node enroll --root "$MATRIX_PHASE1_ROOT" --request "$machine/enrollment-request.json" --output "$delivery/foreign.json"
  jq -er '.document.slots[0].certificate' "$delivery/foreign.json" | base64 -d > "$delivery/foreign.crt"
  jq --slurpfile nodes "$delivery/nodes" --arg namespace "$namespace" --arg host "$cloud" \
    '.workers={hostDirectory:$host,address:"127.0.0.1:18448",namespace:$namespace,nodes:$nodes}' "$node/environment.json" > "$node/with-workers"
  install -m 600 "$node/with-workers" "$node/environment.json"
}

deny_foreign_slot() {
  local status
  status="$(curl -sS --noproxy '*' --max-time 10 --http1.1 --cacert "$delivery/publication/pool-server.crt" \
      --cert "$delivery/foreign.crt" --key "$delivery/worker-foreign/secrets/slots/1/client.key" \
      -d '' -o "$delivery/foreign-response" -w '%{http_code}' https://127.0.0.1:18448/v1/pool/poll)"
  [[ "$status" == 403 && ! -s "$delivery/foreign-response" ]]
  echo 'PASS foreign tenant slot with a valid installation certificate denied, no assignment or source'
}

pool_nodes() {
  delivery_sql "SELECT n->>'name',n->>'state',n->>'power',n->>'instanceId' FROM delivery.executor_capacity, jsonb_array_elements(document->'nodes') n ORDER BY 1"
}

# Refuse to signal any process unless its command, QMP path, assigned
# identity and VM UUID match the private fixture of this acceptance run.
vm_running() {
  local path=$1 pid instance
  [[ -f "$path/pid" && -f "$path/serial" && -S "$path/control" ]] || return 1
  pid="$(cat "$path/pid")"
  instance="$(awk '$1=="instance" {gsub(/\r/,"");print $2;exit}' "$path/serial")"
  [[ "$pid" =~ ^[1-9][0-9]*$ && "$instance" =~ ^[a-f0-9-]{36}$ ]] || return 1
  [[ "$(readlink -f "/proc/$pid/exe")" == "$(readlink -f /usr/bin/qemu-system-x86_64)" ]] || return 1
  tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fx "$(cat "$path/owner")" >/dev/null || return 1
  tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fx "unix:$path/control,server=on,wait=off" >/dev/null || return 1
  tr '\0' '\n' < "/proc/$pid/cmdline" | grep -Fx "$instance" >/dev/null || return 1
}

vm_count() {
  local label count=0
  for label in east west north south; do
    if vm_running "$cloud/$label"; then ((count+=1)); fi
  done
  echo "$count"
}

guest_diagnostics() {
  local label
  pool_nodes
  for label in east west north south; do
    if [[ -f "$cloud/$label/serial" ]]; then
      echo "$label"
      grep -E '^(engine-ready|booted |instance |matrix DevOps runner failed)' "$cloud/$label/serial" | head -4 | cut -c1-120 || true
      grep -E '^(sample |.*Kernel panic|.*not found)' "$cloud/$label/serial" | tail -6 | cut -c1-120 || true
    fi
  done
  tail -6 "$delivery/watcher-log"
}

# Every guest samples its own engine, checking a running sandbox and a
# read-only source mount. Require simultaneous fresh evidence from 3 kernels.
crash_busy_node() {
  local kind=$1 label tick path rows sample now pid boot instance
  for tick in $(seq 1 180); do
    rows=""
    now="$(date +%s)"
    for label in east west north south; do
      path="$cloud/$label"
      if ! vm_running "$path"; then continue; fi
      sample="$(awk -v now="$now" -v kind="$kind" '$1=="sample"{gsub(/\r/,""); t=$2; k=$3; r=$4} END{if(k==kind && now-t>=-2 && now-t<9) print r}' "$path/serial")"
      [[ -n "$sample" ]] || continue
      boot="$(awk '$1=="booted"{gsub(/\r/,""); print $2;exit}' "$path/serial")"
      instance="$(awk '$1=="instance"{gsub(/\r/,""); print $2;exit}' "$path/serial")"
      [[ "$boot" =~ ^[a-f0-9-]{36}$ ]]
      if [[ "$kind" == builds ]] && ! grep -q "^dispatch ${pool_ids[$label]} " "$delivery/watcher-log"; then continue; fi
      rows+="$label $boot $instance $sample"$'\n'
    done
    if [[ "$(awk 'NF{print $2}' <<<"$rows"|sort -u|wc -l)" == 3 && "$(awk 'NF{print $3}' <<<"$rows"|sort -u|wc -l)" == 3 ]]; then
      printf '%s' "$rows" > "$work/evidence/$kind-machines.txt"
      read -r label boot instance sample <<<"$rows"
      path="$cloud/$label"
      if [[ "$kind" == workspace ]]; then
        lost_run="$sample"
        lost_executor="${pool_ids[$label]}"
        [[ "$lost_run" =~ ^pipeline-run-[a-f0-9]{48}$ ]]
      else
        lost_builder="${pool_ids[$label]}"
        lost_source="$(awk -v id="$lost_builder" '$1=="dispatch" && $2==id {print $3}' "$delivery/watcher-log" | tail -1)"
        [[ "$lost_source" =~ ^sha256:[0-9a-f]{64}$ ]]
        cutoff="$(wc -l < "$delivery/watcher-log")"
      fi
      pid="$(cat "$path/pid")"
      vm_running "$path" && [[ "$(cat "$path/pid")" == "$pid" ]] || return 1
      kill -KILL "$pid"
      for _ in $(seq 1 30); do
        if [[ ! -e "/proc/$pid/exe" ]]; then break; fi
        sleep 0.2
      done
      [[ ! -e "/proc/$pid/exe" ]]
      echo "PASS three simultaneous $kind VMs, hard power loss of $label guest=$instance boot=$boot"
      return 0
    fi
    if ((tick%30==0)); then guest_diagnostics; fi
    sleep 1
  done
  guest_diagnostics
  delivery_sql 'SELECT state,count(*) FROM delivery.pipeline_runs GROUP BY state'
  return 1
}

verify_shared_pool() {
  local node="$delivery/publication" name head merge run active phases first check count status
  local -A pool_ids=()
  local cloud=/run/mx-build-cloud
  local lost_run lost_executor lost_source lost_builder recovered_run recovered_source label cutoff
  next_phase devops-shared-pool
  local before_puts
  before_puts="$(awk '$1=="manifest-put" {n++} END{print n+0}' "$delivery/watcher-log")"
  prepare_pool_nodes
  seed_service freight 800
  seed_service tax 0
  seed_service packing 250
  flush_source
  "$delivery/mainline" serve "$node" 2>>"$delivery/watcher-log" &
  watcher=$!
  for _ in $(seq 1 30); do
    kill -0 "$watcher"
    if [[ "$(delivery_sql "SELECT jsonb_array_length(document->'repositories') FROM delivery.executor_capacity")" == 4 ]]; then break; fi
    sleep 2
  done
  [[ "$(delivery_sql "SELECT jsonb_array_length(document->'repositories') FROM delivery.executor_capacity")" == 4 ]]
  pool_nodes
  [[ "$(pool_nodes | grep -c '|COLD|')" == 4 && "$(vm_count)" == 0 ]]
  echo 'PASS four mTLS slots offered without any running machines'
  MATRIX_CONSOLE_ACTION=join-pool selection_browser pool-members dynamic-reopened
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.executor_registrations")" == 4 ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.executor_pools WHERE pool_id='commerce' AND parallelism=1")" == 1 ]]
  [[ "$(find "$node" -name request.json -type f | wc -l)" == 4 ]]
  for name in freight packing tax; do
    gitea "/api/v1/repos/$owner/$name/hooks" | jq -e 'length==1 and .[0].active' >/dev/null
  done
  echo 'PASS console authorized four routes on one shared pool with distinct hosting targets'
  MATRIX_CONSOLE_ACTION=compose-arm selection_browser compose-arm dynamic-reopened
  [[ "$(delivery_sql "SELECT document->>'state' FROM delivery.release_flow_versions WHERE project_id='phase1-project' ORDER BY version DESC LIMIT 1")" == ARMED ]]
  echo 'PASS drag, save and activate three repository checks with conditional human approval'
  MATRIX_CONSOLE_ACTION=pool-stop selection_browser pool-stop dynamic-reopened
  for name in freight packing tax; do service_change "$name"; done
  for _ in $(seq 1 60); do
    count="$(delivery_sql "SELECT count(*) FROM delivery.pipeline_runs WHERE pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline') AND state='VERIFYING'")"
    if [[ "$count" == 2 ]]; then break; fi
    sleep 2
  done
  [[ "$count" == 2 ]]
  sleep 11
  [[ "$(vm_count)" == 0 ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.pipeline_run_tasks k JOIN delivery.pipeline_runs r ON r.id=k.run_id AND k.tenant_id=r.tenant_id WHERE r.pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline') AND k.stage='VERIFY' AND k.fencing_token>0")" == 0 ]]
  echo 'PASS paused pool kept all machines off with admitted MRs'
  MATRIX_CONSOLE_ACTION=pool-resume selection_browser pool-resume dynamic-reopened
  deny_foreign_slot
  crash_busy_node workspace
  for tick in $(seq 1 350); do
    if ((tick%45==0)); then guest_diagnostics; fi
    status="$(delivery_sql "SELECT string_agg(state,',' ORDER BY pipeline_id) FROM delivery.pipeline_runs WHERE pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline')")"
    if [[ "$status" == SUCCEEDED,SUCCEEDED,SUCCEEDED ]]; then break; fi
    if [[ "$status" =~ FAILED|CANCELLED|MANUAL_INTERVENTION ]]; then printf 'unexpected checks %s\n' "$status"; return 1; fi
    sleep 2
  done
  [[ "$status" == SUCCEEDED,SUCCEEDED,SUCCEEDED ]]
  [[ "$lost_run" =~ ^pipeline-run-[a-f0-9]{48}$ ]]
  recovered_run="$(delivery_sql "SELECT executor_id FROM delivery.build_receipts WHERE run_id='$lost_run' AND conclusion='PASSED'")"
  [[ "$recovered_run" == pool-* && "$recovered_run" != "$lost_executor" ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.pipeline_runs WHERE pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline')")" == 3 ]]
  # The fourth, initially cold slot must actually boot after the VM loss.
  local distinct_boots
  distinct_boots="$(cat "$cloud"/{east,west,north,south}/serial | awk '$1=="booted"{print $2}' | sort -u | wc -l)"
  [[ "$distinct_boots" == 4 ]]
  printf 'PASS replacement VM created after power loss, original run %s verified by another slot\n' "$lost_run"
  echo 'PASS all three MRs verified and interrupted run completed on a different authorized node'
  MATRIX_CONSOLE_ACTION=pool-reduce selection_browser pool-reduce dynamic-reopened
  for name in freight packing tax; do
    head="$(cat "$delivery/$name-head")"
    run="$(delivery_sql "SELECT id FROM delivery.pipeline_runs WHERE pipeline_id='$name-pipeline'")"
    [[ "$run" =~ ^pipeline-run-[a-f0-9]{48}$ ]]
    gitea "/api/v1/repos/$owner/$name/statuses/$head" | jq -e --arg id "matrix/$name-pipeline/$run" 'length==1 and .[0].context==$id and .[0].status=="success"' >/dev/null
    approve_and_merge "/api/v1/repos/$owner/$name" "$head"
    printf '%s' "$merge" > "$delivery/$name-merge"
  done
  # All head checks and protected merges must exist before interruption.
  for _ in $(seq 1 40); do
    phases="$(pool_phases)"
    if [[ "$phases" =~ ^(freight|packing|tax)-pipeline\|BUILDING$ && "$(delivery_sql "SELECT count(*) FROM delivery.mainline_events")" == 8 ]]; then break; fi
    sleep 1
  done
  [[ "$phases" =~ ^(freight|packing|tax)-pipeline\|BUILDING$ ]]
  first="${phases%%|*}"
  sleep 5
  [[ "$(pool_phases)" == "$phases" ]]
  kill -TERM "$watcher"
  wait "$watcher"
  [[ "$(pool_phases)" == "$first|BUILD_FAILED" ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.artifact_versions")" == 1 ]]
  echo 'PASS one build admitted while sibling queued, interrupted before publication'
  "$delivery/mainline" serve "$node" 2>>"$delivery/watcher-log" &
  watcher=$!
  for _ in $(seq 1 35); do
    kill -0 "$watcher"
    phases="$(pool_phases)"
    if [[ "$phases" == *'|BUILDING'* ]]; then break; fi
    sleep 1
  done
  [[ "$phases" == *'|BUILDING'* ]]
  MATRIX_CONSOLE_ACTION=pool-expand selection_browser pool-expand dynamic-reopened
  local overlap=0 released=0
  for tick in $(seq 1 350); do
    kill -0 "$watcher"
    phases="$(pool_phases)"
    if [[ "$phases" == $'freight-pipeline|BUILDING\npacking-pipeline|BUILDING\ntax-pipeline|BUILDING' && "$overlap" == 0 ]]; then
      overlap=1
      echo 'PASS three concurrent mainline builds after expanding the pool in the console'
      deny_foreign_slot
      crash_busy_node builds
    fi
    if [[ "$phases" == $'freight-pipeline|PUBLISHED\npacking-pipeline|PUBLISHED\ntax-pipeline|PUBLISHED' && "$released" == 0 ]]; then
      MATRIX_CONSOLE_ACTION=compose-prepare selection_browser compose-prepare dynamic-reopened
      MATRIX_CONSOLE_ACTION=compose-plan selection_browser compose-plan dynamic-reopened
      MATRIX_CONSOLE_ACTION=compose-start selection_browser compose-start dynamic-reopened
      MATRIX_CONSOLE_ACTION=compose-approve selection_browser compose-approve dynamic-reopened
      [[ "$(delivery_sql "SELECT count(*) FROM delivery.mainline_history WHERE phase IN ('DEPLOYING','DEPLOYED') AND pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline')")" == 0 ]]
      jq -e '.execution.selfApproval==403' "$work/evidence/compose-start/report.json" >/dev/null
      echo 'PASS all three manifests held, review followed actual retry, self approval denied, independent review alone did not deploy'
      MATRIX_CONSOLE_ACTION=compose-release selection_browser compose-release dynamic-reopened
      released=1
    fi
    if [[ "$phases" == $'freight-pipeline|DEPLOYED\npacking-pipeline|DEPLOYED\ntax-pipeline|DEPLOYED' ]]; then break; fi
    if [[ "$((tick%15))" == 0 ]]; then printf 'Service phases %s\n' "$phases"; tail -3 "$delivery/watcher-log"; fi
    if [[ "$phases" =~ DEPLOY_FAILED|SUPERSEDED ]]; then return 1; fi
    sleep 2
  done
  printf 'Final service phases %s\n' "$phases"
  [[ "$overlap" == 1 && "$phases" == $'freight-pipeline|DEPLOYED\npacking-pipeline|DEPLOYED\ntax-pipeline|DEPLOYED' ]]
  [[ "$(delivery_sql "SELECT count(DISTINCT id) FROM delivery.artifact_versions")" == 4 ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.mainline_history WHERE phase='DEPLOYED'")" == 4 ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.mainline_history WHERE phase='BUILD_FAILED' AND pipeline_id='$first'")" -ge 1 ]]
  recovered_source="$(awk -v digest="$lost_source" -v old="$lost_builder" -v cutoff="$cutoff" 'NR>cutoff && $1=="dispatch" && $3==digest && $2!=old {print $2}' "$delivery/watcher-log" | tail -1)"
  [[ "$recovered_source" == pool-* && "$recovered_source" != "$lost_builder" ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.mainline_history WHERE phase='PUBLISHING' AND pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline')")" == 3 ]]
  [[ "$(delivery_sql "SELECT count(*) FROM delivery.mainline_history WHERE phase='PUBLISHED' AND pipeline_id IN ('freight-pipeline','packing-pipeline','tax-pipeline')")" == 3 ]]
  echo 'PASS identical source recovered on a surviving node, one publish intent and one confirmed artifact per service'
  [[ "$released" == 1 ]]
  MATRIX_CONSOLE_ACTION=compose-verify selection_browser compose-verify dynamic-reopened
  jq -es '([.[].execution.batch] | unique | length)==1 and
    (.[0].execution.batch | test("^sha256:[0-9a-f]{64}$")) and
    .[0].execution.impactChecks==3 and .[3].execution.impactChecks==3 and
    .[3].execution.inventoryChecks==3 and
    .[3].execution.members==3 and .[3].execution.releaseState=="SUCCEEDED"' "$work/evidence/"compose-{start,approve,release,verify}/report.json >/dev/null
  [[ "$(delivery_sql "SELECT string_agg(action,',' ORDER BY version) FROM delivery.release_flow_versions WHERE project_id='phase1-project'")" == SAVE,ACTIVATE,START,APPROVE,RELEASE ]]
  check_service freight 0
  check_service packing 150
  check_service tax 1018
  [[ "$(jq -r .manifestDigest "$work/evidence/freight.json")" != "$(jq -r .manifestDigest "$work/evidence/tax.json")" ]]
  jq -es --slurpfile batch "$work/evidence/compose-verify/report.json" \
    '([.[].manifestDigest] | sort) == $batch[0].execution.manifests' "$work/evidence/"{freight,packing,tax}.json >/dev/null
  echo 'PASS deployed OCI receipts match the reviewed multi-repository batch'
  MATRIX_CONSOLE_ACTION=compose-accept selection_browser compose-accept dynamic-reopened
  jq -es '([.[].execution.batch] | unique | length)==1 and
    ([.[].execution.reviewedVersion] | unique)==[2] and
    [.[].execution.planStatus]==["OPEN","OPEN","OPEN","COMPLETED","COMPLETED"]' \
    "$work/evidence/"compose-{start,approve,release,verify,accept}/report.json >/dev/null
  jq -es '.[0].execution.requirement=={state:"DRAFT", version:1, changes:3} and
    .[1].execution.requirement=={state:"REVIEWED", version:2, changes:3} and .[1].execution.earlyAcceptance==409 and
    .[2].execution.requirement=={state:"ACCEPTED", version:3, changes:3}' "$work/evidence/"compose-{prepare,plan,accept}/report.json >/dev/null
  [[ "$(delivery_sql "SELECT string_agg(action,',' ORDER BY version) FROM delivery.requirement_revisions
    WHERE tenant_id='organization-default' AND project_id='phase1-project' AND requirement_id='checkout-pricing'")" == SAVE,APPROVE,ACCEPT ]]
  delivery_sql "SELECT acceptance FROM delivery.requirement_revisions WHERE tenant_id='organization-default'
    AND project_id='phase1-project' AND requirement_id='checkout-pricing' AND version=3" |
    jq -e --slurpfile batch "$work/evidence/compose-verify/report.json" \
      '([.[].manifestDigest] | sort) == $batch[0].execution.manifests and ([.[].operationId] | unique | length)==3' >/dev/null
  echo 'PASS independent business review rejected early acceptance and retained the three verified deployment receipts'
  [[ "$(jq -rs '[.[].manifestDigest] | unique | length' "$work/evidence/"{freight,packing,tax}.json)" == 3 ]]
  [[ "$(awk '$1=="manifest-put" {n++} END{print n+0}' "$delivery/watcher-log")" -eq "$((before_puts+3))" ]]
  for _ in $(seq 1 70); do
    if [[ "$(pool_nodes | grep -c '|COLD|' || true)" == 3 && "$(vm_count)" == 1 ]]; then break; fi
    sleep 2
  done
  pool_nodes
  [[ "$(vm_count)" == 1 ]]
  MATRIX_CONSOLE_ACTION=pool-idle selection_browser pool-idle dynamic-reopened
  echo 'PASS automatic VM reclamation retained one warm host'
  MATRIX_CONSOLE_ACTION=pool-zero selection_browser pool-zero dynamic-reopened
  for _ in $(seq 1 60); do
    if [[ "$(pool_nodes | grep -c '|COLD|' || true)" == 4 && "$(vm_count)" == 0 ]]; then break; fi
    sleep 2
  done
  pool_nodes
  [[ "$(pool_nodes|grep -c '|COLD|')" == 4 && "$(vm_count)" == 0 ]]
  for label in east west north south; do
    [[ ! -e "$cloud/$label/pid" && ! -e "$cloud/$label/control" ]] || {
      # Forced power loss leaves stale metadata, never a live VM.
      if [[ -e "$cloud/$label/pid" ]]; then
        local old_pid
        old_pid="$(cat "$cloud/$label/pid")"
        [[ "$old_pid" =~ ^[1-9][0-9]*$ && ! -e "/proc/$old_pid/exe" ]]
      fi
    }
    [[ -z "$(find "$cloud/$label" -maxdepth 1 -type f -size +1M -print -quit)" ]]
  done
  echo 'PASS console scale to zero, all machines and their writable disks reclaimed'
  kill -TERM "$watcher"
  wait "$watcher"
  for name in freight packing tax; do
    check="$(gitea "/api/v1/repos/$owner/$name/hooks" | jq -er 'select(length==1) | .[0].id')"
    [[ "$check" =~ ^[1-9][0-9]*$ ]]
    gitea "/api/v1/repos/$owner/$name/hooks/$check" -X DELETE >/dev/null
  done
  echo 'PASS shared pool recovery, exactly one publication and release per microservice'
  next_phase devops-hosted-retirement
  MATRIX_DYNAMIC_SERVICE=APPLICATION_PAAS probe_product stop-pool-services
  echo 'PASS three service deployments stopped and their workload containers removed'
}
