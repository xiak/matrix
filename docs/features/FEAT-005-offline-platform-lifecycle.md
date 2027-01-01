# FEAT-005: Offline platform distribution and lifecycle

- Status: [v0.3.0](https://github.com/xiak/matrix/releases/tag/v0.3.0) is published and accepted for fresh installation. Its fixed main source `fd1eaa88879edb5d18879c2e55fb9175a190711d`, IAM/Audit/PaaS `88/40/9+r41`, passed the complete native cold-cache disconnected lifecycle, engine restart, real browser journey and retained transport gate using the protected production signer; the recovered publisher verified all eight uploaded assets before publication. The older signed release consumer at fixed `a45f6abf8ec7d532dd56ff707d8989eb2dc6d441`, `87/39/7+r37`, and the private Logstash installation at `88/40/8+r40` retain their own accepted evidence, not cross-profile maintenance permission. The [local Docker validation](#当前主线本机-docker-安装复核) records fixes for the `e1145c2c25f5` installation failure, the `.2` fresh installation, `.3` backup/recovery, and `.4` upgrade and handbook checks. Revision 40 owns backup wire v4 and its provider-neutral managed-service inventory fence; published wire v3 retains its canonical bytes and remains historical input, not a recoverable current-profile backup. The I/O-performance limitation stays open in [#3](https://github.com/xiak/matrix/issues/3); functional acceptance is not a latency SLO. The exact installed-release AccessKey browser slice is owned by FEAT-IAM-010 and is not generalized to unexecuted page paths.
- Target release: Private Application PaaS v0.1
- Target design date: 2026-08-25
- Release contract: accepted foundation `v1`; current candidates use manifest `v2` and are admitted only when the complete authority tuple and contract revision match. The current ELK candidate is exactly IAM 88 / Audit 40 / PaaS 9 at contract revision 41. The retained SQL migration gates are development evidence, not permission for a cross-profile release upgrade; revision 40 and revision 41 transitions remain rejected, and no earlier profile is silently promoted to a supported predecessor. Earlier accepted slices remain historical evidence, not an alternate current profile

## Outcome

Deliver Matrix as an authenticated, content-addressed offline bundle that an
operator can install, verify, operate, upgrade, roll back, and recover with the
single `mx` CLI. A clean supported host with Docker Engine and Docker Compose
already installed must reach the accepted Application PaaS vertical slice
without a registry or Internet connection.

This target is fixed before FEAT-005 donor inspection. Donor code may change
implementation tactics only through a recorded adoption decision.

## Supported Phase 1 profile

1. The installed platform target is Linux/amd64 on one Docker Engine. The
   release builder and acceptance driver may run on another operating system.
   Multi-node control planes, remote Docker, Kubernetes, and installation of
   the Docker daemon itself are outside v0.1.
2. The customer supplies a supported Docker Engine and Compose plugin. Matrix
   performs read-only preflight and never changes daemon configuration,
   firewall policy, system package repositories, or unrelated Docker objects.
   Candidates containing the [MySQL isolation slice](FEAT-007-control-plane-console.md#docker-mysql-租户隔离)
   require Engine 28.0.0 or later: the signed manifest carries this minimum and
   preflight rejects older hosts. The `isolated` bridge gateway mode was added
   in [Docker 28](https://docs.docker.com/engine/release-notes/28/#port-publishing-in-bridge-networks).
   Historical 27.5.1 runtime evidence below does not accept this new slice.
3. One validated absolute installation root owns releases, generated platform
   configuration, exact secret files, backups, journals, and sanitized support
   evidence. Matrix rejects a volume root, links or reparse points, unsafe
   permissions, traversal, and objects it does not own.
4. Product lifecycle orchestration is Go. Fixed Docker/Compose and PostgreSQL
   backup calls are external provider effects; Python, shell orchestration,
   mutable hooks, and bundle-supplied commands are not product dependencies.
5. Phase 1 supports a fresh install and rollback to exactly the previous
   accepted platform release. Skipping releases, arbitrary downgrade, and
   uninstall are not admitted.

The current production operator profile is root on a dedicated Matrix host or
VM. Matrix fixes the local rootful Docker socket and the PaaS worker receives
that same socket, so a nominally non-root account in the `docker` group is
still root-equivalent. Every lifecycle command must use the same effective UID
that owns the `0700` installation root; root and non-root execution cannot be
mixed. The supported host preparation and command identity are owned by the
verified
[platform installation runbook](../runbooks/platform-installation.md).

## Private membership and workload identity

The optional distributed profile is an installation capability. Its first
consumer is the [Audit archive](events/FEAT-016-hybrid.md#t07-数据库权威与物理故障域).
It does not add a customer product, change existing single-engine installs
or imply that all control-plane services can fail over.

An installation administrator approves the same inventory on each host.
[Admission](../../app/service/installation/internal/cluster/directory.go)
publishes a contiguous, append-only revision using a local filesystem with
atomic no-replace links. `mx platform cluster apply` takes an absolute
`--directory` and an approved JSON `--file`. `mx platform cluster discover`
reads that directory. With `--service` it returns only active endpoints.
The directory is administrator-owned, mounted read-only and never writable
by the workload or the issuer. Protect its parent path and backups as well.
Readers reject holes and illegal transitions. A whole-disk rollback on a
restarted host must be checked against the independently retained revision
before that host rejoins. A local revision does not represent distributed
consensus. Provisioning distributes revisions and verifies convergence
before completing maintenance.

```json
{
  "Installation": "site-a",
  "Revision": 1,
  "Nodes": [
    {"Name": "db1", "Domain": "rack-a", "Address": "10.16.2.11", "State": "active",
     "Services": {"postgres": 5432, "patroni": 8008, "vault": 8443}}
  ]
}
```

This is one inventory entry. The administrator verifies physical placement
before assigning a domain. The [directory](../../app/service/internal/processmtls/directory.go)
pins private IPv4 addresses, node names, services, ports and placement.
Bootstrap can admit active nodes. Subsequent additions enter `joining`.
Activate after provisioning, drain before removal, reactivate after maintenance
or retire permanently. A cancelled join can retire immediately. Keep retired
entries as tombstones. Replacing a database member, moving a protected store
and transferring a workload identity each require their own authorization.
An endpoint appearing in discovery grants none of those rights.

[Workload sessions](../../app/service/internal/processmtls/workload.go)
bind the installation, node, duty and principal to a client-only certificate
with exactly one SPIFFE URI. Separate pinned bundles validate issuing CAs
(`clients.crt`) and server identities (`servers.crt`). Use address SANs for
the registered IPs. Mount a separate `client.crt` chain and mode 0600
`client.key` per duty. Only that role's renewal process may update the pair.
No signing authority key, bootstrap credential or host Docker socket belongs
in these containers. A SPIFFE identifier here describes the certificate
subject. It does not imply a SPIRE control plane.

Long-lived duties check for a newer verified pair and membership every
second. A partial write cannot extend the active lease. The old session must
exit before re-election. Expiry bounds the duty even if the issuer is
unavailable. Alert on renewal failures, remaining validity, membership lag
and loss of the synchronous follower. Protect time synchronization, the
issuing intermediate and its backups separately. Initial enrollment,
revocation at each relying party, CA replacement and server certificate
maintenance remain operator responsibilities.

### Node time health

Clock diagnostics belong to the installation. The host administrator owns
synchronization, failover and network policy. For this optional Linux profile,
admit each private reference with `"Services": {"ntp": 123}` through the
normal membership lifecycle. An existing node's service map is immutable.
Use separate upstreams and failure domains. Directory labels alone cannot
prove physical independence. A check runs on the member being examined,
including during join or drain.

`mx platform cluster time-health` accepts the protected `--directory`, local
`--node` and one to four `--reference` flags in preference order. All names
must be distinct, active and different from the local member. The entire set
is validated before any network I/O. The probe binds the local member's
address, checks kernel sync at both ends and samples the references in
parallel. Each path uses three [NTPv4](https://www.rfc-editor.org/rfc/rfc5905.html)
observations with a one-second timeout each and a one-second interval
between replies. Use `--format json` for monitoring. The report identifies
the revision and observation time. `OffsetUS` is the median local time minus reference time.
Positive means the node is ahead. `WorstOffsetUS` is the largest absolute
offset. The range, maximum round-trip time and maximum root distance are
also in microseconds. Root distance describes uncertainty upstream as well
as on the local link. A small relative offset alone cannot establish UTC
accuracy.

| [Private LAN targets](../../app/service/installation/internal/cluster/time_health.go) | Warning starting at | Unhealthy starting at |
| --- | ---: | ---: |
| Worst offset | 10 ms | 50 ms |
| Offset range | 5 ms | 20 ms |
| Worst round-trip time | 10 ms | 100 ms |
| Maximum root distance | — | 1 s |

A missing or invalid reply, an upstream update older than one hour, a wall
clock step over 5 ms relative to elapsed time, or an unsynchronized kernel
fails that path. Incomplete or stepped windows omit the measurement.

With multiple references, `Sources` preserves order, declared domain and
individual observations. `ReferenceSpreadUS` gives the range of available
median offsets when at least two can be measured. A spread of 10 ms or
more, a warning on any path or just one usable domain triggers a warning.
Losing a path with another still usable signals `redundancy_degraded`
unless the spread already warrants a warning. A spread of 50 ms or more,
an unsafe or malformed reply, an unsynchronized kernel, a clock step or
loss of all paths fails the set and withholds the aggregate reference.
There is no majority inference from two clocks. Otherwise `Reference`
selects the first healthy measurement, then the first warning if needed.
Confirm actual source changes and accepted updates separately with the
host's active daemon. The probe never changes its configuration.

Only `healthy` exits successfully. Warnings and unhealthy reports exit 5
with `NODE_TIME_OUTSIDE_TARGET` on stderr. Invalid membership is an input
error. Diagnose the host, upstream and bridge before admitting new duties.
The command has no clock-setting, membership, election or write authority.
Plain NTP relies on the protected network. It cannot authenticate a workload
or replace mTLS, PostgreSQL fencing or the archive's own time checks.

## Local HTTPS proxy ingress

The browser-session candidate additionally seals `MATRIX_BROWSER_ORIGIN` for
IAM, Audit, PaaS API and DevOps API from the existing public origin. The
transport and acceptance boundary belong to
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md#浏览器登录持久化).
Its topology digest changes without a database/profile change. The exact
previous seven-product digest remains recognized only as installed input;
compiling that installed manifest must not invent new environment variables
for old binaries. New candidates must use the new digest. Native local source
development checks are not signed-release upgrade acceptance.

The next fresh-install candidate admits a canonical external HTTPS origin
through a host-local proxy such as Cloudflare Tunnel. HTTP remains the
published v0.3.0 profile. This is not a change to that immutable release.

The HTTPS profile seals the external scheme, host and port in the existing
installation journal, binds host ingress to `127.0.0.1`, preserves this choice
through verification and lifecycle recovery, and makes terminal cookies
Secure. The gateway rejects foreign Host/Origin values and ignores caller
forwarding metadata. SourceIP conditions continue to describe the observed
proxy connection, not an unverified visitor IP. It does not add a Cloudflare
runtime dependency to Matrix or expose a Docker daemon over the network.

Acceptance requires unit/architecture/security gates, the real pinned APISIX
gateway, an HTTPS browser journey against the native Docker installation,
restart/recovery with the same origin, and the Debian deployment workflow.
Public Cloudflare/Tencent connectivity is a separate live gate requiring the
operator's prepared server and domain; local TLS evidence cannot stand in
for that result. Credentials, tunnel tokens, SMTP passwords and signing keys
remain outside Git and public evidence.

Current evidence (checked 2026-11-04):

- Independent [Verification 41767519880](https://github.com/xiak/matrix/actions/runs/41767519880)
  passed all 20 jobs for implementation `710d69cdd1882d2561e764cde412cfdb5955e9c6`.
- Unit gates pass for topology, installation commands, local verification and
  the terminal same-origin boundary. Plain HTTP behavior remains covered.
- The real pinned APISIX gate passes HTTP/HTTPS with DevOps selected and
  omitted, including Host/Origin rejection, forged forwarding metadata and
  no-store API responses. The upstream in this gate is a test echo service.
- Native HTTPS acceptance [41767522093](https://github.com/xiak/matrix/actions/runs/41767522093)
  passed for that exact implementation. A separate cold native containerd
  engine loaded all 15 images, resolved their exact signed archive identities
  and executed containers. The disconnected classic-engine lifecycle passed
  in 3824.76 seconds and the engine-restart retained-state gate in 484.68
  seconds, without DinD. They cover signed installation, upgrade,
  rollback, selected-backup recovery and retained IAM/product state.
  Six first-use browser checks passed, including initial administrator login,
  forced password change directly into the console, logout and new-password
  login. The retained ELK/Redis browser journey passed all 27 checks; both
  reports recorded zero page or server errors. Stopping the HTTPS proxy made
  external access unavailable while local status and verification remained
  READY; restarting it restored the HTTPS endpoint. The run retains these
  public reports, the containerd report and 13 screenshots. It used a disposable acceptance signer,
  so this is an accepted candidate, not a published production release or
  proof of the live Cloudflare/Tencent chain.
- Debian 13/amd64 package preparation was executed in an unprivileged
  disposable container, without a Docker socket or nested daemon. Installed
  versions were Docker CLI 29.9.2, Compose 5.7.0 and cloudflared 2026.10.7.
  The token-file service passed systemd syntax validation; token input and
  root-only permissions were tested using invalid synthetic material.
  This container result does not prove host systemd startup or connectivity.
- On the dedicated Tencent Debian 12/amd64 host, the existing Docker engine
  was retained and the host-native cloudflared 2026.10.7 service was installed.
  Docker and the connector are enabled and active; the connector's loopback
  readiness endpoint returns 200 after TCP/UDP 7844 egress was allowed.
  Token custody is root-only, outside the checkout and service arguments.
  The accepted CLI delegates HTTPS origin validation to the existing
  canonicalizing installation owner, including omitted default port 443.
  The accepted builder binds signed `sourceDigest` and local tags to the
  archive's verified OCI descriptor alongside its config `imageId`, so the
  same authenticated payload can be verified on classic and containerd image
  stores. Unit gates cover classic/OCI/index exports and reject tampered
  descriptors; no manifest field or identity check was weakened. The accepted
  candidate was delivered with both transport hashes verified and installed
  successfully with an ordinary HTTPS origin, without an explicit `:443`.
  All 15 images verified on the host's existing containerd store; installation,
  local status and verification returned READY. The earlier failed installation
  has no workload data and is retained for diagnosis. No existing host images
  were pruned and the image store was not changed.
- The public Cloudflare/Tencent browser journey passed initial login, forced
  password change directly into the console and current-password login.
  The platform administrator created an isolated DEMO tenant; its owner
  prepared one small MySQL instance and an individual IAM user. Both new
  identities completed forced password change. The child user received
  PaaSViewer as both permission boundary and policy attachment and read the
  running MySQL instance. Seventeen browser checks passed, with two reviewed,
  secret-free illustrations in the user guide. Cloudflare's injected analytics
  beacon was rejected by the existing CSP; business navigation and API calls
  succeeded. This live browser result does not claim zero console messages.
- Public API acceptance passed 17 access checks: the child can read the
  correct tenant's READY MySQL, while quota activation, instance creation,
  termination and user creation return 403. The platform operator receives
  404 for that tenant's instance. Anonymous account/user/mail-verification
  submissions return 401 and send no email. Denied operations leave the
  original instance unchanged. Nine withdrawal checks passed: disabling the
  child rejects both its existing session and a new login; re-enabling it
  permits a fresh login and reading the same instance. Public registration,
  shared administrator credentials, automatic DEMO expiry and daily resets
  are not offered by this controlled deployment.
- A real connector interruption returned HTTP 530 to the public client while
  local platform status and verification remained READY. The original MySQL
  credential still read a known row. Restarting the same connector restored
  public HTTP 200 and the browser read the same instance through its existing
  session. A bounded host-side restart guard protected the interruption test.
- After the mailbox boot-order repair, a second full host reboot passed ten
  local recovery checks: Docker, Tunnel and both mail sockets started
  automatically, the kernel setting persisted, platform status/verify returned
  READY, and the original MySQL credential read the known row. All 22 mailbox
  isolation/worker-connectivity checks passed again. Six public API recovery
  checks confirmed all three current passwords, the same READY instance,
  tenant/read-only authorization and the verified notification contact.
  A fresh browser login also read that instance. The Web/mailbox/connector
  metrics listeners remain loopback-only and private input files remain
  root-owned with mode 0600. Raw server reports and credentials are retained
  privately rather than uploaded as public evidence.
  After that reboot, the private platform administrator completed a separate
  six-check verification/code-confirmation/security-notice journey through the
  actual Matrix notification worker into the internal mailbox.
- The operator-owned [internal demo mailbox](../runbooks/platform-installation.md#仅内部收件的演示邮箱)
  was provisioned on that host with pinned Mailpit v1.33.0. Twenty-two runtime
  checks pass: authenticated STARTTLS/SASL PLAIN delivery to one allowed
  internal address, denial of plaintext/unauthenticated/wrong-password and
  other-recipient submissions, protected UI/API reads, and retained messages.
  The container has only an internal network, no default route, no Docker
  socket or published ports; a real network-namespace Internet connection
  fails with no route. Fixed host socket proxies expose the UI only on
  loopback. The sockets can bind their exact private addresses before Docker
  creates its bridges; only their activated proxy services wait for Docker.
  This removes the boot ordering cycle that previously caused systemd to
  discard the enabled socket start jobs. A Docker Engine restart retained messages and credentials and
  restored both socket proxies. Leaf-certificate renewal preserved the CA and
  canonical Matrix mail configuration and passed all checks again. The
  production configuration codec accepted that input. A real host UFW rule
  initially blocked the notification worker despite successful host-side
  SMTP checks. The runbook's scoped repair permits only the verified Matrix
  notification bridge/subnet to the private SMTP listener and preserves UFW
  and unrelated rules; repeating it creates no duplicate rule. The additional
  network-namespace checks prove worker connectivity, TLS/authentication and
  recipient denial. Six public Matrix mail checks passed: request verification,
  observe accepted delivery in the internal mailbox, confirm the actual code,
  read the verified contact and receive the subsequent security notice. This
  does not prove Internet delivery or individual users' mailbox ownership.
  Its configuration, private CA and access credentials remain outside Git;
  the mailbox is an operator deployment component, not a Matrix runtime or
  signed-release dependency. The private operator/owner and individual
  read-only DEMO workflow is documented in the
  [IAM user guide](../user-guide/access-management.md#受控演示环境).
- The [deployment workflow](../runbooks/platform-installation.md#腾讯云-debian-与-cloudflare-tunnel)
  uses a fixed public hostname and host-native connector. In this profile,
  node/runner ingress ports also remain on loopback; remote enrollment is not
  claimed by the Web Tunnel acceptance. Source-IP authorization observes the
  proxy peer, not the visitor.

## Release inventory and ownership

The signed release kind selects the exact immutable inventory required by
[`ADR-0002`](../architecture/ADR-0002-product-boundary.md).
`OfflineControlPlaneRelease` owns the following inventory.

- the `mx` Linux/amd64 executable and internal Matrix service executables;
- independently runnable IAM and Audit authorities;
- APISIX, the platform discovery API and the Matrix console;
- the platform's internal PostgreSQL image;
- generated-at-install Compose input owned by Matrix, migration assets, and
  non-secret verification metadata;
- an empty canonical product authorization catalog, consumed only by the
  one-shot IAM migration boundary.

The combined `OfflineRelease` additionally includes its declared PaaS API,
workers, executor and workload probe, the selected product images, and any
signed authorization profiles, service-role ceilings and templates. DevOps
brings its runner payload. Replaying a combined installation preserves all
these bindings. Changing the release kind in place is rejected.

This FEAT owns distribution and lifecycle integration, not the internal IAM,
Audit, apphosting, gateway, or UI business models. Their owning contracts must
be accepted before a release can consume them. A health-only placeholder,
test-only authority, caller-trusted tenant header, in-process Audit sink, or
mock image cannot satisfy the release inventory.

Only `mx` is user-facing. Internal service entry points may be separate
executables or fixed modes of one immutable image, but IAM and Audit remain
independently deployable authorities and PaaS reaches them through their
accepted ports.

## Authenticated bundle contract

The bundle is a regular-file-only directory or archive with one canonical
manifest and detached Ed25519 signature. The manifest contains:

- schema version, release ID, semantic version, build identity, creation time,
  supported host profile, and signer key ID;
- every payload's relative path, media type, byte length, and SHA-256 digest;
- every platform image's logical component, immutable Docker image ID or OCI
  digest, archive payload, architecture, and required health contract;
- migration compatibility, previous-release constraint, minimum free space,
  and required Docker/Compose capabilities;
- the digest of the closed platform topology description from which Matrix
  generates Compose input.

Paths are normalized UTF-8 slash paths with no absolute form, empty component,
dot segment, duplicate, link, device, or case-fold collision. The manifest
cannot name itself, its signature, arbitrary hooks, environment files,
credentials, or caller-provided Compose/YAML.

The invoking bootstrap `mx` executable and public trust root are obtained and
verified through an authenticated out-of-band channel. `mx` verifies the
bundle signature before first installation, then pins the trusted key identity
in the installation journal. Upgrade cannot replace that trust root. Key
rotation requires a separately accepted contract and is deferred.

File digests, lengths, executable identity, image archive digest, loaded image
identity, and topology digest are all checked before an effect. Tags, archive
filenames, Docker load output, and directory presence are never authority.
Secrets, private signing keys, credentials, database contents, and absolute
host paths are absent from the bundle manifest.

The current manifest also requires one fixed
`config/iam/product-authorization.json` payload with media type
`application/vnd.matrix.iam.product-authorization-catalog+json`. The release
builder validates and canonicalizes the repository-owned catalog before any
image build, then signs its exact path, media type, length and digest with the
rest of the bundle. Installation re-verifies the staged bundle and mounts this
file read-only only into the one-shot IAM migration process; no resident API,
worker, verifier or other authority receives it. The catalog cannot replace a
Matrix built-in product, invent built-in history, register a service identity,
attach a Policy, create a service-role binding, or grant Account access. Its
service-role ceilings and templates are immutable product declarations whose
exact Profile, PolicyVersion, action/resource, purpose and digest links are
revalidated by IAM before database effects. The release builder rejects
non-canonical or unsupported content before build effects; installation rejects
a missing or changed signed payload before provider effects. The IAM FEAT owns
declaration/evolution semantics; this FEAT owns signed transport and installation
isolation.

## Installation state machine

`mx` holds one cross-process installation lock and persists an atomic,
fsynced, sealed journal before and after every external effect. The explicit
states are preflight, staging, image loading, configuration, database
migration, platform start, verification, commit, rollback, recovery, and
manual intervention. Equal command replay resumes or returns the stored
result; a changed bundle under the same command identity conflicts.

Install performs:

1. offline manifest/signature/content verification and host preflight;
2. collision checks against the installation root, ports, project name,
   platform networks, volumes, and already-loaded image identities;
3. restrictive generation of installation identity, database credentials,
   service credentials, and bootstrap IAM material without printing secrets;
4. exact image loading and post-load identity verification;
5. database initialization and forward migration through the owning Go
   migration boundary;
6. generation of a closed Compose document with immutable images,
   `pull_policy: never`, no build, bounded resources, internal control/web
   networks, one fixed APISIX-only edge network as the sole non-internal
   network, read-only exact secret files, exact installation-root mounts, the
   fixed Docker Engine socket needed by the worker, and one validated
   northbound listener;
7. detached non-interactive start, component health verification, IAM-backed
   authorization, Audit ingestion, and an Application PaaS smoke Deployment;
8. atomic commit of the current release only after every verification passes.

For both combined and control-plane candidates the signed topology sets
`APISIX_WORKER_PROCESSES=1` for the one-CPU, 512 MiB gateway. Host CPU
discovery inside OpenResty can otherwise exhaust the container on large
hosts. The exact preceding federation topology remains reproducible for
installed lifecycle operations only, with the IAM registration mount intact.
The pinned APISIX 3.17 provider test consumed the compiled environment on
a 128-logical-CPU Linux host and passed all four combinations of HTTP or
HTTPS proxy ingress and DevOps selected or omitted.

An uncertain Docker or database effect is observed before retry. A failed
fresh install removes only objects proved to belong to its uncommitted
installation identity and retains a sanitized journal for diagnosis.

## Operations, upgrade, rollback, and recovery

The stable command tree is:

The following lines define the CLI surface; they are not a shell transcript.
For the current production operator profile, every one of these commands is
run in the same `root#` shell after a named administrator executes `sudo -i`.
The `--root` option names the installation directory and does not select the
Linux root account. Supported host preparation and operator identity are
specified in the
[platform installation runbook](../runbooks/platform-installation.md).

- `mx platform install --bundle <path> --root <path> --trust-key <path>
  --security-mail-configuration <path> --northbound-origin <origin>`;
- `mx platform verify --root <path>`;
- `mx platform status --root <path>`;
- `mx platform backup --root <path>`;
- `mx platform upgrade --bundle <path> --root <path>
  --security-mail-configuration <path>`;
- `mx platform rollback --root <path>`;
- `mx platform recover --root <path> --backup <id>`;
- `mx platform support --root <path> --output <path>`.

Commands use Cobra/pflag, injected streams, context cancellation, stable exit
classes, and `--format human|json`. Subcommands return errors and never call
`os.Exit`. JSON output is versioned and contains normalized failures rather
than native Docker, PostgreSQL, IAM, or Audit payloads.

The machine-output API is `cli.matrix.xiak.com/v1`. Success uses
`PlatformCommandResult`; failure uses `PlatformCommandFailure` with only a
normalized class, code, and class-owned message. The process exit contract is:

| Exit | Class |
| ---: | --- |
| `0` | Success |
| `2` | Invalid command input |
| `3` | Lifecycle precondition failed |
| `4` | Stored state or command conflict |
| `5` | Verification failed |
| `6` | Required dependency unavailable |
| `70` | Internal failure |
| `130` | Context interruption |

Every upgrade first verifies the new bundle, proves its declared immediate
predecessor equals the current release, creates and verifies a protected
backup, and stages new images/configuration without changing the current
pointer. Phase 1 database changes are expand/contract and must remain readable
by both current and previous binaries. Only after migration, start, health,
authorization, Audit, data, and application-execution verification succeed is
the new release committed.

A failed upgrade restores the previous Compose release before the candidate
starts, or when that previous release retains the candidate's product inventory.
Once an expanded-product candidate may have started accepting requests, a start
or verification failure instead leaves the same phase, command and backup active
and returns `EFFECT_OUTCOME_UNKNOWN`. Repair the reported cause and resume the
same authenticated upgrade; automatically starting an authority that cannot
manage newly accepted products would orphan resources. The current release
pointer advances only after successful verification. Explicit rollback returns
to the immediate previous release without discarding data written after upgrade; the previous
binary must pass verification against the expanded schema and retain every
currently declared product component and readiness contract. Equal authority
schema numbers alone cannot authorize a rollback which removes a product. The
Logstash candidate rejects that downgrade with
`ROLLBACK_PRODUCT_INVENTORY_INCOMPATIBLE` before journal advancement, observation
or provider effects; the previously accepted four-product/productless boundary
is retained only for its authenticated predecessor profile. This candidate rule
has unit coverage and rejects the signed five-product Logstash candidate’s rollback to its four-product predecessor in the local runtime. Compatible five-product rollback passed for the signed `.3` to `.2` pair below; expanded-upgrade failure injection remains unit-only. Recovery is the
separate destructive path that restores a selected verified backup after an
operator request. The recovery engine comes from an authenticated, supported
operator bundle compatible with the installation profile; the selected backup
alone determines the authenticated target release. A historical target binary
does not own the restore algorithm. Phase 1 recovery may target the current
release or its exact signed immediate predecessor. A cross-profile recovery is
admitted only for the explicitly supported predecessor-to-current upgrade
profile pair; it never admits a skipped or arbitrary downgrade, while direct
rollback remains equal-profile only. Backups remain installation-owned,
restrictive, sealed, and excluded from support evidence.

The sealed v4 `ControlPlaneBackup` contains one database dump with the IAM
and Audit schema commitments. It requires the same authenticated recovery
proofs as the combined backup. It rejects a workload archive or managed
inventory witness. Restore never enumerates tenant projects or creates a
verification deployment for this profile.

Every current combined `PlatformBackup` binds a provider-neutral managed-service inventory
witness. The witness commits only sorted provider-directory and provider-
project identities below the protected installation root; it never reads or
serializes service data, credentials, endpoints, configuration, or provider
documents. Backup creation samples that inventory before and after the
database snapshot and publishes nothing when it changes. Recovery compares
the current inventory with the sealed witness before journal advancement or
provider effects and again after authentication closure but before removing
projects or restoring PostgreSQL. A mismatch is a normalized precondition
failure: it cannot stop or restart platform containers, alter quotas or
managed installations, restore the database, or create a replacement intent.
This rule applies to every registered local managed-service provider rather
than a fixed PostgreSQL/MySQL/Elasticsearch/RabbitMQ whitelist.

The current recovery contract closes authentication before a destructive
database restore and does not reopen it merely because PostgreSQL is healthy.
Backup creation obtains one purpose-only IAM repeatable-read lease and binds
the database dump to its exact TOTP-custody commitment and complete
authentication-state digest. Recovery preflights the exact protected intent
before journal advancement or provider effects, persists its source closure
and security snapshot outside the restored database, restores and migrates
while authentication remains closed, then reconciles and reopens only that
same snapshot. Missing, changed or uncertain evidence fails closed.

The installation journal carries a monotonic authentication-recovery epoch.
Only the exact successful terminal recovery transition may advance it;
ordinary journal writes, failed recovery, replay variants and response loss
cannot do so. Equal replay observes the original completion. This epoch is the
installation-owned non-rollback signal consumed by IAM access analysis after
a supported restore; it is not a substitute for the IAM closure, a caller
selector, a cross-profile compatibility permit or protection against a local
root rolling back every installation disk and key together.

`verify` rechecks journal seals, current bundle content, loaded image identity,
Compose project membership, service health, schema compatibility, IAM
authorization, Audit ingestion/deduplication, one no-secret application
probe, and a bounded credential-free HTML read of the public console through
the gateway. `status` is read-only. `support` emits only release IDs, component
health, normalized state, image/content digests, migration version, bounded
timestamps, and correlation IDs; it excludes secrets, tokens, configuration
values, database rows, native errors, arbitrary logs, and absolute paths.

## Incremental acceptance

### 当前主线本机 Docker 安装复核

后继 ELK 接入候选把运行契约推进到 `88/40/9+r41`：Elasticsearch 增加私有网络及
固定入口，旧直连端口 worker 无法据此承诺兼容管理。当前候选对 `r40 ↔ r41` 的
升级、回滚和恢复均在效果及 journal 变更前拒绝；保留数据的适配器迁移测试不能
替代签名包迁移验收。下列已验收 Logstash 签名包仍为 `r40`，保留原安装用于恢复。
Kibana 的依赖列、同账号外键、不可变绑定与竞争保护使 PaaS schema 推进到 9。
准确的五产品 `88/40/8+r40` 已安装清单可验签读取，但不能因此成为新安装目标或
获得升级、回滚、恢复许可。正式平台绑定与发布组合完成后，另按本 owner 的门禁
开放准确的受支持路径。

Redis 候选沿用 `88/40/9+r41`，新增固定 Redis 制品和受信 worker 输入；
没有新增权威数据库或 IAM Action。已经安装的 ELK `.3/.4` 仍按原六产品清单、
签名与准确拓扑摘要识别，不能把少一个制品的旧清单作为新候选。回退继续逐项
核对当前产品的纳管组件：目标缺少 Redis 时在运行效果前拒绝。清单、拓扑、
签名及每个组件的回退保护回归已通过。产品切片与独立 CI 归
[FEAT-007](FEAT-007-control-plane-console.md#redis-接入切片)。

固定 main 源码 `fd1eaa88879edb5d18879c2e55fb9175a190711d` 的
[生产运行验收任务](https://github.com/xiak/matrix/actions/runs/41583699116/job/125744139260)
完成原生 Linux 空缓存、断网安装的完整 Gate C，未使用 DinD。重启前阶段在
2988.73 秒内通过，包含真实 APISIX/IAM、七种产品、审计、备份、失败升级自动回滚、
正常升级、显式回滚与指定备份恢复。每次维护均确认 ELK/Redis 原运行身份、端点、
网络、挂载、保护文件及业务数据保留。引擎重启阶段在 247.03 秒内通过，确认自动就绪、
保留与精确清理、AccessKey 退役、MFA 新登录、租户恢复/撤权及最终 status/verify。

同一安装上的 Chromium 真实旅程在 200.83 秒内通过全部 27 项检查。ELK、Redis 均
完成服务与配额激活、实例创建、详情读取、终止及配额归还；Kibana 选择准确的
Elasticsearch 依赖。实际报告为 `PASSED`，页面与服务器错误均为零。十二张安装、
运行、终止截图已逐张查看；它们是该次运行证据，不改写早先本机手册截图的源码归属。
证据制品 `13210282456` 已下载并校验，SHA-256 为
`c702eeeadf365b1c47fc97de1bd9e1d8d2adeb9fc83c0cde45a338e73215b564`。

| 固定签名候选 | Manifest SHA-256 |
| --- | --- |
| `matrix-v0.3.0-fd1eaa88879e`，全新安装 A | `ce53a5f12228dff5117dadb8f0d56ab3124e7d5970ec931f5b030ee6545a1866` |
| `matrix-v0.3.1-fd1eaa88879e`，准确前驱为 A、仅用于验收 | `1d394160f5783742c936d4b6518b70d66b5372824629c84214bc693a63643ff1` |

通过后保留的 A/B 制品为 `13210222638`，未下载多 GB 归档到本机。
CI 完成 tar 逐项比较，实际证据中的归档 SHA-256 为
`575a867df7eb78f9ea70e9b5963b159eacc401b1d2bda918fbeed9148f58c503`。
归档包含准确的 A/B 与公开信任文件，排除签名私钥、SMTP 凭据与安装数据。
它使用受保护的 `matrix-release-20261103` 正式签名。全新安装 A 的交付制品
`13210432139` 为 2,859,673,627 字节，GitHub 记录的 SHA-256 为
`a03b7efcfdc1f884b31542f2c8afc63455fc4600fd55bdf50d2f555a3f3f2545`。
归档比对、全新目录解压比对、分片重组比对及逐项校验均已通过。
初次草稿准备任务在验签通过后未能查回刚创建的未发布草稿，原运行保持失败状态。
[PR #15](https://github.com/xiak/matrix/pull/15) 修复了草稿查找及恢复边界，
[受保护恢复运行 41599590448](https://github.com/xiak/matrix/actions/runs/41599590448)
在 main 的发布器源码 `63c1fcc82f6a66af20770db1c2db048f7cce7ec2` 上成功完成。
原生运行步骤在该恢复任务中按设计跳过；复用原制品，不重建、不重新签名，也不改写
原验收源码或运行身份。发布器变化未改变 `api/app/deploy/test` 与 Go 依赖。

[v0.3.0 正式发布](https://github.com/xiak/matrix/releases/tag/v0.3.0) 于
2026-11-03 08:02:24 UTC 公开，Release ID 为 `432360073`，标签准确指向上述
`fd1eaa888` 源码。八个附件的服务端大小/摘要检查通过，全部摘要与原验收清单一致；
下载后的清单、签名与正式公钥再次独立验签通过。两片合计 2,858,809,116 字节，
完整安装归档 SHA-256 为
`12f62a630a75cce4959ca6f9f2b2b4e1ecf9cac39d96d29522be3ef56196f695`。
实际下载的 `acceptance-evidence.zip` 包含 22 项公开证据，与已复核的生产证据逐项
相同，其中十二张为真实页面截图。未登录身份可读取正式 Release、源码标签并下载
正确的 `release.json`。安装领取流程由[运行手册](../runbooks/platform-installation.md#领取与核验安装包)
拥有；本发布仍仅接受全新安装，B 不作为第二个公开版本。

当前驱动保留审计查询的封闭失败分类，只输出四项固定动作的已观察布尔值。
认证、授权、响应契约与泄露失败立即停止，异步等待保持原 90 秒上限及严格短码扫描。
十二项回归及 Windows/Linux 驱动测试、vet 已通过；本次完整运行也通过。管理员在
明确的前台边界记录准确会话活动，不自动重新登录或修改过期策略；恢复前确认两份
旧会话均有效，再验证恢复后均被拒绝。

2026-11-03，从干净固定源码 `764cff427698377f70c24264be59a9fc5606d123`
组装的两个 Redis 私有候选完成本机宿主 Docker 生命周期，没有 DinD。
两个包各自的 23 个清单、签名和负载文件逐字节校验一致，并恢复清单要求的执行位。

| Redis 签名候选 | Manifest SHA-256 |
| --- | --- |
| `matrix-v0.3.0-redis.1-764cff427698`，构建 `redis-handbook-20261103-a` | `153f05abac9ace915510824babe7f9a988ea2c69b6261ddc40248a34da34a72b` |
| `matrix-v0.3.0-redis.2-764cff427698`，构建 `redis-handbook-20261103-b`，准确前驱为上述 `.1` | `4c19c6d0d8c83cb05d02023c0c5146762796cb5ce64db7b6b33f1d92f89254d9` |

`.1` 明确声明既有 `matrix-v0.3.0-elk.3-a162c1cc2559` 为前驱；新装调用被
`INSTALL_RELEASE_HAS_PREDECESSOR` 拒绝。因此本次使用保留的 ELK 安装升级，
不把这个升级包当作 Redis 全新安装包的验收证据。

| 本机 Redis 流程 | 已验证结果 |
| --- | --- |
| ELK `.3` → Redis `.1` | `cmd-a4e397102497e562e6c1387b2f988eaa`，READY；自动备份 `backup-c5b5563b9fada5e2ab33542071547683` |
| 两实例就绪后的独立备份 | `cmd-d49402fd8704837122f1408f6254aea2`；`backup-6c709516daab337398c0f2a9286a6998` |
| 回退到不含 Redis 的 ELK | `ROLLBACK_PRODUCT_INVENTORY_INCOMPATIBLE`；保留当前实例及读写能力 |
| Redis `.1` → `.2` | `cmd-11c67920547d68802ebd706c71c99d92`，READY；自动备份 `backup-48bd10918f550250c15516369829686b` |
| `.2` → `.1` 兼容回滚 | `cmd-82c76c0c3e264c10cec9e8fdd0a68b95`，READY |
| 按独立备份恢复 | `cmd-1894e3fe20082f045808c2be99024a54`，READY；恢复到所选 `.1` 备份 |
| 最终验证 | `cmd-d339a60979ac99f5cd8f48b24112f731`，READY |

升级、回滚、恢复全过程中，两实例的四个产品/入口容器身份、启动时间、网络与挂载
保持一致；八份凭据和固定配置文件逐字节不变。原端点和密码持续可用，业务键可读写，
备份后写入 Redis 的内容也保留。指定备份恢复移除了备份后新增的未使用配额，
恢复前 Matrix Session 返回 401，原账号密码可重新登录，真实浏览器仍能读取两实例。
平台状态恢复与业务数据保留分别验证，不把平台备份描述为 Redis 数据备份。

此证据尚未覆盖 Redis 全新安装的断网空缓存 Gate C、扩展产品失败升级注入或公开发布。

结束后恢复原 Logstash `.3` 安装，同一批十九个容器全部健康，验证
`cmd-9b40e8023570638e04b18a4a770d5745` 为 READY。原 MySQL 的 173 个数据文件
汇总校验值与此前基线一致，原先停止的 PostgreSQL 容器身份、启动/停止时间和零重启
计数未变。独立 Redis 候选保留并停止，测试产品已通过各自 API 完成精确清理。

2026-11-02，从干净源码 `c34eec1a1cd8472afbbb842a656e232cb2834838` 构建的
私有签名候选 `matrix-v0.3.0-elk.1-c34eec1a1cd8` 在独立根目录完成安装和 verify，
19 个平台容器健康，但真实控制台返回 502，故本候选不接受为用户可用安装。原因和
页面 CSP 修复由 [FEAT-007](FEAT-007-control-plane-console.md#kibana-依赖接入切片)拥有。
安装验收现增加经过公网关的首页检查：必须为 200、HTML、非空且有界，不跟随重定向，
不发送安装 verifier 凭据；网关错误使验证失败关闭。完整 localmachine race 通过。

修复后从干净固定源码 `a162c1cc25591139aaa9ec5f662488da7ad30084` 组装同为
`88/40/9+r41` 的签名候选；源码独立 CI 及产品/浏览器证据归
[FEAT-007](FEAT-007-control-plane-console.md#kibana-依赖接入切片)。

| 本机 ELK 签名候选 | Manifest SHA-256 |
| --- | --- |
| `matrix-v0.3.0-elk.3-a162c1cc2559`，构建 `elk-handbook-20261102-c` | `b8b01ff2cbd41d08d0a47de1e1353c0e92224e2e024bb247b83883ca7720a1ac` |
| `matrix-v0.3.0-elk.4-a162c1cc2559`，构建 `elk-handbook-20261102-d`，准确前驱为上述 `.3` | `e454c299773c0539c39ff329888e1af59bdb2d8af71dcf1976f1a69b70aff253` |

| ELK 本机流程 | 已验证结果 |
| --- | --- |
| 独立安装 `.3` 与首次验证 | `SUCCEEDED / READY`；安装 `cmd-badd986669241067cde2de9dc79b3889`，验证 `cmd-60074f939f7c600c7155da9e765460e2`；真实公共控制台可用 |
| 包含 E/L/K 的显式备份 | `backup-fcbfe2eb048c5ef218ecd844bf917681`；`cmd-db80078c77925630c6b72038c2b780ed` |
| `.3 → .4` 升级 | `SUCCEEDED / READY`；`cmd-5c8ea009b8603ce9153fb3f7755e0b75`；自动备份 `backup-9d388f6f990f8d039da06245becd3da2` |
| `.4 → .3` 回滚 | `SUCCEEDED / READY`；`cmd-7c2b24b333d0bc2007a62c5602621369` |
| 恢复上述 `.3` 显式备份 | `SUCCEEDED / READY`；`cmd-4c77a098237a0e927791cb528ddce204`；备份后新增的未使用配额撤回，原三份配额保留，旧会话返回 401 |
| 产品精确清理后最终验证 | `SUCCEEDED / READY`；`cmd-69c3272f4b3a93e05e0c180da63b3250` |

该测试使用宿主机 Docker，没有 DinD，两个候选各自的 22 个清单/签名/负载文件
均核对身份。升级、回滚和恢复保持同一组产品运行对象、数据与凭据；产品详细结果
只由 FEAT-007 记录。恢复撤回平台配额变化，不回退托管产品业务事件。
原 Logstash 控制平面在维护窗口停止并保留，结束后恢复同一组 19 个原容器并验证
`READY`，关联 `cmd-04f3ee43a878670cbf2308cf207fa13d`；原停止 PostgreSQL 的身份、
状态、启动/停止时间及重启计数保持。ELK 测试安装与失败候选均保留且停止。
此同宿主机、已有镜像缓存的私有候选验收不等于完整断网空缓存 Gate C；
跨 Profile 升降级及恢复仍拒绝，公开发布与扩展产品的失败升级故障注入未验收。

2026-10-29，按用户手册从干净提交
`bafc3491f441281b24b2e0059d9e3bc5815dd0f5` 构建私有签名候选
`matrix-v0.3.0-handbook.2-bafc3491f441`，构建标识
`handbook-fixed-bafc3491f`，authority profile 为 `88/40/8+r40`。
后继修复来自干净提交 `63e5a02d69f7b09495a4f922bbfef5fb033307a7`，
签名候选 `matrix-v0.3.0-handbook.3-63e5a02d69f7`，构建标识
`handbook-recovery-63e5a02d6`，保持同一 authority profile，以 `.2` 为直接前驱。
2026-10-30 的后继候选来自干净提交 `cb08643262d93fd312e6f4abebcbc956c074bd05`，
发布标识 `matrix-v0.3.0-handbook.4-cb08643262d9`，构建标识
`handbook-mysql-iam-cb0864326`，同一 authority profile，以 `.3` 为直接前驱。
它们是本地测试候选，不是正式接受的发布或完整 Gate C。

2026-11-02，MySQL 隔离候选来自干净提交
`6b37737a7ffdf774072ce6a27e40bff5268f7156`，发布标识
`matrix-v0.3.0-handbook.5-6b37737a7ffd`，构建标识
`tenant-isolation-network-fixed`，同一 authority profile，以 `.4` 为直接前驱。
本次核对接受该私有候选的本机升级与验证，不接受完整 Gate C 或新 MySQL 拓扑的
旧版 worker 回退；托管实例的迁移及隔离证据归
[FEAT-007](FEAT-007-control-plane-console.md#docker-mysql-租户隔离)。

2026-11-02，Logstash 私有签名候选来自干净提交
`bd74051e19a58f97f1fe89bcdd9c592d36ee3b9e`，发布标识
`matrix-v0.3.0-logstash.1-bd74051e19a5`，以 `.5` 为直接前驱。原地升级和
随后验证返回 `SUCCEEDED / READY`，分别关联 `cmd-7903c4b1760aef172732bb85b01dc18e`
与 `cmd-5e863e1933391bb7395efb1a04c53af2`。已停止的原 PostgreSQL 实例状态和
MySQL 数据保持；新 Logstash 的真实页面创建、认证写入与重启保留见 FEAT-007。
显式退回不含 Logstash 的前驱被 `ROLLBACK_PRODUCT_INVENTORY_INCOMPATIBLE`
拒绝，现有实例继续接受原凭据并保留事件。包含该实例的平台备份
`backup-6c05f13d42e58322ca9fd12b37291777` 创建成功；未把备份成功计作恢复成功。
随后从固定提交 `ed056b7bfac8e980e62b40937788c53e9760c554` 构建 `.2`，发布标识
`matrix-v0.3.0-logstash.2-ed056b7bfac8`，构建标识 `logstash-verified-20261102`。
从 `.1` 升级返回 `SUCCEEDED / READY`，关联 `cmd-8c25e89d5fb172d6810d87c987b31baf`，
自动备份 `backup-f817428e1e41b5656d8faa48ab9de0ef`。真实页面验证及实例清理归
FEAT-007。

最终功能源码固定为 `67a8dee905b060d24ec510609bcb0fac865f4e7a`，签名候选
`matrix-v0.3.0-logstash.3-67a8dee905b0`，构建标识 `logstash-handbook-20261102`，
仍为 `88/40/8+r40`，以 `.2` 为直接前驱。该源码的
[完整 Verification](https://github.com/xiak/matrix/actions/runs/41420489245) 全部 19 项
通过；独立接入报告及真实产品读写、页面和清理证据归 FEAT-007。

| Logstash 本机签名候选流程 | 已验证结果 |
| --- | --- |
| `.2 → .3` 升级 | `SUCCEEDED / READY`；`cmd-e7124368105484eab809745e43f7c076`；自动备份 `backup-d56823d714a6fec10b0fbe4c14941b45` |
| `.3 → .2` 兼容回滚 | `SUCCEEDED / READY`；`cmd-a60772a1cdd1c7ed92288901153f6b9f`；升级后写入的产品数据保留 |
| 再次升级至 `.3` | `SUCCEEDED / READY`；`cmd-aa0646a62c3a394e04ccf2a9f14bc4ac` |
| 显式备份 | `backup-f5cdcaef48221d12f509879d0a838739`；`cmd-cac460aa772a966ba998d338b148f4b7`；2026-11-02 09:50:37 UTC |
| 恢复上述备份 | `SUCCEEDED / READY`；`cmd-f78ae3106c8127c80cf809423bd06986`；备份后的未使用标准型配额撤回，原两项开发型配额保持 |
| 恢复后验证与状态 | `SUCCEEDED / READY`；`cmd-2efcee5891a702654b337e425e53729a`；19 项平台服务健康，旧会话下次读取被拒绝，当前凭据重新登录成功 |

该闭环接受同宿主机私有候选的功能行为。托管 Logstash 容器、端点、凭据和业务
事件保持，包含平台备份之后写入的事件；没有将业务目录恢复到平台备份时刻。
原 PostgreSQL 停止实例的身份、停止状态和启动/停止时间保持，原 MySQL 173 个数据
文件的内容摘要保持。扩展产品升级失败的
自动故障注入尚未执行，不能以正常回滚/恢复成功替代。完整 Gate C 的边界保持下述
限制，不能将本片改写为公开发布或断网空镜像安装验收。

环境为 Windows 上的 Docker Desktop 4.83.0 / Engine 29.6.2，Linux/amd64、
containerd 镜像存储。普通 Linux 工具容器中的 Docker CLI 27.5.1 / Compose 2.33.0
连接主机 socket；其 Engine ID 与 Windows 客户端相同，容器中没有 `dockerd`，
平台直接运行在该引擎上，没有使用 DinD。安装文件位于任务独立的 Linux 命名卷，
工具与主机看到同一绝对路径。Docker Desktop 主机网络启用，回环端口实际可达。
原有镜像未清空、外网未封禁，因此不接受空镜像断网场景。

| 本机流程 | 实际结果 |
| --- | --- |
| 全新安装 | `INSTALL SUCCEEDED / READY`；19 项平台服务健康；关联 `cmd-02b2bae8c07d5c6fdbaa928993d254ed` |
| 运行验证 | `VERIFY SUCCEEDED / READY`，含实际应用探测；关联 `cmd-bf4af69f30e1e76d599ae9cced89c64c` |
| 首次使用与日常操作 | 平台管理员、团队 Root、普通 User 及重置后改密通过；真实托管 PostgreSQL 安装与协议读写通过，页面证据归 IAM / 控制台 owner |
| 支持导出 | 安装内 `support/handbook-support.json` 成功生成；关联 `cmd-da6e85027d09e00da18d9c8b4b84f9aa` |
| 容器重启 | 仅重启本安装 19 项平台服务和 1 个托管数据库；服务健康、成员重新登录和原数据库记录读取通过；复验关联 `cmd-e3eec870da83ebff7d8b2f3e73317f0a`，不外推为主机重启 |
| 原地升级 | `.2` → `.3` 返回 `UPGRADE SUCCEEDED / READY`，包含自动备份；关联 `cmd-7c3c6ee66f556e63efa4b3b7c89bca13` |
| 显式备份 | `.3` 返回 `BACKUP SUCCEEDED / READY`，编号 `backup-618e4b554c28a544656ed9e4a967fe0e`；关联 `cmd-ea3ff28c97b24ea9c31c83c480c24b5a` |
| 平台恢复 | `RECOVER SUCCEEDED / READY`，使用上述备份；关联 `cmd-0916d305cb0b448fad54a1bc8886519b` |
| 恢复后复验与诊断 | `VERIFY SUCCEEDED / READY`，关联 `cmd-d9f17abe49743bbb445b9a8908ed60ff`；`support/handbook-final.json` 导出成功，关联 `cmd-2dd7f86f1f0c83317d6460382e3060df` |
| MySQL 隔离候选升级 | `.4` → `.5` 返回 `UPGRADE SUCCEEDED / READY`，关联 `cmd-bee85f80b5cc3220a55307c4acc78bfb`，自动备份 `backup-ebca11f0ee01207d7e229653722b3201` |
| 隔离候选复验 | `VERIFY SUCCEEDED / READY`，关联 `cmd-b0490fed7be97300695bc8319e267d69`；随后 `status` 确认当前 `.5` 与直接前驱 `.4` |

2026-10-30，Docker Desktop VM 重新启动后，`vm.max_map_count` 回到 262144，
worker 报 `PAAS_WORKER_READINESS_MANAGED_SERVICE`，平台未就绪。实际逐项探测
定位为 Elasticsearch provider 的共享主机前置检查；即使安装 MySQL 也会执行。
按[主机参数流程](../runbooks/platform-installation.md#检查托管服务的主机参数)
设置为 1048576，重启原 worker 后平台 `status` 返回 `READY`，随后 MySQL 安装及
独立协议读写通过。该设置没有被持久化，不能外推为下一次 VM 重启自动恢复。

`.3` → `.4` 升级先被 `RELEASE_BUNDLE_INVALID` 拒绝：Windows 复制使非执行
文件也带执行位；按已签名清单恢复全部文件的执行位后通过完整包验证。实际升级
随后在 `STARTING` 返回 `EFFECT_OUTCOME_UNKNOWN`：本地 Mailpit 测试容器占用
旧安装的 mail-egress 网络，旧平台容器已移除而网络回收未完成。核对标签、准确
对象及空网络，解除该测试容器连接并清理已无端点的旧网络后，以相同包、输入和
原命令继续，返回 `UPGRADE SUCCEEDED / READY`，原关联
`cmd-d1df2ce50eb1ae99940252bd66db222e`、自动备份
`backup-b66715f0251ebeb2d53b1cf63b03a8e0` 保持。没有重装、恢复旧数据库、删除
业务容器或修改 journal。测试邮箱随后接入新网络用于本地通知演练；这项占用在
后续替换平台网络前仍须由测试维护者解除，不能外推为外部 SMTP 的正式交付拓扑。
升级后 `VERIFY SUCCEEDED / READY`，关联 `cmd-23ae2affb17512ef3073a4dcf31b8f15`；
真实 Role 实例读取和 MySQL 协议读写通过，截图及流程由控制台与 IAM owner 维护。

原主线 `e1145c2c25f5a22ae8002ca8e1ffb8f1ed9d1264` 的 worker 把签名命名引用
传入只接受纯 digest 的托管服务消费者，导致 `START_VERIFICATION_FAILED`。
当前拓扑传递签名清单的精确 config/manifest 身份，worker 只读核对本机镜像 ID 与
Linux/amd64 后选择不可变身份；不使用可变标签、不拉取镜像，不放宽托管服务清理边界。
相应回归、全量 Go 测试/vet、相关 race 测试和完整前端检查通过。

本轮备份又定位到三项专用 IAM 工具仍直接使用 config ID：本机仅存在清单的
manifest 身份，故备份托管进程未启动。修复将备份、认证恢复和本地凭据恢复统一接入
现有的已安装签名镜像核对，再用返回的精确身份启动。两类镜像存储的 Linux
备份/恢复回归在旧代码中复现 containerd 失败；修复后的 localmachine Linux 测试通过。
新增缺失、重复、漂移镜像的拒绝用例及两类存储的本地凭据恢复用例通过；
安装域与架构测试、安装域 vet 通过。真实升级中的自动备份与独立备份均已成功。

恢复的负向演练证明身份核对边界：备份后只修改成员显示名称，用户版本从 4 推进到 5，
原备份恢复在预检返回 `OWNERSHIP_CONFLICT`；安装日志仍停留于成功备份，19 项服务健康。
通过页面改回名称后重新备份，两份备份的托管资源清单相同、认证状态摘要不同。
用户版本属于认证投影，不能把改回文字视为恢复了旧身份版本；runbook 已明确该限制。
正向演练因此使用未消费的配额作为平台数据回退标记，保持 IAM 状态和托管资源清单不变。
`.3` 的备份完成后，从页面激活 `postgresql-18 / pg-medium` 的 1 个未使用配额，
确认 201 及页面两项配额；恢复成功后，Root 原会话 touch 返回 401，用当前密码重新登录，
页面只剩备份时的 `pg-small` 配额。托管 PostgreSQL 实例保持，独立客户端仍读取到
备份前后写入的三行测试数据，包括本次备份之后的 `after-verified-backup`。
普通成员的原会话同样失效，使用当前密码重新登录后仍能读取原 `RUNNING` 实例。
这接受同机、同身份状态与相同托管清单的受保护平台恢复；不接受任意旧身份状态、
业务数据回退、磁盘丢失或异机迁移。

失败现场也确认了 runbook 的诊断边界：支持输出必须在本安装 `support/` 直属目录，
否则 `SUPPORT_OUTPUT_INVALID`；首次安装回滚后 `status` 为
`PLATFORM_NOT_INSTALLED`，此时 `support` 无法生成报告。
测试用外部收件容器若附着安装网络，会阻止整网回收；恢复演练前须断开该测试附件，
不能将其作为产品启动缺陷，也不能删除其他工作负载来绕过。

### Current IAM policy-completion lifecycle candidate

The fixed production source `8abbea36da422fdb758233b68221ad8139b00904`
assembled signed A=`matrix-v0.1.0-iam-r13.1-8abbea36da42` and immediate
B=`matrix-v0.1.0-iam-r13.2-8abbea36da42`. Both carry the identical IAM schema
66, Audit schema 35, PaaS schema 3 and `contractRevision=13`; the IAM
authorization Profile revision is 14. This candidate includes the immutable
policy-attachment completion/read contract used to resolve an uncertain write
response without repeating a different mutation.

The release builder now distinguishes two image identities that Docker exposes
for different purposes. A base dependency is admitted only when inspection
contains the exact expected repository manifest digest, and every generated
Dockerfile uses the digest-qualified reference. The bundle archive and release
manifest continue to authenticate the actual portable config image ID returned
by save/load. A local `.Id` can no longer be compared with a registry manifest
digest, a mutable tag cannot substitute for the pinned reference, and the
PostgreSQL archive records its inspected config identity rather than a constant
named after the registry digest. Missing, malformed, foreign-repository or
wrong-digest metadata fails before build effects. Focused race/vet,
architecture and an opt-in real Docker 27.5.1 inspection gate passed before
the signed releases were assembled.

A fresh task-owned Docker 27.5.1 classic-image-store engine began with zero
inner images, containers and volumes. Its outer network mode was `none`; the
outer container had no default route, was limited to 2 CPUs, 4 GiB and 768
PIDs, and no host, shared engine or remote service was restarted. The private
SMTP input was created with the production codec and was not included in either
bundle. Its task-only Postfix 3.10.13 fixture first passed certificate-name
verification, authenticated STARTTLS/SASL submission, real Maildir receipt,
bad-credential rejection and external-relay rejection. The fixture archive is
exactly
`sha256:61d6532dfba0e1ab7f8ef6a1122f41696f1a93f4e3258bad179af3b1e84ff924`
and its classic portable config image identity is
`sha256:ddaa1e5a8ebc3363614646a452761593a7418c22a795ebd21a3bc82332867eb9`.
It proves only this isolated local SMTP/Maildir path, not Internet delivery or
recipient reading.

The effectful `TestOfflinePhase1Lifecycle` gate passed in 609.38 seconds. It
installed A from the empty namespace, verified status/readiness and restricted
database identities, exercised IAM through APISIX, retained two accounts and
their primary/member revocation state, verified the notification contact,
bound TOTP and completed a fresh MFA login with a real security notice, applied
an explicit access-analyzer disposition, created two application generations,
verified tenant and installation Audit chains, created a protected backup,
proved failed-candidate automatic rollback, upgraded to B, explicitly rolled
back to A, restored the selected backup with session reissuance, rolled back
and stopped the application with capacity release, and produced bounded
zero-secret support evidence.

After that gate, the operator-private SMTP input was removed from the runtime
state. Only the exact task-owned outer engine was stopped and started; its
identity, persistent Docker volume, installation state volume, `network=none`
boundary and Docker 27.5.1 daemon were rechecked. The read-only after-restart
gate then passed in 68.40 seconds: a fresh MFA login succeeded, both accounts'
primary/recovery/revocation state remained exact, status/verify succeeded and
the complete offline lifecycle marker was present. This is local signed-runtime
evidence for the exact source and profile. The independent CI for that source
must still complete successfully before this candidate is recorded as the
accepted current combination; it does not admit another profile, Docker image
store, arbitrary N-1 binary or cross-profile recovery.

The Linux-created delivery archives were then re-extracted in the same
network-disabled engine and compared by complete path set, per-file SHA-256 and
Unix mode; directories are `0700`, `bin/mx` is `0700`, every other payload is
`0600`, and no link is present. The copies streamed back to the workspace have
the same engine-side hashes:

- A `matrix-v0.1.0-iam-r13.1-8abbea36da42-linux-amd64.tar.gz`:
  `e186ad906cf087ff7f109916221f82bb530f1d65d81384fc03ba7fd71734662b`;
- B `matrix-v0.1.0-iam-r13.2-8abbea36da42-linux-amd64.tar.gz`:
  `f7de52d6d9ea93996f7bbe10ff3ccfb4ad9c9ecf40a412da2df84800920afca9`;
- public `release-trust.json`:
  `af23e4b4ecf998169e28d5c4b43a58d4127fc68aa5f4068b80a3162ae8b44a6a`.

The archives contain only the signed release directory. The public trust file
is separate; the signing key, SMTP configuration, fixture private material and
installation state are absent.

### Current IAM authentication-recovery lifecycle candidate

The source candidate uses IAM schema 64, Audit schema 34, PaaS schema 3 and
`contractRevision=11`. Revision 11 identifies the exact backup wire v3,
purpose-only backup-custody and authentication-recovery entry points,
protected closure/security-snapshot files, complete recovery intent and
monotonic installation epoch. It does not admit an earlier backup wire,
another authority tuple or another revision for recovery. Historical v1/v2
backup metadata remains bounded and decodable for diagnosis, but current
recovery rejects it before destructive effects.

The exact product source `ddac6992c60ea267e8b2992b05de4487c14314f5`
assembled signed A=`matrix-v0.1.0-iam-r11.1-ddac6992c60e` and immediate
B=`matrix-v0.1.0-iam-r11.2-ddac6992c60e`, both with the identical
`64/34/3+r11` profile and topology digest. A task-owned, network-none Docker
27.5.1 engine limited to 2 CPUs, 4 GiB and 768 PIDs completed the 553.71-second
pre-restart lifecycle: fresh A installation, actual restricted PostgreSQL
roles, IAM and tenant paths through APISIX, TOTP and real SMTP/Maildir receipt,
access analysis, two application generations, Audit chain verification,
protected backup, failed-candidate automatic rollback, B upgrade, explicit
platform rollback and selected-backup recovery. Recovery restored the
backup-owned application, IAM, Audit and security state; removed post-backup
state; advanced the installation recovery epoch; and required fresh password
or TOTP authentication because every pre-recovery USER/Role Session was
revoked. Normal same-profile upgrade and data-preserving rollback continued to
retain valid sessions. The gate did not infer either behavior from service
health or database timestamps.

Only that task-owned nested engine was stopped and started. Its persistent
Docker, installation and runtime volumes then completed the 68.84-second
post-restart gate, including fresh MFA login, retained tenant primary recovery
and revocation state, status/verify/support and the complete offline lifecycle.
No shared engine, remote host or another Phase resource was restarted. The
SMTP fixture was a task-only archive with SHA-256
`e90419f560f9b484dd5125961e097b54ec98adb48e8660a5f7c5fd516e88abb6`
and portable image ID
`sha256:2976d5e49e940f05f720969403d1cf6531892b4816c0be4ccca403b554f50732`;
it proves the configured local delivery path, not an external provider SLA or
recipient reading the message.

This is accepted signed-runtime evidence for the exact production source and
test contract. The assertion and runtime-gate correction is fixed at
`ed2835db362de0a4a1ef3ca9145ee56801ae2436`; its
[Verification 37144670484](https://github.com/xiak/matrix/actions/runs/37144670484)
completed successfully with all 15 jobs, including both recovery-storage and
recovery-window lanes, the complete authority-runtime lane and the final
authority-process summary. Revision 11 is therefore accepted for this exact
IAM authentication-recovery lifecycle slice. It does not admit revision 10,
another authority profile, an earlier backup wire, arbitrary host-level
snapshot rollback, or imply acceptance of the entire IAM release and LIVE UI.

The first assertion-only follow-up `08600d4faecf4244c3c6fcfe183e32dc3eca4fad`
did not pass [Verification 37139124479](https://github.com/xiak/matrix/actions/runs/37139124479):
the Ubuntu installation unit gate still modelled the pre-v3 backup fake and
therefore omitted the real purpose-only custody/recovery subprocess contract.
That failure does not invalidate the signed-runtime execution above, but it
does prevent accepting the follow-up commit. The current correction keeps the
production contract unchanged, makes the existing Linux local-machine owner
verify the exact isolated container arguments, private mounts, canonical
lease/release frame, closure/snapshot consumption and one-shot recovery
receipt, and proves an equal backup replay neither streams PostgreSQL nor
acquires custody a second time. The focused Linux Go 1.26.5 container gate
(`network=none`, 2 CPUs, 2 GiB, 256 PIDs) passed installation/release vet and
race; the full Windows-host repository vet and race suites also passed. The
same correction is contained in the independently successful `ed2835db`
verification above; the failed `08600d4f` run remains a failed historical
attempt and is not backfilled.

### Signed IAM security-report precursor

The fixed security-report candidate used IAM schema 61, Audit schema 31, PaaS
schema 3, and `contractRevision=6`. Revision 6 identifies the
exact AccountSecurityReport API, storage, Audit action and installed consumer
shape at that fixed source; it is not a caller option or an
ordering claim over another branch's profile. A bundle with any different
authority tuple or revision remains incompatible and must be rejected before
journal advancement, service changes, backup creation or another provider
effect.

The existing `phase1e2e` owner requires Release A to generate, read and
download one unexpired AccountSecurityReport and to observe both its created
and download-started Audit facts before the protected backup. An exact receipt
replay, immutable JSON document and byte-identical CSV must survive the
same-profile Release B upgrade and data-preserving rollback. A second report
created on B must also survive rollback, while selected-backup recovery must
restore the first report and its receipt/Audit history and remove the
post-backup report.

The fixed source `67a2a19cf42f76cff7c24abddc830dd7bc093039` produced signed
Release A `matrix-v0.1.0-iam-report.5-67a2a19cf42f` and its immediate Release B
`matrix-v0.1.0-iam-report.6-67a2a19cf42f`, both with the exact `61/31/3`
revision 6 profile. The isolated, network-none Linux runtime passed install,
status/verify, the IAM user path through APISIX, tenant primary/member
revocation, two application generations, Audit query/chain integrity,
protected backup, failed-candidate automatic rollback, B upgrade, explicit
platform rollback, selected-backup recovery, support redaction and the
required task-owned engine restart. The post-restart status/verify and complete
offline lifecycle gate passed in 89.43 seconds. This is accepted local signed
runtime evidence; the candidate remains unaccepted as a release combination
until the exact source's independent Verification run completes successfully.

The earlier IAM 60 to 61 retained-data SQL gate proves only the rolling
development predecessor and does not authorize a signed `4/3/1` revision 4
installation to upgrade to this profile. No cross-profile upgrade, rollback or
backup recovery is admitted.

### Current IAM security-mail topology candidate

The current source profile is IAM schema 61, Audit schema 31, PaaS schema 3,
and `contractRevision=7`. Revision 7 owns the signed runtime topology and
credential ABI that add the purpose-only IAM notification dispatcher, its
independent database login, the installation-bound email-verification keyring
and SMTP channel, and a separate non-internal `mail-egress` network. Only the
notification dispatcher joins that network or receives the SMTP channel;
IAM API receives the email-verification keyring but not the channel, and no
Audit, PaaS, UI, verifier or ordinary worker receives either capability.

Install and upgrade take one operator-private canonical security-mail file.
The lifecycle journal stores only its digest. Installation derives the stored
channel scope from the sealed installation ID and canonical IAM bootstrap
digest, creates the keyring once, writes the keyring, channel and notification
database DSN as protected files, and rejects a changed digest, installation
scope or bootstrap scope. Equal replay preserves the exact stored bytes.
The signed IAM image remains a `scratch` runtime; its fixed multi-stage recipe
copies only the system CA bundle from the pinned Alpine base so a channel may
validate public roots without adding a shell or package manager to the runtime.
An explicitly configured private CA remains bound inside the protected channel.

Revision 6 is not an upgrade, rollback or recovery predecessor for revision 7.
The existing complete-profile admission rejects both directions before journal
advancement or lifecycle effects, and a revision-6 topology digest is not a
revision-7 release. Focused contract, lifecycle, journal, local-machine,
topology and release-build tests pass, including configuration substitution and
cross-installation attacks.

The exact signed product source `823a665e8d24b21c180134ab7893dc189d55599d`
assembled fresh revision-7 A/B releases and passed the full lifecycle in a new
network-none Docker 27.5.1 classic-image-store engine limited to 2 CPUs, 4 GiB
memory and 768 PIDs. The final 362.63-second gate proved real restricted PostgreSQL
process identities, install/status/verify, the APISIX IAM path, tenant primary
and member revocation, a purpose-only notification dispatcher, and the real
security-mail flow: start contact verification, authenticated STARTTLS/SASL
submission to a task-owned Postfix fixture, Maildir-only retrieval of the
eight-digit code, HTTP confirmation, and a second security notice that did not
contain the code or other protected values. It then passed two application
generations, Audit query/chain integrity, protected backup, failed-candidate
automatic rollback, B upgrade, explicit platform rollback, selected-backup
recovery, workload rollback/stop/capacity release and bounded support scans.
The verified notification contact's exact account, user, address, state,
resource version and verification time were re-read after the failed upgrade
rollback, B upgrade, explicit rollback and selected-backup recovery; the
private retained-state fixture was not written until that contact had been
verified. Missing or malformed retained contact state fails closed.
The fixture container and image were removed by the gate. Restarting only that
task-owned outer engine followed by the read-only retained-state/status/verify/
support gate re-read the same contact and passed in 16.88 seconds.

The current `phase1e2e` candidate reused those exact authenticated A/B bits and
extended the same owner with a real MFA consumer rather than changing the
release profile. A normal User verified its own notification address, bound a
TOTP factor from one-time provisioning, observed the old Session rejected,
waited for a fresh 30-second step, completed password plus TOTP login, and
received a separate `AUTHENTICATOR_BOUND` message through the restricted
dispatcher and Postfix/Maildir fixture. The 350.46-second lifecycle retained
the exact User, contact, factor state and MFA Session across failed-upgrade
rollback, B upgrade, explicit rollback and selected-backup recovery. After
restarting only the exact task-owned outer engine, a new password plus fresh
TOTP login and logout passed together with the retained-state/status/verify/
support checks in 16.53 seconds. Test-only seed and Session material remained
in a mode-0600 fixture outside both the signed bundle and installation backup,
were included in the support leakage deny-list, and were not printed. This is
local candidate evidence until its exact source passes independent CI; it does
not admit a new release profile, cross-profile transition or production SMTP
provider.

The fixture archive was authenticated as
`sha256:68960426f3d59e6a8732485cd13521b6618bc81b1abf46a6a057e1e4b6b29612`
and loaded to the classic Docker image identity
`sha256:c4a3d9c41ba180cb8748865badc712c909ffb6f4e2b09a4efde7c6aed76bd028`.
An earlier run correctly exposed a missing SASL runtime module in the fixture;
another exposed that successful `postfix status` writes to stderr and therefore
must be silenced inside the fixture rather than weakening the gate's global
no-stderr rule. Neither failure is counted as a pass.

For this historical revision-7 consumer, Docker 29.6.2 with the containerd image store exposes the loaded OCI manifest
identity rather than the classic portable config identity authenticated by the
current signed release contract. The same bundles therefore fail closed at
image verification. This is an explicit unsupported runtime/store combination,
not a reason to loosen image identity or claim Docker 29 support. Independent
CI for the final evidence commit is still required before this revision-7
combination can be accepted. This historical restriction is not a conclusion
about later image-reference handling; the current candidate's actual runtime
result is recorded in the [local installation check](#当前主线本机-docker-安装复核).

### Historical multi-tenant authority-profile evidence

The earlier isolated IAM branch replaced the single migration number for new releases
with the signed manifest v2 database profile. Its code-owned composition is
IAM schema 3, Audit schema 2, PaaS schema 1, and `contractRevision=3`. This
revision adds credential-generation-bound sessions and the current-session
password-change policy to the tenant lifecycle/original-primary recovery and
exact seven-column IAM claim contract. It is not a request/configuration
selector. Real service readiness and the owning function/dispatcher gates must
prove the composition, rather than comparing three version numbers alone.
The revision-3 populated signed lifecycle passes from fixed implementation
`5721b7b1a985f25c9730ddb9229a51f7f6c3b63a`; earlier revision-2 evidence is not
used to accept the new session behavior. The same code passes full-repository
race/vet and native Linux backup/recovery boundary gates. The actual published
installer rejects the new format, and both directions between the previous
`2/2/1` revision 2 and current profile fail before journal or provider effects.

Upgrade and data-preserving rollback require exact equality of the complete
profile before journal advancement or provider effects. A larger number is
not compatibility: neither the previous `2/2/1` revision 2 nor a Phase 3
composition with PaaS schema 2 is compatible with this branch's `3/2/1`
revision 3. Building an old IAM executable and retaining its database during
a SQL migration proves that migration's failure-closed behavior, not a
supported cross-profile release upgrade or data-preserving rollback. Backup and
recovery bind their selected snapshot to its authenticated release's complete
profile. Recovery also requires current and target profiles to be identical,
in both the command boundary and each adapter phase before journal advancement,
service changes or data restoration. No force/override bypass is provided;
support reports the same non-secret profile.

The published v1 manifest and backup canonical bytes and signatures/seals stay
readable. This does not certify that an old executable can run new schemas,
that an old topology remains executable, or that a cross-profile upgrade is
supported. The existing gates prove published-format preservation and unsafe
transition rejection, followed by real signed A/B releases with this same
complete profile, retained tenant/credential/resource/Audit state,
data-preserving rollback and selected-backup recovery. These gates remain
separate from the accepted foundation evidence below and from FEAT-008's host
work.

The historical profile contract gates passed on 2026-08-28: unit/race and
architecture checks, native Linux backup/seal and every recovery-phase
refusal, and the `c88a84f` prototype installer rejecting the then-new signed
format before effects. Matrix remains pre-v1, so active CI no longer rebuilds
that superseded executable. The supported development window is the current
complete profile plus the one fixed direct predecessor named by the current
acceptance owner; Git history retains older evidence without expanding the
test matrix. Command and adapter boundaries still reject a different
current/target profile before changing the journal, services, credentials,
backup or data. FEAT-006 owns old IAM binary retained-data migrations and
independent restricted-login process gates; they are not cross-profile release
compatibility evidence. Historical implementation
`5721b7b1a985f25c9730ddb9229a51f7f6c3b63a` passed all three
[independent Verification jobs](https://github.com/xiak/matrix/actions/runs/33138242923).

The populated gate uses the existing `phase1e2e` owner. Before backup it opens
two tenants through IAM, changes each original primary's and same-named
child's initial password, and creates same-ID applications/configurations and
independent quota with their original child actor/Operation/Audit identities.
One child loses its role and session; the other is disabled, its tenant is
paused, and only that tenant's original primary credential is recovered.
Failed upgrade, successful A/B upgrade, rollback, selected-backup recovery and
engine restart must preserve those states, values and pre-backup Audit hashes.
A resource written after upgrade must survive rollback but disappear on
restoring the earlier snapshot. Only explicit tenant/member resume may restore
access; the recovered original primary must replace its password, old sessions
must remain invalid and platform permissions must remain absent. Each installed
stage must match its signed profile in real readiness/verification and support
evidence.

The revision-3 gate also carries a valid session explicitly retained by an
ordinary password change across signed upgrade, rollback, selected-backup
recovery and process restart. Other initial-password sessions remain denied
after forced replacement, including when false was submitted. Tenant pause
must revoke even an otherwise retained valid session. These sessions are
generated through the actual installed IAM HTTP API, not inserted fixtures.

These populated gates pass on 2026-08-28 using signed Release A
`matrix-v0.1.0-5721b7b1a985` and Release B `matrix-v0.2.0-5721b7b1a985`, both
assembled from fixed implementation `5721b7b1a985f25c9730ddb9229a51f7f6c3b63a`
with the exact `3/2/1` revision 3 profile. A new task-owned local Linux Docker
27.5.1 engine, limited to two CPUs, 4 GiB and 768 PIDs with external networking
disabled, starts with no inner images, containers or volumes. The
315.69-second real gate installs PostgreSQL 18 and all nine platform services,
completes the populated
tenant baseline and both tenant/installation Audit delivery, verifies two real
application generations, failed-candidate rollback, successful B upgrade,
data-preserving rollback, selected-backup recovery, application rollback/stop,
capacity release and bounded support evidence. The post-upgrade tenant resource
and Operation survive rollback and are absent after restoring the earlier
snapshot. No revoked role/session or disabled user/tenant is revived.

After restarting only this owned local engine and observing its services
return to READY, the second gate passes in 14.55 seconds. No remote machine,
host Docker daemon or shared service is restarted. The explicitly retained
valid session remains usable; revoked and old temporary sessions remain
denied. The original primary recovery is still bound to its original tenant
and USER; explicit tenant resume and required password replacement restore
tenant administration without platform permission. The child remains disabled
until explicitly enabled, retains its changed password, and cannot reuse its
old session. Tenant and platform Audit hashes/chains, configuration values,
quota and original resource/Operation ownership survive. Actual installed
readiness and repeated migration/function verification match the signed
profile, including the seven-column IAM claim and generation-bound password
function; support reports the same profile without credentials or
configuration values. Engine availability alone is not platform readiness.

The releases have distinct release/image identities but share fixed production
source. This proves the complete same-profile lifecycle, not a cross-profile
or historical-binary N-1 runtime transition. Those unsupported transitions
continue to fail closed. Browser acceptance of the installed release remains
owned by FEAT-007. The gate's negative HTTP client also checks the proper
`application/problem+json` contract, so expected authentication and access
denials are not mistaken for malformed success responses.

The real browser subsequently consumes this installed revision-3 release,
not a development server. FEAT-007 owns that journey and its preserved
database observations. Its task-owned loopback network is attached only after
the network-disabled lifecycle and restart gates; browser connectivity is not
presented as part of their offline-network proof.

### Current IAM83 product-authorization release gate

On 2026-10-11, fixed production source
`c27888fdd6f465e51fd7963e8d6ec153c21ef23f` assembled signed Release A
`matrix-v0.1.0-iam.r31.3-c27888fdd6f4` and its immediate same-source
successor B `matrix-v0.1.0-iam.r31.4-c27888fdd6f4`. Both carry the exact
IAM/Audit/PaaS `83/37/3+r31` profile and the new signed
`config/iam/product-authorization.json` payload. The repository payload is a
canonical empty catalog because no additional product is currently shipped;
this gate therefore proves authenticated transport, isolated one-shot
migration consumption and replay, not a fictitious external-product launch.
The non-empty dynamic product/Profile/ceiling/template behavior is proved by
FEAT-IAM-008's independent PostgreSQL 18 gate.

A fresh task-owned Docker 27.5.1 classic-store engine was bounded by an outer
2 CPU, 4 GiB, 768-PID cgroup and an internal-only network. Its inner daemon
began with zero images, containers and volumes. A separate read-only runner
shared only the engine's purpose-specific Unix-socket volume, signed artifacts
and installation volume; no signing key entered either runtime volume. The
512.05-second effectful gate passed A installation, restricted runtime database
identities, repeated status/verify, APISIX user and AccessKey authentication,
two-Account primary/member revocation, real SMTP contact verification, TOTP
login and security notification, access-analysis disposition, two application
generations, tenant and installation Audit integrity, protected backup,
injected-upgrade automatic rollback, B upgrade, explicit rollback, selected
backup recovery, permanent AccessKey recovery fencing, application rollback
and stop/capacity release, and bounded support leakage checks.

The first fixture attempt ended before product effects because the private
input volume root was mode 0755 rather than the required 0700. The product
correctly rejected it, its owned resources were deleted, and the successful
run used fresh data and installation volumes; the fixture error is not
backfilled as product success.

After the private SMTP input and mailbox fixture copy were removed, only this
owned outer engine was restarted. Its container identity stayed fixed while
its start timestamp changed. The 61.48-second read-only gate proved that the
old AccessKey remained fenced, MFA required a fresh OTP login, tenant primary
recovery and revocation remained terminal, and repeated status/verify reached
the complete offline lifecycle. No desktop daemon, remote machine, shared
service or unrelated Docker object was restarted or modified.

The Linux-mode-preserving delivery archives were re-extracted in independent
temporary volumes and compared path-by-path with the verified directories;
they contain no links, keep directories and `bin/mx` at modes 0700 and other
files at 0600, and exclude the signer private key and test installation. Their
identities are:

- `matrix-v0.1.0-iam.r31.3-c27888fdd6f4-linux-amd64.tar.gz`, 490064850 bytes,
  SHA-256 `7bd2f28fbac8ba16f3cd8841da8d3cfce4063c3e97efa2bcb543e882f6099753`;
- `matrix-v0.1.0-iam.r31.4-c27888fdd6f4-linux-amd64.tar.gz`, 490070926 bytes,
  SHA-256 `c9e55568bd534e143cd8d73055307cf350050040bc5953007b7fed2ae0bbc464`;
- public `release-trust.json`, 290 bytes, SHA-256
  `d4fc0e0fcd4265b56f0e86fa89e3269afc23a8e75a72b43444d470ff8a503893`.

This result accepts the current same-profile lifecycle only. It does not
admit cross-profile upgrade, arbitrary historical N-1 operation, an online
catalog mutation API, or the still-pending LIVE UI gate.
Test-only successor `651ef0c64974d23d96e1e95417fa8627e6872e1f` leaves the
packaged production tree unchanged while aligning the real-process gates with
the signed catalog contract; its
[independent Verification 38086980171](https://github.com/xiak/matrix/actions/runs/38086980171)
completed with all 17 jobs successful.

Test-only successor `f7d76d53b988ead3e15a4fa8061376e286a999fb` also leaves the
packaged production tree unchanged. It extends the existing signed lifecycle
owner with the current GROUP policy-attachment completion contract: the
original Account actor reads and validates the sealed CREATE receipt before
backup, every retained-state checkpoint reads the identical result again, and
the exact successful tenant Audit fact must carry a valid non-empty
`authorityEvidenceDigest` whose record hash remains in the verified chain.
The same authenticated A/B archives above were extracted into a second fresh,
network-none Docker 27.5.1 classic-store engine limited to 2 CPUs, 4 GiB and
768 PIDs. Its inner daemon began with zero images, containers, custom networks
and volumes. The effectful lifecycle passed in 474.53 seconds; restarting only
that task-owned outer engine was followed by a 64.85-second read-only gate that
again proved the completion receipt, revocation, credential fencing, MFA and
tenant state were not revived. All task-owned containers and volumes from this
run were then removed. This is signed consumer evidence for the unchanged
production bits, not another package or Profile. The exact successor SHA's
[independent Verification 38096855001](https://github.com/xiak/matrix/actions/runs/38096855001)
completed with all 17 jobs successful.

### Current UX snapshot release-consumer gate

On 2026-10-11, exact integrated source
`ffdedcde2f324e121f9a643b679a06530fd23a5d` assembled and authenticated
Release A `matrix-v0.1.0-iam.r31.5-ffdedcde2f32` and its immediate same-source
successor B `matrix-v0.1.0-iam.r31.6-ffdedcde2f32`. Both carry the exact
IAM/Audit/PaaS `83/37/3+r31` profile and topology digest
`sha256:9d1fee77ddacf890479128442e6a208dc7dc10a89da65e6610d869a778172609`.
The public trust document has SHA-256
`d1d9ab658900420d687fb9af0af99d47c55ed504086bb87aa72b116663e760a2`;
the private signer did not enter the runtime volume or either signed release.
The embedded console tree is exactly the fixed UX owner source recorded by
FEAT-IAM-010, rather than a development server or separately copied UI.

The releases ran in a fresh task-owned, network-none Docker 27.5.1
classic-store engine constrained to 2 CPUs, 4 GiB memory and 768 PIDs. Before
effects, the installation root was absent and the inner daemon contained zero
images and zero containers. The 486.55-second effectful gate passed A install,
restricted runtime database identities, APISIX user and AccessKey paths,
two-Account primary/member revocation, real SMTP contact verification, TOTP
login and security notification, access-analysis disposition, two application
generations, Audit integrity, protected backup, injected-upgrade automatic
rollback, B upgrade with retained state, explicit platform rollback, selected
backup recovery with session reissuance and AccessKey fencing, application
rollback and stop/capacity release, and bounded support zero-leakage checks.

Only the exact task-owned outer engine was then restarted. Its container ID
remained
`08d047b9115be2a50a6b4322222c026fb0f209249fb250f5893c4e4407b8c8ae`,
while its start time advanced from `2026-10-11T03:26:33.345677504Z` to
`2026-10-11T03:37:51.767580049Z`. All eleven resident platform services
returned healthy without a remote, desktop-daemon or shared-service restart.
The 57.03-second read-only gate proved that the retired AccessKey stayed
unusable, MFA required a fresh login, tenant primary recovery and revocation
state stayed terminal, and status/verify reached the complete offline
lifecycle.

This accepts the exact same-profile signed consumer path for the integrated
source. It does not admit a cross-profile transition, arbitrary historical
N-1 operation, database HA, external-product launch, or browser interaction.
FEAT-IAM-010 and FEAT-007 continue to own LIVE browser acceptance.

The exact source's
[Verification 38107642768](https://github.com/xiak/matrix/actions/runs/38107642768)
retains its failed first attempt: `authority-runtime` exited during retained
data and real authority processes while the other 15 jobs succeeded. After an
independent bounded PostgreSQL 18 run of the identical selector passed, only
the failed job and dependent summary were rerun through GitHub's failed-jobs
endpoint. Attempt 2 executed both runtime stages and completed all 17 jobs
successfully. The rerun accepts the fixed source's independent CI without
rewriting the original failure or extending this signed lifecycle into LIVE
browser acceptance.

### Current IAM85 four-product release-consumer gate

On 2026-10-14, fixed production source
`60cfc01292405cd9afd2108c3db769011d70f1fa` assembled and authenticated
Release A `matrix-v0.1.0-iam.r35.1-60cfc0129240` and its immediate
same-source successor B `matrix-v0.1.0-iam.r35.2-60cfc0129240`. Both carry
the exact IAM/Audit/PaaS `85/39/7+r35` profile and topology digest
`sha256:ca31ccec97d52776d61c8bdcea0be04b2d5a6fe7fc28d9d0055c4d2a3ff75c30`.
Each signed manifest contains 12 files and ten pinned images, including the
embedded console and the formally supported PostgreSQL 18, MySQL 8.4 LTS,
Elasticsearch 8.19 and RabbitMQ 4.1 product images. The public trust document
has SHA-256
`f17d17a55cda73a1ee04839953fef15167ef58b691fc9a8991d6c9566972e8a1`;
the private signing key and protected mail input did not enter either release
or the installation data volume.

The releases ran in a fresh task-owned, network-disabled Docker 27.5.1
classic-store engine constrained to 2 CPUs, 6 GiB memory and 1024 PIDs. The
985.02-second effectful gate passed A installation, restricted runtime
database identities, APISIX USER and AccessKey paths, two-Account
primary/member revocation, real SMTP contact verification, TOTP login and
security notice, access-analysis disposition, all four signed managed-product
provider lifecycles, explicit service-role default denial and grant before
binding, two application generations, complete tenant and installation Audit
chains, protected backup, injected-upgrade automatic rollback, B upgrade,
explicit platform rollback, selected backup recovery with permanent AccessKey
fencing, application rollback and stop/capacity release, and bounded support
zero-leakage checks.

Only this exact task-owned outer engine was then stopped and started. The
76.58-second read-only gate proved that the retired AccessKey stayed unusable,
MFA required a fresh login, tenant primary recovery and revocation remained
terminal, and repeated status/verify completed the offline lifecycle. No
desktop daemon, remote machine, shared service or unrelated Docker object was
restarted or modified.

The production payload remained the signed `60cfc012` tree. Four test-only
successors corrected the existing acceptance owner without changing those
production bits: `c624eda76cac148c8a30f30a12e8fce07cb20386` reuses an
authoritative existing Account service activation;
`e51ae7d9c9f6d16dd6978ad0b0559b9adddd1a0a` proves default denial and
establishes explicit service-role administrator authority;
`8121ca6f4f5235dde1256158d6768f3b7f6f8ad3` pages the complete Audit
history up to Audit's formal 10,000-record verification bound; and
`91af2972fb16d6727845fc06c9485f8ea62ca80c` establishes product authority
before issuing the retained role session so the gate continues to prove that
permission-graph changes invalidate old sessions. Their package tests and
vet passed locally. Exact successor
[Verification 38511351736](https://github.com/xiak/matrix/actions/runs/38511351736)
completed with all 18 jobs successful: 165 executed steps succeeded and 168
non-applicable matrix steps were skipped by design, with no failed, cancelled
or incomplete step. The default workflow explicitly skips the opt-in signed
lifecycle fixture, so this CI accepts the committed successor and its unit
owner while the 985.02/76.58-second task-owned runs above remain the actual
signed consumer evidence.

On 2026-10-15 the exact current source
`c38a0093235bf3521c4ef32492d814d36f071a7e` assembled and authenticated
Release A `matrix-v0.1.0-iam.r35.3-c38a0093235b` and its immediate same-source
successor B `matrix-v0.1.0-iam.r35.4-c38a0093235b`. Both retain the exact
`85/39/7+r35` profile, 12-file/ten-image inventory and topology digest
`sha256:ca31ccec97d52776d61c8bdcea0be04b2d5a6fe7fc28d9d0055c4d2a3ff75c30`.
A new network-disabled Docker 27.5.1 classic-store engine started with zero
images, containers and volumes and was limited to 2 CPUs, 6 GiB and 1024
PIDs. Its 731.32-second effectful gate passed the complete current owner:
restricted database identities, APISIX USER and AccessKey paths, two-Account
primary/member revocation, real STARTTLS/SASL SMTP contact verification,
Maildir receipt, TOTP login and security notice, access analysis, all four
managed-product protocol/provider lifecycles, explicit service-role authority,
two application generations, complete Audit chains, protected backup,
injected-upgrade automatic rollback, B upgrade, explicit platform rollback,
selected-backup recovery with permanent AccessKey fencing, application
rollback/stop, capacity release and bounded support leakage checks. The
offline-loaded task fixture archive was
`sha256:3e7956f1cff7a9fc4b70bf3398c5738c8d1efada4e0c33fdace11386d242f9f0`
and its classic portable image identity was
`sha256:6e6bc2d41cb0679ca2a42e02057073fb49273791d75195c402b7c562c073873b`;
it proves only the isolated local SMTP/Maildir path.

The private mail input was then removed. Only that task-owned outer engine was
stopped and started; its container identity stayed fixed while its start time
advanced. All eleven platform services recovered healthy, and the 84.11-second
read-only gate proved the retired AccessKey remained unusable, MFA required a
fresh OTP login, tenant primary recovery and revocation stayed terminal, and
repeated status/verify completed the offline lifecycle. No desktop daemon,
remote host, shared service or unrelated Docker object was restarted or
modified. This current-source run supersedes the earlier signed consumer as
runtime evidence without turning same-profile A/B into cross-profile or
arbitrary historical N-1 compatibility.

The two delivery archives were generated from the verified Linux release
trees, streamed to the task artifact directory and re-extracted one at a time
in fresh network-disabled ext4 volumes. Signature/content verification, the
complete path set, no-link boundary and Unix modes passed: directories and
`bin/mx` are `0700`, while every other file is `0600`. The resulting artifacts
are:

- A `matrix-v0.1.0-iam.r35.3-c38a0093235b-linux-amd64.tar.gz`, 1588552983
  bytes, SHA-256
  `81f41ec8a26594d3fd153ce420246fca3ef5f2a3cdfc22d73b14843688194745`;
- B `matrix-v0.1.0-iam.r35.4-c38a0093235b-linux-amd64.tar.gz`, 1588552702
  bytes, SHA-256
  `bb51dde3f6296e6556c7377acdac7f5f4a1bf088b36c65e39036300eb7467ac4`;
- public `release-trust.json`, 283 bytes, SHA-256
  `827bfdf98914f4a1c3611f7ce756f48d28ab0d8e44b1c041a390365b8b53fde7`.

The archives contain only the signed release directory. The trust document is
separate; the private signing key, SMTP channel, fixture material and
installation state are absent.

The exact current source's
[Verification 38612137181](https://github.com/xiak/matrix/actions/runs/38612137181)
completed successfully on attempt 1 with all 18 jobs successful. Its 333
steps ended as 165 successful and 168 non-applicable matrix steps skipped by
design, with no failed, cancelled or incomplete step. The console job matched
319 embedded files and passed 70 test files/1439 tests; the real authority
runtime, Role, four-product provider, bounded-capacity and natural recovery
window roots all executed successfully. The default workflow still skips the
explicit browser and signed-lifecycle opt-in roots, so this independent CI
accepts the fixed source while the 731.32/84.11-second runs above remain the
actual signed consumer evidence.

This accepts the current same-profile signed lifecycle and APISIX consumer
paths. It does not admit a cross-profile transition, arbitrary historical
N-1 operation, database HA or browser interaction with the installed release.
FEAT-IAM-010 continues to own that final browser path.

### Current IAM87 foreground-session and recovery-gap release-consumer gate

Fixed production and test source
`a45f6abf8ec7d532dd56ff707d8989eb2dc6d441` is the accepted current
same-profile signed consumer, IAM/Audit/PaaS `87/39/7+r37`. It supersedes the
signed consumer `95a343ae2f4efb4c9845c9af25d0225e722f870c`, not the sole rolling
data predecessor `08e1dc4a6ce81386ea7223e62d03356f82aeee58`
(`86/39/7+r36`). It includes the current console, Policy-version recovery and
USER/ROLE/GROUP source-invalidation gates; only the browser actions actually
executed below count as installed-browser evidence.

The clean fixed source assembled and independently authenticated this pair:

| Release | Manifest SHA-256 |
| --- | --- |
| A: `matrix-v0.1.0-iam.r37.37-a45f6abf8ec7` | `0efc01690d01b3d160f688cce916a68e93df5e64c6ba6d7cc90cb2a8104445f0` |
| B: `matrix-v0.1.0-iam.r37.38-a45f6abf8ec7` | `52ea15d393599e2c8d6af57bd19d7b8591d9eeaffd1ccdeca1949a3dcebe14c0` |

B names A as its exact immediate predecessor. Both use topology digest
`sha256:ca31ccec97d52776d61c8bdcea0be04b2d5a6fe7fc28d9d0055c4d2a3ff75c30`.
The public trust root has SHA-256
`eb2196fa3fc1374b9541836e085ecfe17586a839acbd6c3b4a3ba7b1981cc5ac`.
The one-time signing private key was removed after assembly and was absent from
the releases and acceptance runtime.

On 2026-10-25 (Asia/Shanghai), the Linux/amd64 gate binary had SHA-256
`9f20c84036586d8e8f39096fbb2399b4cfea3e6aaf7bca3b7a20d3844e8e5c94`.
The task-only Postfix fixture archive had SHA-256
`7add1234632c029444df63c3a689bc00e7bb9726ee69847bde0418e6cf96d446`
and portable image identity
`sha256:9216a2a36f6a962d8d558b0439e74626cb7e7c1e0d9237f10ddac155fe9225a6`.
It proved authenticated STARTTLS/SASL submission, real Maildir receipt,
bad-credential rejection and external-relay rejection; it does not prove an
external mail-provider SLA or recipient reading.

The clean effectful `TestOfflinePhase1Lifecycle` passed in 2250.65 seconds.
Its named checks covered the browser-created AccessKey allow/disable/deny
sequence through signed APISIX, restricted runtime identities, verified email,
TOTP and fresh MFA login, Account primary/member revocation, Access Analyzer,
all four managed-product protocol lifecycles, two application generations,
tenant and installation Audit chains, a protected backup, failed-candidate
automatic rollback, B upgrade preservation, explicit A rollback,
selected-backup recovery, old-Session rejection, AccessKey recovery fencing,
application rollback and stop/capacity release, and bounded support
zero-leakage. The browser acknowledged the one-time Secret without copying it
to screenshots, Git, markers or ordinary logs; the exact page semantics remain
owned by FEAT-IAM-010.

After the effectful gate, the operator-private mail configuration was removed.
Only the task-owned outer engine
`750793a9e4ed42d40997c85ae49c8f7060dc84518c1fc5c017fe20df275b829f`
was stopped and started; its identity remained unchanged, OOM was false and
restart count remained zero. All eleven product containers recovered healthy.
The first post-restart run failed at `repeated-verify` after 209.02 seconds.
The failure was retained and diagnosed rather than retried blindly: the
acceptance isolation command had removed the DIND private-bridge connected
routes together with the external default route, so the containers remained
healthy while `127.0.0.1:8080` reset connections and verification failed closed
as `DEPENDENCY_UNAVAILABLE`. No release pointer changed.

The acceptance environment restored only the exact private connected routes;
the external default route remained absent. An in-flight verify immediately
completed `SUCCEEDED`, and the complete post-restart gate then passed in 99.26
seconds. It proved retained AccessKey retirement, fresh MFA login, tenant
primary/recovery/revocation state, two status and two active no-secret
application-probe verify cycles, and `complete-offline-lifecycle`. The
connected-route repair changes no product binary or supported `verify`
semantics: FEAT-005 requires one active no-secret application probe per verify,
while `status` alone is read-only.

The private mail input remained absent after restart. The task engine, its
artifact and Docker-data volumes, and its three labeled networks were removed;
`vm.max_map_count` was restored from the gate prerequisite to 262144. The
separate 4317 MOCK runtime remained available and returned HTTP 200. No shared
engine, unrelated Docker object or remote service was restarted or deleted.

Fixed source `a45f6abf8ec7d532dd56ff707d8989eb2dc6d441` independently passed
[Verification 40143754826](https://github.com/xiak/matrix/actions/runs/40143754826):
the official API reports the exact head SHA, overall run and all nineteen jobs
as `completed/success`. This accepts the fixed source and signed consumer. It
does not admit a cross-profile transition, arbitrary historical N-1 operation,
unexecuted browser journey, production fairness SLO or database HA claim.

After delivery verification, exact task-label queries on the acceptance host
returned zero containers, volumes and networks. The single task-owned outer
engine, its exclusive data volume and the validated 87 GiB temporary task tree
were removed without `prune`, wildcard or parent-directory deletion. The
host's `/data` filesystem then reported 303 GiB available; neither the host nor
its shared Docker service was restarted. The independently rehashed Windows
delivery archives, public trust and eleven small sanitized runtime-evidence
files remain outside the removed test boundary.

### IAM86 Account-lifecycle release-consumer evidence

On 2026-10-16, fixed source
`08e1dc4a6ce81386ea7223e62d03356f82aeee58` assembled and authenticated
Release A `matrix-v0.1.0-iam.r36.1-08e1dc4a6ce8` and its immediate
same-source successor B `matrix-v0.1.0-iam.r36.2-08e1dc4a6ce8`. B names A by
its exact release ID and version. Both carry IAM/Audit/PaaS `86/39/7+r36`,
the unchanged topology digest
`sha256:ca31ccec97d52776d61c8bdcea0be04b2d5a6fe7fc28d9d0055c4d2a3ff75c30`,
12 signed files and ten pinned images. The public 279-byte trust document has
SHA-256 `3bba9482574fc6d556b07193fa2a61bc1429e77ee0211c7ce96002d0afad5f7b`.
The private signing key, protected mail configuration and installation state
are outside both release trees.

The releases ran in a fresh task-owned, network-disabled Docker 27.5.1
engine constrained to 2 CPUs, 6 GiB memory, 1024 PIDs and a private cgroup
namespace. The 1271.55-second effectful gate passed A installation,
restricted runtime database identities, APISIX USER and AccessKey paths,
two-Account primary/member revocation, real STARTTLS/SASL SMTP contact
verification, TOTP login and security notice, access-analysis disposition,
all four signed managed-product provider lifecycles, explicit service-role
authority, two application generations, complete tenant and installation
Audit chains, protected backup, injected-upgrade automatic rollback, B
upgrade, explicit platform rollback, selected-backup recovery with permanent
AccessKey fencing, application rollback and stop/capacity release, and bounded
support zero-leakage checks. The offline mail fixture archive used only by the
gate has SHA-256
`20d890545ed758797d6de3725c1a8992ee1c95478b203cfaecb94e4435a3d1d0`;
its channel certificate was freshly bounded to this run, and its protected
configuration was removed from the installation data volume before restart.

Only that exact task-owned outer engine was then stopped and started. The
107.32-second post-restart verification and controlled-cleanup gate repeated
status/verify, proved the retained MFA required a fresh login, then explicitly
disabled and deleted the retained AccessKey, revoked its custodian attachment,
resumed the paused tenant, completed the recovered primary's required password
change, and explicitly resumed its disabled member while proving the old
sessions and passwords stayed unusable. No Docker Desktop daemon, remote
machine, shared service or unrelated Docker object was restarted or modified.
A later task-only loopback attachment used to expose the already-verified
APISIX endpoint to FEAT-IAM-010 does not become part of this network-disabled
lifecycle evidence.

The exact source's
[Verification 38840517569](https://github.com/xiak/matrix/actions/runs/38840517569)
completed successfully on attempt 1 with all 19 jobs successful. The real
authority process, rolling predecessor, four-product provider, bounded
capacity, recovery-window, recovery-storage, removal, replacement, console,
PostgreSQL-HA fixture, Go and node-process jobs all executed successfully.
The workflow's browser and signed-lifecycle roots remain explicitly opt-in,
so this CI accepts the committed source and single-predecessor/runtime owners;
the 1271.55/107.32-second runs above remain the effectful release-consumer
evidence.

This accepts the current same-profile release lifecycle and current rolling
predecessor at their respective owners. It does not admit an `85+r35` signed
release directly into an `86+r36` runtime, arbitrary historical N-1 support,
production database HA or browser interaction. FEAT-IAM-010 owns the latter
and must record every completed LIVE path without inheriting this result.

On 2026-10-17, fixed source
`ffb305f859338cd8954f1476374b0d7d61c774b9` assembled Release A
`matrix-v0.1.0-iam.r36.3-ffb305f85933` and its exact same-source successor B
`matrix-v0.1.0-iam.r36.4-ffb305f85933`. Both retain IAM/Audit/PaaS
`86/39/7+r36`, the topology digest above, 12 signed files and ten pinned
images; their public trust document has SHA-256
`5d096ac4eaa03c0ca9598842da341bb158929461ffb45fd23443ccf974b499bb`.
They ran in a new task-owned, network-disabled Docker 27.5.1 engine limited
to 2 CPUs, 6 GiB memory, 1024 PIDs and a private cgroup namespace. The
1135.40-second pre-restart gate repeated the complete A-to-B lifecycle,
including restricted runtime identities, Account/User revocation, real mail
contact verification, TOTP, all four managed-product providers, Audit chains,
backup, failed-upgrade rollback, successful upgrade, explicit rollback and
selected-backup recovery. The offline mail fixture was re-authenticated by its
archive SHA-256
`20d890545ed758797d6de3725c1a8992ee1c95478b203cfaecb94e4435a3d1d0`
and bounded certificate but was not freshly generated; its protected
configuration, installation state and private signer remain outside the
signed releases.

Only that exact task-owned outer engine was stopped and started. The
95.52-second post-restart gate rechecked status/verify, retained AccessKey
retirement, fresh MFA login, retained Account primary recovery and revocation,
and the complete offline-lifecycle marker. This extends the effectful signed
runtime evidence to `ffb305f`; it does not execute a browser, accept the still
running Verification 38997696246, or accept the later Account
`security-settings` UI candidate.

### Gate A: release and CLI contract

1. Canonical manifest/signature verification rejects byte, path, metadata,
   signer, architecture, duplicate, case-fold, and image-identity tampering.
2. The installation state machine, exact replay/conflict rules, stable JSON
   output, exit classes, and `mx platform` command surface pass unit and
   architecture tests.
3. The platform topology compiler admits only the fixed release inventory and
   cannot express pull, build, bundle-supplied command, a path outside the
   validated installation root and fixed Docker socket, plaintext secret,
   privileged mode, or an unrelated Docker object.
4. The signed control-plane profile resolves its fixed build inputs before
   invoking Bazel or Docker. It must assemble with no service engines, PaaS
   worker, DevOps runner, sandbox, workload probe or tenant grants. Packaging
   tests verify an authenticated directory with simulated build effects.
   Opening this profile for installation also requires a service-free console
   export and the real lifecycle gate. Existing combined releases retain their
   complete declared inventory.
5. The gateway for a control-plane release exposes the IAM, Audit,
   discovery and console routes. It reserves no node enrollment listener.
   Verification reads IAM and Audit readiness against the signed schema
   versions, the discovery release identity and the public console. It sends
   no workload credentials. The APISIX integration gate passed locally in
   HTTP and HTTPS-proxy mode for the control plane, PaaS, and PaaS with
   DevOps. These checks use a real gateway with instrumented upstreams.

### Gate B: real lifecycle behavior

1. A real bundle installs from an empty root using only bundle image archives;
   apply-twice, verify, status, backup, interrupted-effect recovery, and
   ownership-conflict tests pass.
2. The installed gateway, IAM, Audit, internal PostgreSQL, discovery API and
   UI satisfy their real health and cross-service contracts with zero services.
   The combined profile additionally verifies PaaS API/worker, Compose
   executor and every declared service.
3. Upgrade to a distinct release preserves identity, Audit history,
   application desired/observed state, secrets, and data. Injected upgrade
   failure returns to the previous healthy release without committing it.
4. Explicit N-1 rollback keeps post-upgrade compatible data; verified backup
   recovery restores the selected snapshot and cannot target another
   installation.
5. A provider project created after a protected backup makes that backup
   ineligible before journal advancement or destructive effects. The rejected
   recovery preserves the platform runtime, managed installation, quota and
   database; after the project is explicitly terminated and the inventory
   again matches, the existing supported recovery path may proceed.

### Gate C: clean offline release E2E

1. Acceptance starts with an empty installation root and a disposable Docker
   namespace containing none of the release images or Matrix objects, then
   disables external network access for installation and lifecycle commands.
2. Release A installs without registry, pull, build, package manager, or
   Internet access. Through APISIX and real IAM, the test creates immutable
   configuration/application revisions, deploys a digest fixture, verifies
   ENV/secret/network behavior and Audit, changes configuration, and observes
   the new generation.
3. Release B upgrades from A and preserves the running application and durable
   history. A failed candidate proves automatic rollback; explicit platform
   rollback returns to A; application rollback restores its earlier
   configuration; stop removes its project and releases capacity.
4. Backup recovery, repeated verify/status, restart, bounded support evidence,
   and zero secret/native/path leakage pass before cleanup.
5. The same signed journey creates a real managed-service installation after
   the selected backup, observes the old backup fail closed with unchanged
   platform container identities/start times/restart counts, terminates that
   installation, and then completes the ordinary recovery. Unit-only directory
   fixtures do not substitute for this provider-backed gate.
6. The current product inventory exercises PostgreSQL, MySQL, Elasticsearch,
   RabbitMQ, Logstash, Kibana and Redis through the signed production APIs.
   ELK and Redis remain provisioned across failed-upgrade automatic rollback,
   upgrade, explicit rollback, selected-backup recovery and the native Docker
   engine restart. Their original container/image identities, private networks,
   mounts, endpoints and protected material must survive. Custody compares
   credential, shared encryption key, dependency intent and immutable
   configuration digests and file permissions after the complete dependency
   graph exists; engine data is verified through its business protocol. The Elasticsearch
   document, Logstash event, Kibana Space and Redis AOF-backed key are read
   before any replacement write can mask data loss. Reverse dependency-order
   termination then proves native cleanup, closed endpoints and quota return.
7. After the engine-restart gate, a real Chromium browser logs into that same
   signed installation. It activates ELK and Redis, orders quota, creates each
   instance, selects Elasticsearch for Kibana, reads READY details, then
   terminates in reverse dependency order and observes endpoint release and
   quota return. The browser uses public pages without mocked responses or
   injected sessions. Only known product pages and a closed diagnostic report
   are exported; credentials, browser storage and traces remain private.

The [offline release workflow](../../.github/workflows/offline-release.yml)
owns a reproducible disposable Linux execution of this gate. It builds signed
fresh-install A and exact successor B while online, then runs a native Docker
daemon with an empty data root inside private mount and network namespaces.
Native runtime processes retain the host PID/proc/cgroup view.
The runner and its build daemon remain outside those namespaces; no container
hosts a daemon. The effectful gate independently rejects external routes and
nonempty Docker state. Its pinned browser and operating-system dependencies
are prepared online before isolation; browser journeys remain disconnected.
After the lifecycle and browser gates pass, the exact signed A/B
pair and its public trust configuration are retained as an acceptance-only
archive with executable permissions and a SHA-256 checksum. Its ephemeral
test signer does not authorize a production release. Private signers, SMTP
credentials and installation data are excluded from uploaded artifacts.
A workflow definition alone is not an
accepted Gate C result; the current execution status remains recorded above.

The same workflow has a main-only `prepare_release` dispatch for production
delivery. Its `release` environment must restrict access to the `main` branch
and hold `MATRIX_RELEASE_SIGNING_KEY` as a Secret and
`MATRIX_RELEASE_TRUST_ROOT` as the matching public variable. Ordinary
acceptance uses its separate empty environment and disposable signer. On
2026-11-03, the user authorized a dedicated long-lived key with local custody
and a GitHub publishing Secret. Key `matrix-release-20261103` was generated,
its private/public pair verified, and local directory/file access checked as
owner-only. The encrypted environment Secret and byte-identical public
variable were configured and read back by metadata/public value; the sole
allowed deployment rule is branch `main`. The public key fingerprint is
`sha256:c61ac6fee5c7cb723eaa1062f2f74914b3577674d2fcd26947eaf7c8e91f1245`.
Production run `41583699116` used this key to sign A/B and passed the native
lifecycle, restart, browser and transport gates recorded above.
Production assembly requires successful exact-source Verification and Product
onboarding runs executed directly on `main` by push or manual dispatch. PR
runs cannot satisfy this boundary: their metadata names the head commit while
checkout normally tests a synthetic merge, as documented by the
[GitHub pull-request event](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request).
The production workflow then executes the complete lifecycle and browser gate with
the protected signer. A is the fresh-install delivery; its same-source B is
used for upgrade/rollback acceptance and is not published as a second release.

After acceptance, the workflow compares the delivery archive against A,
extracts it into a fresh directory and compares again. GitHub download chunks
are byte-checked against that one archive and have individual and whole-bundle
SHA-256 checksums. This is transport packaging for GitHub's per-asset limit;
the installer still accepts one complete bundle and gains no split-media
contract. The draft-preparation script checks exact source/version, protected
trust, the Ed25519 manifest signature, complete chunk/checksum inventory and
uploaded asset sizes/digests. The public reports and real screenshots
are retained with the Release as `acceptance-evidence.zip`, beyond temporary
Actions artifact retention. Existing published releases, unrelated tags and
different assets are rejected without replacement. Draft discovery uses the
authenticated, bounded, paginated release list; a tag lookup returning 404
does not establish that a draft is absent. Ambiguous identities and incomplete
inventories fail before mutation. A lost create/upload response resumes the
same owned draft and only its missing matching assets. The result remains an
unpublished draft for final delivery review.

The main-only `accepted_run_id` recovery input skips assembly and signing.
It requires an original completed main dispatch of this workflow, its
successful native job, successful exact-source independent gates, and exactly
one unexpired delivery artifact bound to that run/source. The artifact's full
transport size/digest and bounded ZIP extraction are checked before the normal
signature and asset validation. Recovery preserves the original signed source
and evidence run in release notes; the current publisher commit cannot relabel
the accepted payload. Runtime code changes still require a new full gate.

Thirty-three local release-boundary tests passed, including wrong branch/event/source,
missing or unsuccessful independent gates, unavailable or malformed metadata,
damaged signatures, changed chunks, foreign source/trust, unexpected private
files, checksum path escape, existing publication/asset protection and
create/upload-response recovery, paginated draft discovery, and retained-delivery
recovery with wrong provenance, failed gates, transport corruption and path escape.
They use real Ed25519 verification and simulate GitHub HTTP/CLI effects
without network requests. Workflow YAML, Bash and Python syntax
checks passed, including both workflow files and all 38 Bash steps. The repaired
publisher passed all twenty [PR Verification jobs](https://github.com/xiak/matrix/actions/runs/41595424725),
with actual seven-product P1 PASS in 395.98 seconds. The same repair source
`63c1fcc82f6a66af20770db1c2db048f7cce7ec2` subsequently passed all twenty
[direct-main Verification jobs](https://github.com/xiak/matrix/actions/runs/41599492116);
its actual seven-product P1 log records PASS in 401.01 seconds. The protected main recovery
ran all 33 boundary tests again, verified the real Ed25519 signature, and checked
the complete uploaded asset inventory before the independent publication review
recorded above. Verification runs this suite independently of the full cold gate.

Common generation-drift, unit, vet, race, repeated, schema, architecture,
real-PostgreSQL, real-Compose, cross-platform build, Markdown-link, stale-term,
donor-dependency, tenant-authority, and `git diff --check` gates must pass on
the same committed worktree. Tests assert behavior and security invariants,
not archive layout, Compose text, SQL text, command call order, or line counts.

## Implementation evidence

- Gate A's accepted implementation authenticates a strict canonical Ed25519
  manifest and every regular-file payload, pins signer and content identity in
  a sealed replay-safe journal, exposes only the alias-free `mx platform`
  command tree, and compiles a content-hashed closed topology that cannot
  express online pulls, builds, arbitrary commands, plaintext secrets,
  unrelated Docker objects, or paths outside the installation boundary.
- Gate B's accepted implementation packages the real PostgreSQL, APISIX, IAM,
  Audit, IAM Audit dispatcher, PaaS API, PaaS Audit dispatcher, Operation
  worker, UI, and signed verification workload. Go owns install, migration,
  readiness, verification, backup, support, upgrade, rollback, recovery, and
  unknown-outcome observation. The worker composes PostgreSQL lease/fencing,
  placement, immutable artifact/Secret resolution, and the real Compose
  executor without a legacy, Python, shell-orchestration, or donor dependency.
- Exact accepted runtime source
  `c88a84f379afcf94431e2aca7332fe6ec3136dc7` assembled compatible signed
  Release A `matrix-v0.1.0-c88a84f379af` and Release B
  `matrix-v0.2.0-c88a84f379af`. Their six Matrix-built image identities are
  distinct while the fixed PostgreSQL identity remains immutable, and B names
  A as its immediate predecessor.
- Gate C ran those exact releases in a fresh privileged Docker-in-Docker host
  whose outer network mode was `none`. Inner Docker 27.5.1 and Compose v2.33.0
  began with zero containers, images, and volumes, loaded all seven signed
  images from the bundles, and installed A from an empty root without a
  registry, pull, build, package manager, or Internet access.
- Through the real APISIX edge, IAM authenticated and authorized a user,
  immutable application/configuration revisions produced generations 1 and 2,
  the signed workload proved ENV, read-only Secret, and network behavior, and
  both IAM and PaaS facts reached the queryable integrity-verified Audit
  authority. A deliberately failed B candidate automatically restored A; a
  successful B upgrade preserved state; explicit platform rollback returned to
  A; protected-backup recovery restored the selected coherent snapshot;
  application rollback produced generation 3; and stop produced generation 4,
  removed the workload project, and released capacity.
- Repeated status/verify, restrictive backup and support artifacts, and
  value-level Secret plus native-error, path, and backup leakage scans passed.
  Restarting the entire outer Docker-in-Docker container preserved the sealed
  installation and recovered all nine platform services healthy; post-restart
  status/verify completed the offline lifecycle.
- The exact source passed deterministic generation with no tracked drift,
  `go mod verify`, full unit/vet/race suites, architecture tests, ten-run
  critical-package repetition, placement fuzzing, clean PostgreSQL 18
  migration/IAM/Audit/PaaS/authority-process race gates, real Compose adapter
  and PostgreSQL-to-Compose worker gates, CGO-disabled Windows/amd64,
  Linux/amd64, Linux/arm64, and Darwin/arm64 builds, Markdown links,
  stale-brand and machine-path scans, donor-dependency and tenant-authority
  checks, and `git diff --check`. The fixed donor commits and every adoption
  decision remain owned by the FEAT-005 adoption record.

## Deferred

Docker installation, multi-node control plane, high availability, remote
Docker, Kubernetes, online registry installation, air-gap media splitting,
delta bundles, arbitrary downgrade, trust-root rotation, automatic uninstall,
stateful tenant volumes, and more than one previous platform rollback remain
outside Phase 1.

Relevant costly boundaries are owned by
[`ADR-0001`](../architecture/ADR-0001-repository-layout.md),
[`ADR-0002`](../architecture/ADR-0002-product-boundary.md), and
[`ADR-0003`](../architecture/ADR-0003-command-line.md). Fixed donor decisions
are owned by the
[`FEAT-005 adoption review`](../adoption/FEAT-005-offline-platform-lifecycle.md).
