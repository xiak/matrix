# FEAT-010: Private-cloud product foundation and unified shell

- Status: Standalone, combined and independent Redis lifecycles verified. Broader shell gates remain open.
- Target release: Unscheduled multi-product release
- Contract: `installation.matrix.xiak.com/v1`
- Target design date: 2026-09-07

## Outcome

Turn the accepted Application-PaaS-only distribution into a Matrix
private-cloud platform that can declare and present independently selectable
products. Deliver one authenticated UI shell and read-only installed-product
discovery while preserving every accepted Application PaaS flow.

Matrix owns the control plane. The control plane has no tenant product of
its own. Application hosting, DevOps, managed databases, middleware and
custom services are independently delivered offerings. No internal runtime
component can acquire a product identity by appearing in an image list.
This FEAT owns service discovery and shell integration. It does not grant
tenants arbitrary plugin execution or access to platform infrastructure.

## Boundary and ownership

| Concern | Owner |
| --- | --- |
| Signed release identity and declared product inventory | `installation` |
| Independent product signature, admission, custody and version history | `installation` |
| Managed offerings, tenant activation, quota, resource ownership and retirement proof | `managedservice` |
| Runtime product readiness projection | `installation`, from exact declared component probes |
| User session, organization, roles, and product-read authorization | `iam` |
| Product discovery and navigation shell | `app/ui/platform` consuming public APIs |
| Application pages and resource behavior | Application PaaS UI module and `apphosting` API |
| DevOps pages and resource behavior | DevOps UI module and `delivery` API; not implemented here |

Foundation does not own Application, Pipeline, Artifact, Deployment, or
provider state. The shell does not join product responses into a new source of
truth and does not import service internals.

## Installed-product contract

The installation context owns the authenticated inventory. A discovery read
authorizes the caller through IAM and projects only the committed product
bindings, with no write transaction. An explicit signed control-plane release
without service bindings returns an empty array. Missing, malformed or
unauthenticated inventory is an error. Control-plane readiness still requires
IAM. No tenant-service probe is required when no service is installed.

The independent delivery gate requires a clean installation, an empty
authorized catalog, isolated product activation and deactivation, tenant
isolation, and upgrade, rollback and recovery without losing existing
resources or changing unrelated service versions. Discovery by itself proves
only the read contract.

The scoped Redis gate requires a cold disconnected installation with hosting
and one managed service, no DevOps or runner payload, and no tenant role
for the internal database. A browser activates quota and creates the instance.
The control plane and the provider must keep serving requests during a
hosting API outage. Redis must also serve the same record during an
outage of the platform discovery API. A protocol write must survive a
successor that closes sales, rollback, recovery and engine restart.
The browser must still reach the retained
instance and return quota after termination. Scoped runs use disposable
signatures and cannot prepare release artifacts.

The default assembly target is the control plane. The hosting target adds
application execution and accepts an explicit selection of managed services.
The combined target also includes DevOps, its runner and, unless narrowed,
all supported providers. This preserves the established distribution for
existing installations. These compositions share the modular monolith.

A service team can assemble a signed `OfflineServiceRelease` for application
hosting, DevOps or one managed product. The package contains exactly its
own image archives and, for DevOps, its pinned runner payloads. Its signature
cannot authorize installation, an IAM catalog, an additional product, a
sales policy or a control-plane image. Hosting includes the trusted execution
adapters for custom applications. Tenants cannot submit release manifests
or provider code as application content.

The service package acceptance profile takes one product or the complete
set. Each product is built with its own pinned inputs and disposable key.
Verification runs on the signed bytes with only a public trust root and
an expected product identity. No control-plane installation, release
credential or customer workload is required. This proves package identity
and isolation. Runtime interoperability requires the composition gates.

The installation owner supplies each expected product ID, package directory
and public trust root independently. Assembly verifies the canonical manifest,
signature, complete inventory, archive identities and exact copied bytes.
The installation signature binds each imported version, supplier fingerprint,
source build and service manifest digest. Imported payloads are neither
rebuilt nor relabeled as platform builds. Product admission, dependencies,
local provider state and sales policy remain installation decisions.
Combined installations change their embedded selection through a verified
installation release. The independent path attaches a product to an
eligible standalone control plane. It never rewrites the control database
profile or converts a combined installation.

A new signed workload inventory declares each managed service separately
from application hosting. Each service has a version, required image role,
readiness contract, dependencies and sales status. Kibana requires an
installed Elasticsearch. The bundled PostgreSQL role can reuse the immutable
platform image. An imported tenant package has its own `postgresql` archive and
cannot overwrite `postgres`. Only the explicit tenant binding authorizes
its provider.
The API and worker receive the same canonical selection from installation.
An empty selection yields authorized empty lists, no provider state and no
managed work claims. Closing sales retains the original provider. Upgrade,
rollback and recovery reject transitions that would orphan any installed
capability, including the implicit PostgreSQL role in a signed combined
predecessor. The managed schema retains the full set of supported shapes
across selections.

The shell separates application routes from managed-service admissions.
The service directory and offering list apply their own resource-level IAM
decisions. Existing signed combined releases have a closed application
inventory. Each entry has:

- a closed `productId` (`APPLICATION_PAAS` or `DEVOPS` in this release
  line), exact product version, and required component identities;
- a compiled route key understood by the release topology and UI;
- declared dependency product IDs, which must be acyclic and satisfied;
- a readiness policy composed only from named release components.

Display names, icons, route code, JavaScript URLs, health URLs, commands,
container definitions, and credentials cannot be supplied by a bundle as
arbitrary executable configuration. The release compiler maps a closed product
ID to reviewed topology and UI code.

`GET /v1/installed-products` requires IAM product-read authority. The
`products` array lists routed applications in the authenticated release,
with exact version, readiness, bounded reason and observation time. The
optional `services` array lists independently admitted services in ID order.
Each carries only `id`, `version` and `salesClosed`. Membership or an open
sale says nothing about a tenant's rights, quota or resource health.

The API checks the mounted release against the running release identity.
For an eligible standalone host, it also validates the installation-bound
MAC on a read-only projection of the committed product journal. A pending
change fences discovery and forwarding. The operator publishes the new
projection only after the journal commit. Caller headers, UI configuration
and service self-registration cannot add a service. An application becomes
`READY` only after each required component satisfies its readiness contract.

The standalone edge exposes managed operations under
`/api/platform/managed-services/v1/`. The sole upstream is the installation's
managed-service API. Requests forward a bounded set of operation headers
and the caller credential. Browser cookies and caller-supplied tenant or
routing headers cannot cross this boundary. An authorized request to an
empty installation returns 404. The product API authorizes each operation
through IAM. The standalone console displays versions and sales state.
The pilot exercises lifecycle operations through the API.

## Unified UX

The shell owns:

- Matrix identity and private-cloud installation context;
- sign-in/session-expiry handling and current organization;
- installed-product switcher;
- current product name, local navigation slot, user menu, readiness indicator,
  and correlation-safe global error surface;
- shared responsive tokens, accessibility behavior, and safe API client.

The product switcher lists only authorized installed products. Application
PaaS opens its existing application, deployment, operation, capacity, and
configuration experience. DevOps appears only after its signed product
inventory and readiness are installed. A degraded product remains navigable
for diagnosis with a clear non-destructive banner; an unavailable product
cannot present mutation controls.

Deep links preserve product route and organization after login. Changing
organization clears product-local cached data before the next request. The
shell never lets a browser-supplied tenant, route, cached role, or product
availability override IAM and API authority.

The `app/ui/platform` console composes one signed `matrix-ui` component.
The combined executable retains the Application PaaS and DevOps routes.
The control-plane executable embeds its own production export with sign-in,
overview, account access, and audit. Both use the same session, account, audit,
navigation and HTTP transport code. Product code cannot extend the
control-plane export by being present in the checkout.

The standalone overview reads discovery through the current IAM browser
session. A cookie is insufficient without the matching page reference and
the sealed origin checks. An empty list is a valid result. A missing list,
an incompatible inventory or a transport failure cannot supply navigation.
Identity or organization changes discard the previous observation.

Required shell states include first load, no authorized product, product ready,
degraded, unavailable, session expired, IAM unavailable, discovery unavailable,
route not found, and stale observation. Desktop and 360-pixel layouts, keyboard
navigation, visible focus, WCAG AA contrast, reduced motion, and Chinese/English
text expansion are part of acceptance.

## Independent product lifecycle

The installation aggregate owns admission to a specific installation. A
product team owns the signed package, its supported upgrade path, readiness
and data compatibility. IAM owns identities and authorization. The managed
service owns sales enforcement, activation, quota, provisioning and evidence
that no tenant resource would be orphaned by removal. A service package alone
cannot change any of those facts. Product availability does not grant access.

The platform signer authorizes the `APPLICATION_PAAS` execution package.
Its managed-only profile starts a product API, worker and audit dispatcher
without application-hosting routes. The independent publisher signs the
engine package. It cannot supply an endpoint, execution code for the
adapter or platform credentials. IAM enrolls one fixed service identity
without changing bootstrap or exposing the control-plane database. The
worker and product metadata database share the private product network.
Only the API and dispatcher also join the control network. Tenant workloads
and their storage stay outside both Compose projects.

`mx platform` owns the host release. `mx product` changes the independent
bindings of a standalone host with the signed directory contract. Previous
standalone and combined installations keep their original topology and
data. There is no implicit conversion of an existing installation.
The execution adapter supports reviewed providers only. A new engine
family needs a provider implementation and its own admission tests.

The native operator supplies a product ID, an expected generation and
independent trust roots. Installation verifies the bytes, product identity
and dependency closure before staging. A successor must name the exact
installed predecessor and keep its signer. A change first reserves its intent
under the installation lock. Only a verified candidate can become current.
A failed candidate must restore the previous service before the failure
receipt is committed. An interrupted effect remains pending and only an
identical request can reconcile it. An old generation cannot reopen a sale
or roll back a newer deployment. An explicit rollback restores only the
verified predecessor and preserves the sales decision. Both verified success
and verified compensation advance the generation. Equal replay returns the
recorded outcome and repairs an interrupted publication.

Closing sales is reversible. It prevents new activation, purchase and
provisioning while retaining reads, cleanup and data. Uninstall requires
closed sales, no installed dependents and fresh proof from the product that
removal is safe. The product checks all tenants for nonterminal resources,
outstanding work, quota in use and undelivered audit facts. It retains
historical resources and purchased quota in its own database. Only the
exact retired package and trusted adapter can reattach this history.
Sales stay closed until explicitly reopened.

The private project uses its own ownership labels so that platform
migration cleanup cannot claim product resources. Product changes preserve
every control-plane container. An explicit host replacement pauses the
product API and audit dispatcher before removing the old network.
After host verification, the use case restores access from the sealed
bindings, including after compensation. The original platform command
resumes an interrupted handoff. The product database
and private network belong to the execution adapter release. Platform
backup recovery restores platform state and does not rewind tenant data.

Acceptance requires a cold standalone installation, an empty authorized
directory, independent Redis admission and tenant use, a failed and a
successful successor, rollback, closed sales, blocked unsafe uninstall and
safe retirement. Capture actual control-plane container identities, a
Redis protocol write, an unrelated service identity, IAM denial and
post-restart reconciliation. Reattach the exact retired product, verify
retained history and reopen sales. During separate host maintenance,
verify that the product database, worker and Redis instance keep their
container identities and start times. Verify stale writes, interrupted publication,
tampered inputs and replay independently of the happy path. Redis-only
changes must not force the whole combined distribution through development.

## Transactions and failure behavior

Product inventory changes only when installation atomically commits a verified
platform release or an independently verified product binding. A failed
candidate cannot leak its inventory into discovery. Platform changes keep
the independent product generation. A host that cannot represent the
current or retained product authority is ineligible for replacement.

Readiness observation is bounded and cached only with its observation time.
Timeout produces `DEGRADED` or `UNAVAILABLE` under the declared policy; it
does not remove a product or substitute stale healthy data. Equal reads have no
side effect. Product-discovery access and release inventory changes emit closed
sanitized Audit facts without recursively logging every component probe.

## Incremental acceptance

### Gate A: release and API contract

1. Manifest schema, canonicalization, signature, topology compilation, and
   strict Go/OpenAPI examples reject unknown product IDs, duplicate products,
   missing/cyclic dependencies, undeclared components, executable bundle data,
   drift, unsafe text, and oversize responses.
2. Installation commit, failed upgrade, rollback, recovery, and exact replay
   tests prove discovery reflects the committed release and the committed
   service generation.
3. IAM defines the closed product-read action; unauthenticated, revoked,
   cross-organization, caller-tenant, and unavailable-IAM requests fail closed.
4. Architecture tests enforce shell-to-public-API dependencies, product module
   ownership, and the absence of runtime plugin or service-internal imports.

### Gate B: unified Application PaaS experience

1. The platform UI replaces the tracked PaaS UI and serves through APISIX with
   production caching, security headers, CSP, body limits, and no internal
   route or configuration leakage.
2. A real administrator and PaaS viewer log in, switch organizations and
   products, deep-link, expire/revoke sessions, and exercise existing PaaS
   create/read/update/rollback/stop and Operation views without authority or
   behavior regression.
3. Ready, degraded, unavailable, stale, empty, denied, and recovery states are
   tested with real discovery/IAM contracts. Browser cache and forged
   tenant/product data cannot reveal another tenant or enable a mutation.
4. Component, API, and end-to-end accessibility tests cover keyboard-only use,
   focus restoration, labels, live status, contrast, reduced motion, 200%
   zoom, and 360-pixel layout.

### Gate C: offline lifecycle

1. A clean network-disabled signed release installs Foundation, the new Matrix
   UI, and Application PaaS from an empty root; discovery returns exactly that
   inventory and all accepted PaaS runtime checks still pass.
2. Upgrade to a release that adds a fixture second product exposes it only
   after commit. Injected failure restores the prior inventory; explicit
   rollback and backup recovery restore matching UI, API, and component state.
3. Restart, verify, status, and sanitized support evidence correlate the exact
   release and product readiness without secret, native payload, internal URL,
   or absolute path leakage.

Common generation-drift, schema, architecture, unit, vet, race, repeated,
cross-platform build, Markdown-link, accessibility, security-header,
tenant-authority, offline, upgrade/rollback/recovery, and
`git diff --check` gates pass on the same committed worktree.

## Current implementation evidence

The [independent Redis HTTPS lifecycle](https://github.com/xiak/matrix/actions/runs/49802744614) passed on
`02c434e85` in 11 minutes 58 seconds. The [pre-merge run](https://github.com/xiak/matrix/actions/runs/49800743004)
passed in 9 minutes 58 seconds. On main, the cold host installation took
58 seconds. Redis admission took 29 seconds, upgrade 9 seconds, explicit
rollback 8 seconds and safe removal 3 seconds. These timings measure the
individual operator commands on disposable runners.

The empty installation exposed no tenant offerings. The installer rejected
the wrong publisher key, admitted Redis, replayed the same installation
and rejected a stale sales command. In Chromium, an administrator activated
the service, purchased quota and created an instance. Stopping the new API
once after startup forced compensation. The operator then upgraded the
signed package from `v1.3.0` to `v1.3.1` and rolled back.
Both packages used Redis `8.2.11`. Engine data migration remains untested.

Every product command preserved control-plane container IDs, image IDs,
start times and restart counts. A signed-in user without access received 403.
Closing sales blocked a new purchase with 409. Removal with a live instance
restored the closed product. Redis returned the original protocol value
after compensation, upgrade, rollback, host maintenance and a separate
engine restart. Explicit platform upgrade, rollback and backup recovery
preserved the product database, worker and Redis containers. Termination
returned quota. After retirement the authenticated service route returned
404. Reattachment preserved the terminated record and unused quota, kept
sales closed and required explicit reopening. The final removal left
an empty directory and retained product storage. Both signed product versions
ran on the original host release before the separate maintenance exercise.

[Heavy acceptance](https://github.com/xiak/matrix/actions/runs/49804103541) passed
on the same commit in 24 minutes 33 seconds. All 29 jobs succeeded. The Go
regression selected all 162 Bazel targets. The database gates included the
independent and combined managed-service journeys, tenant isolation, IAM
enrollment and concurrent quota checks. Separate provider tests passed 18
checks across Redis, Elasticsearch, Logstash and Kibana. Only Redis ran the
independent installation lifecycle.

The standalone console export produced 29 static pages and 174 assets.
The combined export retained 75 pages and 405 assets. Go handler tests
reject product URLs in the standalone export and check its scripts for
tenant clients. The combined tests exercise application, service, audit,
DevOps, access and client-prefetch routes. The [standalone HTTPS lifecycle](https://github.com/xiak/matrix/actions/runs/49748398919)
passed on the two disposable signed releases built from `7ee03664c` in
7 minutes 6 seconds. Initial setup, upgrade and post-recovery engine restart
each passed the authenticated browser gate with zero tenant API requests,
page exceptions or server errors. The observed operations took 52 seconds to
install, 3 to back up, 49 to upgrade, 30 to roll back and 40 to recover.
The [HTTP main lifecycle](https://github.com/xiak/matrix/actions/runs/49749750620)
passed on `4f2912cad` in 7 minutes 46 seconds with the same three browser
gates and zero tenant API requests. Both runs cover an empty service
inventory. Product-bearing acceptance remains separate.

The [combined HTTPS lifecycle](https://github.com/xiak/matrix/actions/runs/49754221330)
passed on `466ac7843` in 40 minutes 56 seconds. It exercised signed
managed providers, application deployment, DevOps roles, primary tenant
revocation, automatic and explicit rollback, upgrade, backup recovery and
engine restart. Retained Elasticsearch, Logstash, Kibana and Redis passed
at each transition. This run used the built-in combined payloads.

The [Redis-only HTTPS lifecycle](https://github.com/xiak/matrix/actions/runs/49760593667)
passed on `0cbe1ff68` in 9 minutes 41 seconds. Chromium confirmed the
single authorized service and offering, no new installation action after
sales closed, continued access to the instance and quota returned after
termination. Direct Redis reads retained the original value through sales
closure, rollback, backup recovery and engine restart.

- Combined bootstrap retains its strict five-service contract. Its retained
  pre-product compatibility is the exact four-service bootstrap inventory,
  accepted solely as an equal replay of an existing `READY` receipt with the
  same installation, organization, and canonical content digest.
- Upgrade staging preserves that legacy bootstrap byte-for-byte for rollback
  and creates the installation-owned Platform credential once in its separate
  fixed secret path. A signed inventory containing `DEVOPS` additionally
  creates DevOps IAM/Audit credentials, API/worker database identities, source
  roots, private executor spool, and installation-bound purpose-separated mTLS
  material; inventories without it create none. Repeated staging consumes no
  entropy and never rotates an equal credential or certificate.
- The IAM migration replaces the Platform-only expansion with a closed
  release-service enrollment accepting canonical `PLATFORM` followed by
  optional `DEVOPS`. Purpose determines the fixed principal; no environment
  input can choose an arbitrary identity. Fresh installation first commits the
  combined five-service Foundation bootstrap and then reruns this
  migration-only boundary to enroll `service-devops`. Existing and legacy
  installations converge directly while preserving their bootstrap receipt.
  IAM API and worker roles cannot execute either enrollment or verification.
- A disposable PostgreSQL 18 integration run applied every platform migration
  twice, installed a fixed four-service legacy authority state, enrolled both
  release services twice, proved two credentials and two sanitized
  `iam.bootstrap.applied` facts, preserved the old receipt, rejected a changed
  credential, and reverified runtime schema isolation. Unit and contract tests
  also pin the accepted legacy canonical digest and reject legacy
  initialization, reordering, or mutation.
- The combined release derives its images from the closed signed product
  inventory. It keeps Application PaaS as its required first
  product and admits DevOps only in canonical second position. The fixed
  release assembler includes Application PaaS and DevOps,
  builds the DevOps API, migrator, Audit dispatcher, source fetcher, source
  observer, build worker, and executor gateway binaries into one independent
  control-plane image. The topology adds its six runtime processes, closed
  secret/data mounts, database identities, gateway route, readiness endpoints,
  and the fixed mTLS runner listener only when `DEVOPS` is selected. The
  gateway's management listener remains internal and neither it nor the build
  worker receives Docker authority; the dedicated runner remains a separately
  installed node concern owned by FEAT-009. Product discovery validates and
  projects independent PaaS and DevOps readiness observations.
- Installed-release authentication admits only the signed canonical
  productless predecessor from source commit
  `c88a84f379afcf94431e2aca7332fe6ec3136dc7`, with its fixed Docker/Compose
  floor, four-GiB space floor, schema profile, seven-image inventory, topology
  digest, and gateway configuration. New installation, target staging, and
  upgrade-candidate verification remain on the strict current product
  manifest contract.
- The current `mx` lifecycle can authenticate that predecessor, compile its
  byte-pinned nine-service Compose topology, run its three legacy migration
  verifiers without requiring the future Platform credential, and restore its
  exact Compose and APISIX inputs after failure, explicit rollback, or backup
  recovery. Backend transition tests cover upgrade plus explicit rollback;
  the configuration restoration test also passes in a network-disabled Linux
  container.
- Live product readiness is observed before the list's committed observation
  time, so a real downstream `checkedAt` is not misclassified as future data.
  Productless backup recovery streams removal of the current release-service
  functions and their exact superseded Platform-only predecessors together
  with the authenticated `pg_restore` SQL through one
  `psql --single-transaction`; restore failure cannot leave the compatibility
  cleanup partially committed.
- A fresh privileged Docker-in-Docker host with outer network mode `none`,
  Docker 27.5.1, and zero initial images, containers, and volumes completed the
  cross-version lifecycle from signed Release A
  `matrix-v0.1.0-c88a84f379af` to signed Release B
  `matrix-v0.2.0-ea4e80820e4a`. It passed old-release installation, real
  IAM/PaaS/Audit behavior, a failed candidate with automatic rollback, a
  successful B upgrade with exactly one signed Application PaaS product in
  `READY`, explicit rollback with discovery unavailable, old-backup recovery,
  application rollback and stop, bounded support leakage scans, and a restart
  of the entire isolated host followed by status and verification.
- A second clean network-disabled host completed the same lifecycle using two
  signed releases built from current commit `e2249bc`. Release A
  `matrix-v0.1.0-e2249bcdd535` installed the Foundation, Matrix UI, Platform
  API, and Application PaaS from an empty root; its first authenticated product
  read returned exactly the signed Application PaaS version and route in
  `READY`. Failed upgrade, successful upgrade, explicit rollback, backup
  recovery, application behavior, zero-leakage support evidence, and full-host
  restart also passed without falling through the legacy compatibility path.
- On this implementation slice, `go generate ./...`, `go test ./...`,
  `go vet ./...`, `go test -race ./...`, ten repeated installation contract
  runs, Linux cross-builds, and `git diff --check` pass.

This evidence closes the fixed productless-to-product-foundation compatibility
portion and the fresh-current-install portion of Gate C. Gate C remains open
until an upgrade adds a fixture second product with matching UI/API/component
behavior. The authenticated browser and accessibility evidence in Gate B also
remains open.

## Deferred

Online catalog, licensing UI, billing, self-service product installation or
removal, dynamic micro-frontends, remote
JavaScript, third-party plugins, customer-authored product manifests, product
telemetry, quota/metering foundation, and foundation-as-IaaS remain outside
this FEAT.

The costly shared boundary is owned by
[ADR-0002](../architecture/ADR-0002-product-boundary.md).
