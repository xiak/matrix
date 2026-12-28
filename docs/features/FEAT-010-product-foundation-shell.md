# FEAT-010: Private-cloud product foundation and unified shell

- Status: Standalone, combined and nine independent product lifecycles verified. Broader shell gates remain open.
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
optional `services` array lists independently admitted services eligible
for routing. During an independent product change, `pausedServices` lists
the last committed bindings of the affected runtime. An empty array marks
a transition with no prior binding in that runtime. The field is absent at
rest. Both arrays are ordered by ID and carry only `id`, `version` and
`salesClosed`. Membership or an open sale says nothing about a tenant's
rights, quota or resource health.

The API checks the mounted release against the running release identity.
For an eligible standalone host, it also validates the installation-bound
MAC on a read-only projection of the committed product journal. Every
directory read requires fresh IAM authorization and returns `no-store`.
A verified pending change keeps the committed directory readable. The
operator publishes a candidate version only after the journal commits it.
A corrupt projection or a legacy fence without committed membership
returns an error. The console discards untrusted data, shows a changing
service as read-only, and rechecks an observed transition every three
seconds for about one minute. Completion, denial or failure stops automatic
refresh. Manual refresh remains available for a prolonged transition.
Caller headers, UI configuration and service self-registration cannot add
a service. An application becomes `READY` only after each required component
satisfies its readiness contract.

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
- current product name, local navigation slot, personal inbox, user menu, readiness indicator,
  and correlation-safe global error surface;
- shared responsive tokens, accessibility behavior, and safe API client.

The switcher separates core services from authorized installed products.
Navigation groups use a short label above the first visible item. Empty
groups disappear. The avatar opens the account menu with the current name
and role. The notification bell sits between appearance controls and the
avatar. Core services and the bell both lead to `/console/messages/`.

The personal inbox belongs to the authenticated user, including when that
user administers the platform. An assumed role cannot read the underlying
user's messages or subscriptions. IAM supplies the recipient's notifications,
subscription settings and read state. The shell localizes supported event
types and renders an unfamiliar type as a generic notice without
server-supplied markup or links. Opening the bell leaves messages unread.
The bell always previews the latest messages for the recipient. The shell
discards private data on session changes, pauses updates in hidden tabs
and distinguishes service failure from a confirmed empty inbox.

The inbox keeps the authorized project navigation. Within the content
area a searchable category list becomes a picker at narrow widths.
Resource alerts, deployment results and account access expand into
individual events. Their unread counts cover the whole personal inbox.
The shared table keeps its toolbar and column headings while rows load.
IAM applies the category or event, read state, and title or identifier
search before cursor pagination. The client matches localized titles to
event types and keeps the search term out of the browser address. Pages
default to ten receipts and support twenty or fifty. A filtered read
action covers matching receipts across pages. Both the predicate and the
snapshot boundary come from the displayed list. New arrivals and
nonmatching messages keep their read state.

Selecting a subject in the table or bell opens its localized details.
Only an unread message displayed in a visible tab triggers a single
acknowledgment. The reader offers an explicit retry if that write fails.
Previous, next and related messages use the displayed page or preview.
The list keeps its rows during reading even under the unread filter.
Closing returns to the same filters, cursor and scroll position, moving
back to the nearest populated page if the last row disappeared. On narrow
screens the reader replaces the visible table while it is open.

The **Subscriptions** action at `/console/messages/?tab=subscriptions` loads
the current user's settings on demand. Resource alerts and deployment
results have independent rules. Each rule covers all currently and
subsequently authorized resources or up to 50 selections from the IAM
directory. The user sets the minimum severity and selects the inbox,
email or both. Email requires an enabled service and the user's verified
address. The console accepts no recipient address. Unsubscribing preserves
prior messages. Security and group membership notifications remain
independent of these choices.

The product section lists only authorized installed products. Application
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
The control-plane and combined exports use the same Next.js and React
frame, session, navigation, overview, account, audit and HTTP transport.
The combined entry supplies Application PaaS and DevOps routes through the
product slot. The control-plane export includes only its declared route
tree. Product code cannot extend that tree by being present in the checkout.

The console verifies the active user and account against the current IAM
session before choosing a portal. A principal with `iam.account.read` on
the account collection enters platform administration even if the same
principal holds enterprise permissions. This portal shows the enterprise
directory, installed products, platform health and permitted platform
audit. The installation's protected system account is separate from the
enterprise totals. Opening an enterprise account requires the independent
create capability. Administrators retain access to their own security and
sessions.

An independent enterprise root signs in to manage its services and team.
IAM users get a personal workspace, their tenant policy sources and the
tools available to their identity. The portal is fixed for the verified
identity. A URL, a saved navigation state or an account name cannot select
another portal. Moving from administration to an enterprise requires a
separate sign-in. This presentation rule leaves IAM grants and server-side
authorization unchanged.

The optional Keycloak managed product uses the installed service directory,
quota and instance workflow. Installing an instance alone never establishes
IAM trust. An installation administrator registers allowed OIDC or SAML
issuers and their private protocol settings outside the console. A local
tenant root can inspect its own providers at `/console/access/providers/`
and configure user sign-in at `/console/access/user-sso/`. Platform operators,
ordinary IAM users, enterprise administrators and assumed roles cannot use
these tenant configuration routes. Role SSO remains a read-only preview.

An administrator explicitly binds each provider's stable subject to an
existing eligible IAM user in that account. The UI reads the complete user
directory before editing, preserves stale bindings for inspection and
removal, and confirms the complete replacement against the observed version.
An unavailable provider or conflicting write requires a fresh selection or
read. A browser cannot supply an issuer, endpoint, key or permission grant.

Enterprise sign-in asks for an account ID and provider ID without enumerating
tenants. IAM owns protocol processing and delivers a browser session to the
existing console. The UI follows only HTTPS destinations from same-origin
IAM responses. It shows the verified sign-in source in the account menu and
uses federated logout for that session. A local-only logout reports that the
external session may remain active. Password, challenge and role-session
flows keep their existing authorities.

The standalone overview reads discovery through the current IAM browser
session. A cookie is insufficient without the matching page reference and
the sealed origin checks. An empty list is a valid result. A missing list,
an incompatible inventory or a transport failure cannot supply navigation.
Identity or organization changes discard the previous observation.

Each data component owns its loading feedback. Navigation and data reads
leave the global and page headers free of animated progress bars. Use the
shared skeletons for known layouts and a delayed local spinner for an
otherwise empty region. The full-page indicator is reserved for an empty
viewport. Progress bars represent measured values.

After the shell admits a directory, its title, query controls and column
headers stay visible through loading, filtering, empty results and retries.
The table reserves cells by column type on first load. A same-scope refresh
keeps the current rows visible and shows activity on the refresh button.
During remote pagination, the current page summary stays with its rows
and the initiating control signals the wait. A permission recheck makes
retained data read-only and removes it if access is lost. Components expose
their busy state to assistive technology and respect reduced motion.
The shared table displays empty and error feedback below the headers.
A confirmed empty result, a search with no matches and a failed read have
distinct messages. A failed read cannot establish a zero total or authorize
display of unverified rows. An empty cursor window can still offer a next
page. Platform status displays the reported health when available. A missing
observation supplies neither a health verdict nor a warning banner.

Returning through the sidebar restores the last successful table view in
the current verified session. The shell admits the destination before the
directory may display a read-only summary for up to two minutes. Enterprise,
tenant, audit, user, group, role, organization member, application and
pipeline directories recheck their own data. A changed row keeps its stable
record identifier. Background reads do not animate the manual refresh
control. A second navigation cannot commit the previous request's results.

The overview can use the enterprise list without changing its filters.
Installed products and platform status reuse the shell inventory with
independent searches. An already loaded product resource can serve the
first visit to a related directory. A return revalidates it once across
pending and committed navigation. Session rows remain with their existing
owner. Table history only identifies the successfully read window. The
inbox separates its committed filter and cursor from header previews and
invalidates retained rows when its summary changes. Only a fresh list
supplies the read boundary for a new acknowledgement.

Only the committed filters, page size and page or cursor position accompany
the displayed results. Expiring the display fields preserves that position.
An interrupted read cannot advance it. The shell keeps this history in
memory, discards it on a change of identity or authority, and removes a
failed observation. A completed or uncertain command invalidates prior
directory reads. Rejected audit discovery clears the audit view independently
of unrelated directories. A full reload starts cold. Saved labels cannot
authorize details, batch actions or mutations. Relationship directories,
credential owners and access findings can restore browsing controls only.
Reports, membership evidence, log bodies, selections, credentials, policy
documents, command receipts and edit forms stay out of table history.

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

A standalone installation can admit products in three execution groups.
Each group owns a private Compose project, database, credentials, network
and storage. They reuse the platform PostgreSQL image internally. Only an
explicitly admitted tenant service can expose a PostgreSQL offering.

| Execution boundary | Admitted service IDs | Owner of runtime behavior |
| --- | --- | --- |
| Managed services | `mysql`, `postgresql`, `rabbitmq`, `redis`, `elasticsearch`, `logstash`, `kibana`, `keycloak` | A trusted adapter executes only selected providers. Each supplier signs its own image package. |
| Application hosting | `APPLICATION_PAAS` | [Application execution](FEAT-004-compose-application-execution.md) owns deployments, placement, capacity and workload secrets. |
| DevOps | `DEVOPS` | [Repository delivery](FEAT-009-repository-delivery.md) owns source access, pipeline runs, runner identity and receipts. |

The installation trust root must authorize executable hosting, delivery
and managed adapter packages. Trust in a supplier image cannot grant
that privilege. The managed adapter uses the hosting binary in managed-only
mode. It has no application routes. Hosting has no managed bindings. The
two share the fixed PaaS IAM service principal, with separate data and
database logins. DevOps enrolls its own principal. Only the API and audit
dispatcher of each group also join the control network. Tenant instances,
the external Git provider and build sandboxes have separate lifetimes.

Each publication authenticates the active and paused bindings together
and replaces both atomically. If a directory file changes identity between
the metadata check and open, discovery can start a fresh secure read up to
twice. File policy, integrity and IAM failures cannot trigger this retry.
Credential reads retain their original behavior. During a change, the gateway returns 503 for
operations and provider callbacks targeting the paused runtime. Managed
engines share one runtime. Unaffected runtimes keep serving requests.
Successful compensation restores the prior bindings and sales policy.
The gateway resolves active bindings to fixed routes under
`/api/platform/managed-services/v1/`, `/api/platform/paas/v1/` and
`/api/platform/devops/v1/`. No package supplies a proxy target or client
code. Only the fixed DevOps source-ingress endpoint accepts provider
deliveries using the product's webhook verification. Credential changes
and runner enrollment resolve the current signed DevOps authority under
the same installation lock.

`mx platform` owns the host release. `mx product` changes the independent
bindings of a standalone host with the signed directory contract. Previous
standalone and combined installations keep their original topology and
data. A standalone release with only the managed directory must first
upgrade to an application-capable host to admit hosting or DevOps. Active
and retained products prevent a return to an incompatible host. No command
implicitly converts an existing installation.
The execution adapter supports reviewed providers only. A new engine
family needs a provider implementation and its own admission tests.

Keycloak is an opt-in managed service. Only an explicit `keycloak` binding
admits `keycloak-26.8` in `local-primary`. Its `keycloak-small` quota covers
2,000 millicores, 3,072 MiB of memory and 20 GiB of storage. The worker
resolves three distinct images from signed inventories. The product package
owns Keycloak 26.8.4. The host supplies the product endpoint and PostgreSQL
image. Each instance creates its own private database, application role,
credentials, data directory and network. No platform data or database login
is shared. This dependency does not put PostgreSQL on sale.

The local provider advertises a loopback HTTPS issuer and keeps the database
and health endpoint private. The operator must protect the bootstrap
credential and retire `matrix_bootstrap` after creating a durable administrator.
The realm administrator owns clients, external users and signing keys.
[FEAT-IAM-012](iam/FEAT-IAM-012-external-integrations.md) owns the independent
trust registration and revocation process. Disable IAM bindings before
retiring a realm. Existing installations retain their selected products
and local sign-in path without adding a Keycloak instance.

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

For hosting, closed sales preserve reads and stop operations. A live
deployment, reserved capacity, nonterminal operation, external target,
pending enrollment, active terminal or outstanding audit blocks removal.
For DevOps, close blocks new work while admitted runs may finish. Removal
requires terminal runs, settled tasks, no live observation lease and a
drained audit outbox. The operator stops producers before the product
checks all tenants. A restricted database view cannot prove retirement.
Removal retains the private data directory and credentials.

Each private project uses its own ownership labels so that platform
migration cleanup cannot claim product resources. Product changes preserve
every control-plane container. An explicit host replacement pauses the
product API and audit dispatcher before removing the old network.
After host verification, the use case restores access from the sealed
bindings, including after compensation. The original platform command
resumes an interrupted handoff. The product database
and private network belong to the execution adapter release. Platform
backup recovery restores platform state and does not rewind tenant data.

Run each product on its own cold, disconnected standalone installation.
Require an initially empty directory, rejection of an untrusted package,
exact replay, rejection of a stale change, real tenant use, failed cutover
with compensation, upgrade, explicit rollback, closed sales, IAM denial,
blocked unsafe removal and verified retirement. Keep control containers
unchanged through product operations. During platform upgrade, rollback
and backup recovery, preserve the running product database and worker.
Verify the original business data after an engine restart. Reattach the
exact retired package closed, inspect its history, reopen explicitly and
retire again. Test interrupted publication and tampering separately.
Kibana also requires a real Elasticsearch instance and must prevent its
premature removal. A development change to one provider need not run the
combined distribution.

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
4. Repeatedly read the authenticated directory during first installation,
   failed cutover, compensation, upgrade and rollback. Require successful
   reads of committed versions only, protected operations throughout the
   affected runtime, continued access to unrelated services, and automatic
   console recovery. Denial and a bad MAC must still prevent disclosure.
   The dynamic offline gate starts an authenticated Chromium reader before
   each fault, upgrade and rollback command. Require at least one successful
   observation before, during and after each change. Check the whole inventory
   and sales policy on every sample, including unaffected runtimes. Export
   only the sample counts alongside the existing browser health report.

Common generation-drift, schema, architecture, unit, vet, race, repeated,
cross-platform build, Markdown-link, accessibility, security-header,
tenant-authority, offline, upgrade/rollback/recovery, and
`git diff --check` gates pass on the same committed worktree.

## Current implementation evidence

A local Chromium comparison used the same IAM service, PostgreSQL 18 and
HTTPS gateway configuration for three rounds per build. Each round replayed
94 directory reads across a failed change, compensation, upgrade and rollback,
including 43 reads during pending changes. The installation adapter published
authenticated projections from controlled journal states. At `c0ce175eb`,
153 of 282 reads succeeded and 129 returned 503. With the directory change,
all 282 succeeded, including the 129 reads during transitions. Both builds
rejected all 45 operation probes during transitions. A separate browser run
verified first admission, the committed version after each transition and
the end of automatic refresh. This comparison covers publication and routing.
The product runtime was outside the local replay.

A separate Linux test ran four concurrent readers across 2,000 atomic
replacements per round, three rounds per variant. With the committed
directory visible but without the open retry, 1,044 of 199,074 reads
failed. With bounded retry all 208,948 reads returned a complete active
or paused snapshot. Neither variant exposed a partial or candidate binding.

On isolated host 188, `TestKeycloakRuntime` completed in 180.46 seconds.
Two tenants provisioned instances with the same installation ID. Each
reconciled a lost apply response. HTTPS discovery and SAML metadata resolved
to the correct issuer and the realm signing keys differed. A bootstrap
credential from the first instance returned `invalid_grant` and no token
on the second. Stopping the first writer, taking a cold copy, deleting the
instance and restoring it preserved its endpoint, realm signing key and
administrator login. Terminating it left the second realm intact. Both
terminations removed the respective data and credential directories.

The release builder at `ef2aac6e2` assembled and verified test-signed
Keycloak packages `v1.3.0` and `v1.3.1` with an exact predecessor link.
Verification rejected both a different trust key and the Redis product ID.
Both packages contained the same engine version. The runtime exercise
covered the managed provider directly. An engine upgrade, a complete
offline host deployment and a production release remain outside this evidence.

In an isolated Chromium run, the local tenant root used the console to
configure OIDC and SAML against managed Keycloak. A mismatched SAML subject
returned a generic failure and the session check returned HTTP 401. After
the root replaced the binding with the persistent NameID, both protocols
returned the expected tenant, member and provider. For each protocol,
reopening the group directory in a single session showed denial, access
after group assignment, and denial after removal. Enterprise administrators
and regular members could not open trust settings and sent no provider
directory requests. Both logout flows ended the Matrix session and the
next sign-in required credentials at Keycloak. A second tab also signed out
when the OIDC session ended.

Chromium exercised sign-in and logout on both UI profiles. On each profile,
the provider list, role preview, user binding editor, add dialog and
provider selector fit the viewport with touch input at widths of 320, 360
and 390 CSS pixels. The 320-pixel checks covered both Chinese and English.

The inbox feature was exercised in an isolated development environment
before integration into the main shell.

On the isolated IAM installation, separate Chromium sessions confirmed
that resource alerts respect the selected service and severity threshold.
They displayed warnings, critical alerts, recoveries, successful deployments
and failed deployments without manual refresh. A repeated event did not add
a receipt. After a stale edit returned HTTP 409, an explicit reload showed
the accepted rule. A second user in the same tenant saw no resource events.
With same-named resources in two tenants, four browser sessions saw only
their own deliveries. Cross-tenant read acknowledgments returned HTTP 404.
The isolated SMTP receiver and browser confirmed one email-only delivery,
one dual-channel delivery and no delivery after unsubscribe. The inbox
retained its history. Chromium checked the Chinese and English inbox and
subscription table at 19 widths from 320 to 1366 pixels with both mouse
and touch input. Long tenant names truncated before the bell and avatar.
The status filter remained legible and subscription actions stayed on
one line for enabled and disabled topics. On both embedded UI profiles,
Chromium verified authenticated deep links, reloads, inbox filtering
and opening the rule editor against the same IAM instance.

In Chromium the standalone and combined exports both opened details
from the bell and table against the isolated IAM inbox. Browser tests
intercepted single-read writes to preserve the test account. They checked
that the selected article was visible before each request and that revisiting
a message did not send another acknowledgment. Closing restored the filtered
second page and its scroll offset on desktop and touch screens. A simulated
network failure left the article open for retry. Component tests covered a
hidden tab, dismissal before paint, a session change, a new arrival during
reading and the last unread row disappearing from the last page.

A 53-receipt inbox was checked in two independent Chromium sessions
against an isolated IAM service. The shared table navigated ten, twenty
and fifty receipts per page. A filtered acknowledgement from the second
page marked all 26 group removals read and preserved 27 unread additions.
Both sessions synchronized the result, then a single read reduced the
remaining count by one. On the separate eight-receipt inbox, all seven
event filters, read states, title and identifier searches, the global
bell and the return from subscriptions were verified without changing
any read state. The responsive list retained one header down to 320 pixels.
Both embedded profiles preserved the selected event category and unread
state on reload. With one browser on all messages and another on resource
alerts, real PaaS deployments and health changes added six receipts. The
alert view showed one warning, one critical alert and two recoveries.
The deployment filter showed one success and one failure. A separate
recipient in the same tenant retained an empty inbox.

The [standalone product matrix](https://github.com/xiak/matrix/actions/runs/49848482460) on
[main `ec1c76977`](https://github.com/xiak/matrix/commit/ec1c769779c70783304369b5cc5d3f40963b2629)
passed all nine jobs on the first attempt. Wall time was 42m 41s including
queue time, with 35m 12s between the first job start and last job finish.
At most four jobs ran concurrently. The sum of job durations was 1h 48m 19s.
Each linked job ran on a separate disposable Linux runner. Times include
assembly, cold installation, browser and protocol checks, maintenance and
retirement.

| Product | Business record verified | Runner time |
| --- | --- | ---: |
| [MySQL](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606707349) | SQL row and engine version | 10m 52s |
| [PostgreSQL](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606706404) | SQL row and engine version | 10m 28s |
| [RabbitMQ](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606707035) | One confirmed persistent message in a durable queue, consumed and requeued | 10m 07s |
| [Redis](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606707536) | Original value via authenticated Redis commands | 10m 05s |
| [Elasticsearch](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606707212) | Original indexed document | 12m 38s |
| [Logstash](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606706886) | Authenticated HTTP event on disk and absence of the denied event | 11m 30s |
| [Kibana](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606707153) | Saved space with the original Elasticsearch instance | 16m 38s |
| [Application hosting](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606707137) | Same deployment, revision, configuration and secret digest served by the workload | 12m 32s |
| [DevOps](https://github.com/xiak/matrix/actions/runs/49848482460/job/153606706977) | Pipeline, build receipt and Gitea status receipt for the same Git commit | 13m 29s |

Each job began with no tenant services. The negative cases included a wrong
trust file, stale generation, an authenticated user with no grant, deliberate
API loss after cutover and attempted removal with live work. The installer
recovered the original package. Product changes preserved host container
identities, start times and restart counts. A separate host upgrade, rollback
and backup recovery left the product database and worker running. The tests
also restarted the native Docker engine. Each managed service had to
return the same operation and resource version on termination replay,
with both endpoint and credential reference cleared. Retirement, reattachment
with sales closed, explicit reopening and a second removal passed. The
Kibana run verified dependency order during both installation and removal.

After restart the same hosting container answered the in-network probe. Its stopped
deployment stayed stopped after reattachment. DevOps used a private Gitea
repository and a real pull request. The harness signed and replayed the
provider event twice. It verified one admitted run, signed runner enrollment,
offline Go tests and vet checks inside gVisor and one successful status
on the same commit.
The runner binary used temporary service credentials and a dedicated engine.
This exercise does not cover delivery by Gitea's webhook scheduler or
installation of a systemd unit on a separate physical node.

[Package isolation](https://github.com/xiak/matrix/actions/runs/49835932654) checked all nine signed
inventories without installing a control plane. On the implementation
commit [`d4ff64168`](https://github.com/xiak/matrix/commit/d4ff641682eb5fd4fd574be0f9bf3e7ebb50a66b)
the [combined distribution](https://github.com/xiak/matrix/actions/runs/49838429983) passed in 41m 13s and
[heavy acceptance](https://github.com/xiak/matrix/actions/runs/49840467848) passed 29 jobs in
25m 49s with all 162 Bazel regression targets selected. The only change to
that tree for the product matrix was [the browser gate](https://github.com/xiak/matrix/pull/58).

The [earlier nine-product run](https://github.com/xiak/matrix/actions/runs/49838392516) on
`d4ff64168` passed after a single-job retry. Its
[first Elasticsearch attempt](https://github.com/xiak/matrix/actions/runs/49838392516/job/153564993790)
read the original document after restart, then failed a browser read during
termination. Its HTTP status could have been inherited from an earlier
response. The [same-commit retry](https://github.com/xiak/matrix/actions/runs/49838392516/job/153594990028)
passed. The root cause remains unconfirmed. The gate now separates
transport, status, decoding and lifecycle assertions.

Product versions `v1.3.0` and `v1.3.1` used compatible data formats and unchanged engine versions. These
runs did not migrate an existing customer installation, test a database
major-version migration or publish a release.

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
- The combined installation uses a closed release-service enrollment with
  canonical `PLATFORM` followed by optional `DEVOPS`. The command selects
  a fixed IAM principal. The standalone host has separate enrollment commands
  for its trusted PaaS runtime and DevOps. Fresh combined installation first
  commits the five-service Foundation bootstrap and then reruns this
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
  observer, check reporter, build worker and executor gateway into one DevOps
  image. The topology adds its seven runtime processes, closed
  secret/data mounts, database identities, gateway route, readiness endpoints,
  and the fixed mTLS runner listener only when `DEVOPS` is selected. The
  gateway's management listener remains internal and neither it nor the build
  worker receives Docker authority. FEAT-009 owns the dedicated runner node.
  Product discovery reports PaaS and DevOps readiness independently.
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
