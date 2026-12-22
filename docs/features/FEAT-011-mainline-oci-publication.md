# FEAT-011: Mainline OCI publication

- Hosted Gitea and Zot support automatic publication for an enrolled revision.
  [FEAT-015](devops/FEAT-015-delivery.md) owns the integrated installation evidence.
  The gates below apply to the complete product.
- Target product: Matrix DevOps v0.1
- Contract: `devops.matrix.xiak.com/v1`
- Target design date: 2026-09-07
- Depends on: [FEAT-009 repository change validation](FEAT-009-repository-delivery.md)

## Outcome

Extend the proven DevOps control plane with one mainline path: a verified push
to the bound default branch selects an immutable pipeline revision, verifies
and builds the exact source into an OCI layout, publishes it through a
credential-isolated adapter, verifies the remote immutable digest, and exposes
one traceable ArtifactVersion in the Matrix UI.

This slice ends at a verified registry artifact. It does not deploy an
application, approve a release, promote between environments, scan arbitrary
package ecosystems, host a generic artifact repository, or expose registry
credentials to build code.

## Implemented delivery profile

The signed DevOps package provides `matrix-devops-mainline` on Linux amd64.
The agent runs outside the build workspace in an absolute, private directory
(0700). For [console provisioning](devops/FEAT-015-design.md#64-从空白项目启用受管交付)
the installation supplies a private connection to a hosted Gitea account
and Zot, plus an isolated compute pool. The user selects a repository,
approves its access and registers a named delivery executor. The agent and
the console user act for the same tenant and principal. The agent needs
source connection update access for heartbeats and read access to the
bound resources. Assignment requires pipeline activation authority.
Activation alone cannot sign delivery transitions.

| Private file | Scope |
| --- | --- |
| `environment.json` | Unassigned capacity. Contains `gateway`, `registry`, `runnerSocket`, tenant `scope`, `sourceConnectionId` and the account connection's `source` specification. The optional `registryGrantRoot` and `starter` are [hosting inputs](FEAT-012-paas-continuous-delivery.md#implemented-delivery-profile). No executor name, Git repository, Zot repository, project, pipeline, application or deployment is supplied here. |
| `pool.json` | Generated once after explicit user authorization or supplied by an existing operator-enrolled installation. Loopback `gateway` and `registry` origins, absolute `runnerSocket` and one `profile`. The profile includes `id`, `scope.tenantId`, empty `publicKey` (derived locally), Gitea `source` and `binding` specifications, `registryPin` (SHA-256 of the certificate PEM), a `repository` under `team/` and an optional [hosting target](FEAT-012-paas-continuous-delivery.md#implemented-delivery-profile). No project, build input, pipeline, revision or commit is assigned here. |
| `hook-token` and `webhook` | Gitea hook management token and shared secret for the private relay path. The agent rechecks the active binding before configuring the hook. The console receives neither secret. |
| `request.json` | The agent freezes the origins, socket, `destination` and optional `target` after assignment. The destination records tenant scope, project, pipeline, active revision digest, Zot certificate pin and repository. An omitted `package` selects the module root. A named entry selects one `./cmd/<name>` package. Existing operator-enrolled installations supply this file directly. Neither path accepts a run or commit selector. |
| `signer` | Private Ed25519 seed encoded as 64 hex digits. Only its public key is enrolled. |
| `gateway-token` and optional `gateway.crt` | Matrix access to the successful run, its pipeline, repository binding and source connection. Plain HTTP is restricted to the local installation's loopback gateway. |
| `git.crt` and `fetch` | Instance-bound public leaf and read-only Git token. The operator route and the private source-network route must refer to the same Gitea instance. |
| `registry.crt`, `registry-reader` and `registry-writer` | Pinned Zot endpoint and separate identities. The agent pins the certificate during discovery and copies the reader credential into the scoped worker grant after target verification. Only the trusted publisher reads the writer credential. |

The agent discovers Gitea repositories with the linked identity and checks
the public endpoint against the certificate pin. Only repositories owned by
the linked account with pull, push and admin access are eligible. Discovery
requests up to 50 entries and rejects an incomplete page with more results.
A signed observation identifies the catalog reviewed in the console.
The agent independently derives the same profile before acknowledging
the user's decision. The browser never sets a source URL, hook destination,
provider token, private key or socket path.

A [shared pool](devops/FEAT-015-design.md#65-共享执行器池) multiplexes
these approved routes. The first route retains its original files on upgrade.
Each additional route stores its own `pool.json`, `request.json`, workspace
and publication journal under `route-<profile digest hex>`. The agent reads
provider credentials and the signing key from the account directory.
Isolated builds receive only the current source snapshot and selected build
package. For [dedicated nodes](devops/FEAT-015-design.md#66-专属节点调度与故障接管),
`environment.json` also specifies `workers.address`, `workers.namespace` and
`workers.nodes`, a list of names and enrolled SPIFFE identities. The publisher
uses `pool-server.crt`, `pool-server.key` and `pool-runner-ca.pem` from its private
account directory. It accepts only the current ticket's result from its
assigned certificate. No worker can publish, sign or deploy.

The [private cloud pool](devops/FEAT-015-design.md#67-跨主机调度与私有云执行器)
additionally sets `workers.hostDirectory` on the publisher. The installation
owns that absolute, symlink-free, private directory (mode `0700`) on Linux.
Its fixed files are `kernel`, `initrd` and `image.raw`. Each configured name
has a private subdirectory with `owner` (the tenant-scoped runner ID without
a newline) and `seed.raw` (a read-only disk carrying this slot's client
material and trust anchors). Files are accessible only to the owner.
The guest boots with its own writable overlay, reads the firmware UUID into
`MATRIX_DEVOPS_RUNNER_MACHINE_ID` and initializes private workspace and
journal directories. The installation provides KVM, QEMU, network isolation
and host capacity for the permitted concurrency. Omit `hostDirectory` for
operator-managed nodes.

All inputs are private regular files. Keep the directory and its receipts
outside the source tree. The operator must preserve it across retries. The
agent reads the matching run through the gateway, requires its active
revision and ready bindings, and verifies the merged PR through Gitea.
The current protection must disable direct pushes, dismiss stale reviews and
require at least one independent official approval on the exact head. Incomplete
review pages are rejected. The actual default-branch tip must match the
merge commit and its two ordered parents must match the verified base and
head. Squash, rebase and an intervening mainline commit require new evidence.
This is a post-merge check. Administrative bypass prevention and enforcement
on every provider write path remain separate acceptance work.

The fixed offline toolchain runs tests, vet and compilation in separate
networkless sandboxes. Selecting a build package only changes compilation.
Tests and vet still cover `./...` using vendored dependencies. The only input
mount is the read-only source tree.
The published image has one fixed executable, no base image and a numeric
non-root user. The operator process rechecks source and authority before
recording a local write-once intent. It verifies the config, layer and
manifest bytes by digest through the reader before recording a confirmed
`artifact-*.json`. A conflicting build or damaged receipt fails closed.

Native Gitea deliveries use a fixed private relay for one tenant and source
connection. The API verifies HMAC over the original request and retains only
normalized fields and digests. A merge and default-branch push may arrive in
either order. Both must follow enrollment and a successful original MR check.
Acceptance matches repository, number, head, prior base, resulting commit,
revision and binding. A replayed check cannot create another publication.

The tenant-scoped ledger stores signed, versioned transitions. A worker can
claim a failed or expired attempt up to three times in total. One transaction
appends the final transition and verified ArtifactVersion. Acknowledgement loss
can replay the same transition. The read endpoint returns the latest 24 checks,
eligible merges and artifacts per pipeline. Only the latest eligible merge is
considered by the watcher, and the provider must still confirm the tip. The
local journal protects interrupted writes. External Audit outbox integration
for these transitions and retention coordination remain separate gates.

## Boundary and ownership

| Concern | Owner |
| --- | --- |
| MAINLINE event/run policy, artifact destination binding, immutable ArtifactVersion, provenance correlation, and UI projection | `delivery` |
| OCI image construction without publisher credentials | `BuildExecutor` adapter |
| Registry authentication, push, digest observation, and receipt | `ArtifactPublisher` adapter |
| OCI blob/manifest storage and retention | Connected OCI registry |
| Authorization decisions and immutable facts | `iam` and `audit` |
| Runtime artifact availability and deployment | `apphosting`; unused by this slice |

Delivery stores metadata and evidence, not OCI layers. It cannot read registry
storage directly, issue a pull credential to untrusted build code, or mutate
Application PaaS state.

## Resource and pipeline extension

| Resource | Mutability | Purpose |
| --- | --- | --- |
| `ArtifactDestination` | Spec/status versioned | Tenant-bound OCI registry/repository identity, health, retention class, and publisher secret reference. |
| `ArtifactVersion` | Immutable | Exact repository locator, OCI manifest/index digest, source snapshot digest, commit, PipelineRevision, PipelineRun, builder identity, build-profile digest, bounded provenance digest, publish receipt, and creation time. |

Artifact tags are display/search aliases only. They are never accepted as
ArtifactVersion identity or as a later deployment input. Equal publication of
the same expected canonical content returns the existing version; a different
digest or evidence under the same deterministic command conflicts.

An activated MAINLINE revision contains a trusted, closed workflow:

```text
RECEIVE -> FETCH -> VERIFY -> BUILD -> PUBLISH -> CONFIRM
```

The build stage receives an exact content-addressed source snapshot, a
digest-pinned builder profile, bounded non-secret build arguments, resource
limits, and an output contract for one OCI layout. It cannot push, load an
image into an application runtime, select a mutable base-image tag, request a
host socket, or return a provider-native object.

The publisher alone resolves a narrowly scoped write credential. It validates
the OCI layout, layer and configuration digests, media types, repository
boundary, maximum size/count, and expected command identity before upload.
After publication it reads the remote manifest by digest and proves byte/digest
equality before committing ArtifactVersion.

## Product experience

**Artifacts** appears in DevOps navigation only when this FEAT is installed.
The pipeline detail adds MAINLINE trigger and artifact destination without
changing CHANGE run behavior. A mainline run keeps exact commit, pipeline
revision, builder, destination, and digest visible across its stage timeline.

The artifact list is organized by DevOps project and repository, with safe
filters for pipeline, branch display value, commit, digest, and time. The
ArtifactVersion detail shows:

- immutable digest and copy action;
- exact source event/commit, source snapshot, PipelineRevision, and PipelineRun;
- builder and build-profile identities;
- normalized OCI platform/media metadata and bounded provenance verification;
- publisher receipt, Audit correlation, and registry observation time;
- an explicit **Not deployed** state until FEAT-012 creates a PaaS handoff.

Mutable registry tags, native registry errors, credentials, internal endpoints,
raw provenance documents, and arbitrary annotations are not rendered. Missing,
changed, or inaccessible remote content is a visible failed verification, not
silently replaced by a prior artifact or latest tag.

## Workflow and failure behavior

1. MAINLINE admission verifies the provider push and proves its branch is the
   RepositoryBinding's current trusted default branch before selecting the
   exact commit and active revision.
2. Each external effect uses deterministic intent, lease/fence, bounded
   deadline, receipt, and observe-before-retry behavior. Build retry starts a
   fresh isolated environment; publish retry first observes the expected
   remote digest.
3. ArtifactVersion commits in the same tenant transaction as the successful
   confirmation transition and sanitized Audit outbox fact. A run cannot reach
   `SUCCEEDED` without a verified remote digest.
4. Cancellation stops future stages and requests executor cancellation. A
   partially uploaded artifact remains unaccepted until confirmation; cleanup
   is registry policy, not proof of rollback.
5. Missing output, mutable base resolution, unexpected layer/media type,
   digest mismatch, changed receipt, unavailable registry, quota exhaustion,
   or unverifiable remote state fails closed or enters bounded reconciliation.
   No prior/default/latest artifact fallback exists.

## Security, quota, and retention

- Build and publisher identities, credentials, networks, and processes are
  separated. Registry credentials can write only the bound tenant repository
  and cannot list or mutate another destination.
- Egress permits only the activated dependency profile during build and the
  exact registry during publication. Redirects and DNS/endpoint changes are
  revalidated against installation policy.
- Per-tenant concurrent builds, CPU/memory/disk/time, input/output bytes,
  layer count, registry requests, stored metadata, and publication rate are
  bounded and observable.
- ArtifactVersion metadata is retained under one declared policy independent
  from registry garbage collection and ephemeral executor cleanup. Remote
  absence never deletes historical Audit or run evidence.
- UI/API/Audit/support surfaces redact credentials, build environment,
  native errors, raw manifests/provenance, internal endpoints, and absolute
  paths while retaining canonical digests and safe reason codes.

## Incremental acceptance

### Gate A: contract and domain

1. Strict Go/OpenAPI contracts and examples cover destinations, MAINLINE
   policy, build/publish results, ArtifactVersion, pages/cursors, and safe
   failures; unknown fields, mutable-only identity, unsafe media, oversize
   data, and provider-native payloads fail closed.
2. Domain tests prove default-branch admission, immutable binding, exact
   source/profile/output correlation, artifact equality/conflict, no fallback,
   state transitions, cancellation, reconciliation, quota, and retention.
3. PostgreSQL tests prove tenant-leading keys, forced isolation, separate
   API/worker roles, deterministic publication commands, current fencing,
   immutable ArtifactVersion rows, and no registry/PaaS cross-write.
4. Architecture and secret-flow tests prove build code cannot construct or
   receive an ArtifactPublisher, registry credential, PaaS client, host socket,
   or provider-native configuration.

### Gate B: real source-to-registry slice

1. A real local source-provider fixture emits a signed default-branch push;
   exact source is fetched and an isolated real builder produces one OCI layout
   from digest-pinned inputs.
2. A real pinned OCI registry accepts publication through the separate adapter.
   Matrix re-fetches by digest, records one immutable ArtifactVersion, and
   correlates source, run, builder, publication, and Audit evidence.
3. Registry outage, lost response, duplicate request, changed remote content,
   wrong repository, oversize/layer attack, mutable base, cancellation, worker
   death, stale fence, and credential revocation pass fail-closed and
   observe-before-retry tests.
4. Malicious build code cannot obtain the publisher credential, reach the
   registry write endpoint directly, load an application runtime, escape the
   executor, or forge accepted artifact evidence.

### Gate C: UI and offline lifecycle

1. Through APISIX and the real platform UI, an authorized user activates a
   MAINLINE revision, observes all six stages, opens the exact
   ArtifactVersion, and follows source/run/Audit correlations. Tenant, role,
   empty/loading/error, mobile, keyboard, and accessibility cases pass.
2. A clean network-disabled release starts the declared builder integration
   and local pinned registry fixture from included artifacts, completes
   source-to-registry publication, and performs no pull, online build, or
   package-manager fetch.
3. Restart, backup, upgrade, failed-candidate rollback, explicit rollback,
   recovery, and support evidence preserve the correct immutable metadata and
   never relabel an unavailable or mismatched registry artifact as verified.

Common generation-drift, schema, architecture, unit, vet, race, repeated,
real-runtime, cross-platform build, Markdown-link, donor-dependency,
tenant-authority, vulnerability, license, and `git diff --check` gates pass
on the same committed worktree.

## Deferred

Application deployment, release approvals, environments, promotion, canary or
blue/green strategy, arbitrary package formats, registry administration,
artifact mutation/deletion UI, vulnerability-policy engine, keyless signing,
SBOM policy, persistent caches, multiple outputs, and CODING artifacts remain
outside this FEAT.

Product boundaries are owned by
[ADR-0002](../architecture/ADR-0002-product-boundary.md); donor and CODING
product-reference evidence remains in the
[FEAT-009 adoption review](../adoption/FEAT-009-repository-delivery.md).
