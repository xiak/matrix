# FEAT-007: Control-plane console and managed-service activation

- Status: In progress
- Target release: Matrix PaaS Phase 2
- Target design date: 2026-08-26
- Console API contract: `ui.matrix.xiak.com/v1`
- Managed-service API contract: `managedservice.matrix.xiak.com/v1`

## Outcome

Deliver an authenticated browser control plane in which an organization user
can enter with a login name and password, inspect the platform, activate a
bounded quota for one of the published managed products, and install that
service into an operator-configured local region. The same accepted release
must carry the UI, managed-service authority, fixed product artifacts, local
provisioners, and real-runtime evidence; a visual mock or browser-only order is
not acceptance.

This is the smallest enterprise target for the requested public-cloud-style
console. The current candidate contains seven code-owned offerings—PostgreSQL 18,
MySQL 8.4, Elasticsearch 8.19, RabbitMQ 4.1, Logstash 8.19, Kibana 8.19 and Redis 8.2—on
one thin infrastructure profile. Their acceptance boundaries are recorded
in the product onboarding slices below. It does not invent payment, invoices,
public-cloud credentials,
caller-selected images, provider-native specifications, or a generic provider
schema beyond those real implementations.

## Product journey

1. The browser loads the independent Matrix control console through APISIX.
2. A user logs in with only `loginName` and `password`. IAM derives the
   organization and returns one opaque session plus the non-secret
   password-change requirement. Primary-account and subaccount entries switch
   inside the same login card. Subaccounts use one `username@account-alias`
   (or `username@organization-id`) field plus password; no separate tenant
   selector, email verification, DNS resolution, or preliminary user lookup is
   introduced. A first-login user must replace the initial
   password in the same memory-only session before entering the console;
   there is no post-login organization selector, JWT, external identity provider, or
   social-login branch.
   An already authenticated User can change only their own password from the
   existing personal-security content page. The shared password form defaults
   to `revokeOtherSessions=true` and allows an explicit false only for this
   ordinary flow. Required first-login replacement exposes no such choice and
   always submits true. No Account or Session selector is accepted. Successful
   self-service replacement stays in content and retains the submitting
   Session; other Sessions are server-owned and the UI invents no revocation
   count. Complete valid receipts alone establish success. Rejections and
   unknown/malformed responses never navigate or claim completion. Passwords
   remain in form memory and clear after submission or owner replacement;
   dirty/busy navigation uses the shared leave protection. UNKNOWN prevents a
   replacement write in the same Session and directs normal re-login, not
   credential replay or a fabricated completion lookup. This does not add an
   administrator reset, email/phone login, recovery factor or mandatory MFA.
3. The authenticated console shows an overview, service catalog, quota,
   service installations, and local-region configuration allowed by the
   user's fixed IAM role.
4. The catalog exposes `postgresql-18`, `mysql-8.4`, `elasticsearch-8.19`,
   `rabbitmq-4.1`, `logstash-8.19`, `kibana-8.19` and `redis-8.2`, each with a
   server-owned artifact and installation policy. Products without a real
   implementation are absent rather than rendered as disabled promises.
5. A user activates one allowed quota shape. This is a durable product
   entitlement, not a simulated monetary payment. The request accepts no
   caller price, currency, discount, invoice, or payment result.
6. A user selects an active quota and an eligible local region, names the
   service, reviews the exact resources, and submits an idempotent installation
   command.
7. The managed-service authority reserves quota atomically, invokes the fixed
   provisioner for the selected offering asynchronously, and exposes normalized
   progress. A failed installation cannot silently consume or duplicate quota.
8. The ready result exposes a stable service endpoint and an opaque
   platform-owned credential reference. Passwords, machine credentials,
   Docker details, host paths, and provider-native errors never enter the UI
   response, Audit event, or support evidence.
9. Logout revokes the IAM session before the browser forgets it. The bearer
   credential otherwise exists only in page memory and is never placed in a
   URL, cookie, local storage, session storage, log, or rendered DOM.
10. The access-control view shows the current tenant and login identity, and
    provides real tenant-scoped subaccount creation, direct user-policy
    attachments, status, and password reset. Its user-settings section allows an organization
    administrator to set/change the separate primary-account login alias and
    shows the stable account ID and both qualified-login forms. Only the
    bootstrap-bound administrator sees tenant
    account opening. IAM owns the account rules and acceptance in FEAT-006;
    this view preserves the existing provider/repository/scene/renderer chain,
    semantic themes, accessible keyboard controls, and memory-only secret handling.
    Switching the anonymous login mode clears password/error state. The child
    identifier input is text, not HTML email, and accepts the IAM-qualified
    identifier grammar. No test fixture or local state substitutes for an IAM
    result, and unavailable backend capabilities are never shown as success.
    The view separates the resource-owning account identity from the current
    operator. The user directory presents the protected primary identity and
    IAM subusers as different identity types, not independent tenants. Creation
    defaults to no business authorization. Live permission management reads
    current, unretracted direct `USER` policy attachments and separate tenant
    and installation policy directories. It never derives management authority,
    identity type or effective access from a policy or role display name.
    Policy-list metadata is a management snapshot, not policy content, a list
    of affected subjects or an authorization decision. Tenant and installation
    directories are independently authorized: a 403 removes only that section.
    An unavailable or invalid LIVE collection clears its own rows and command
    snapshots and exposes a source-specific read retry, not an empty directory
    or a whole-scene failure. The mandatory current-identity read remains
    strict and a current-session 401 expires that Session. No failed read
    substitutes preview data. Direct attachments are labelled as direct-only;
    their absence does not establish the absence of inherited or effective
    access. Attach and revoke commands bind exact policy/attachment
    resource versions, and a changed directory version requires reselection.
    The service opens an overview followed by bookmarkable user, group,
    policy, role, role-SSO, user-SSO, federated-account, API-key, login-session,
    user-settings and tenant-management workspaces. These use grouped service-local
    navigation, not another global product menu or a long top-level tab bar.
    Login-session management is intrinsic to the authenticated user and does
    not require user-directory authority. It lists only that user's active
    opaque login sessions, identifies the exact current session, uses normal
    logout for the current session and an idempotent revoke command for another
    session. An unknown revoke outcome retains the original credential,
    caller-session, target-session and request ID only in provider memory so an
    explicit retry cannot create a second intent; a new login clears it. The UI
    never presents a session as a physical device, recent activity, source IP
    or proof of online status, and it explains that ending a login session does
    not delete resources, revoke independent API keys or stop accepted work.
    An optional repository capability supplies the extended MOCK workspace.
    Its account-scoped data is isolated from the live IAM adapter and never
    grants real permissions. The live adapter has no such capability and
    renders an explicit unavailable state instead of inventing success.
    Preview workflows cover group membership and inherited policies; custom
    policy visual/JSON editing, versions and associations; role trust,
    session duration and console access; SAML/OIDC provider configuration,
    role mappings and user SSO; enterprise-directory visibility and member
    import; subuser key creation, status and deletion; password/session
    configuration; and allowlisted credential/security reports. The overview
    presents report evidence before export and distinguishes review,
    configured, not-applicable and unknown states; missing authenticator or
    activity evidence is never projected as false or safe. Referenced
    objects cannot be deleted, system policies cannot be changed, and keys
    must be disabled before deletion. A generated key secret is explicitly
    nonfunctional, displayed once, and excluded from stored workspace state
    and reports. Browser reload or sign-out resets preview data.
    Federated-account provisioning models enterprise members separately from
    SSO: importing a visible member creates an ungranted preview subuser,
    without installing an app, scanning a QR code, inviting a person or
    connecting a real corporate directory. These are Matrix-owned preview
    workflows, not a claim of external-provider feature or authorization
    compatibility.
    Product authorization definitions are server-owned capability metadata,
    not tenant-managed IAM objects and not grants by themselves. Product teams
    own their declarations from Product management; IAM owns trusted
    validation, immutable publication, revision and digest governance; tenant
    administrators only consume published definitions while authoring and
    attaching policies. The policy editor consumes one exact product-profile
    revision and digest to present stable action keys, declared authorization
    targets, resource shapes and trusted condition sources. A create action's
    optional result resource kind describes the resource produced on success;
    it never replaces the parent, instance or collection resource against
    which IAM authorizes the request. `callingService` constrains the
    authenticated calling service and is not a service role or delegated grant.
    Unavailable or unknown capabilities fail closed and never become wildcard
    access. Publishing a policy fixes the resolved action set, so later catalog
    additions cannot silently expand an existing policy. The isolated MOCK
    adapter may demonstrate this interaction, but the live console must not
    invent a catalog response or expose tenant publish, disable or registration
    controls before IAM owns a fixed query and lifecycle contract. Operators
    reach read-only permission definitions contextually from policy authoring.
    The isolated DEV experience may separately show an internal Product/IAM
    onboarding workspace under Platform management so those teams can review
    declarations, PEP evidence and release gates before an API exists. That
    workspace reuses the same catalog presentation, is absent from LIVE
    navigation, keeps every gate unverified or unavailable, and cannot create,
    validate, approve or publish anything. A real Product-management publisher
    workspace remains deferred until that authority and API exist. Product-owned
    permission inventories and contextual editors remain Matrix contracts; the
    console does not copy an external provider's object model, identifiers or
    visual system. Account aliases and qualified login likewise remain owned by
    the accepted Account contract.

## Shared console interaction system

The same Xiak controls serve the standalone control plane and the full product
shell. Keep the native 125% scale, existing information hierarchy, diagnostic
states, responsive navigation and theme choice. Include keyboard, touch,
reduced motion and forced colors in each interaction. A theme switch must
also reach a menu opened from a dark shell in a mixed workspace.

### Page and interaction inventory

[Source inventory](../../app/ui/platform/_frontend/scripts/inventory-ui.mjs)
emits every non-test TSX render owner with its JSX call sites, event and
state properties, explicit keys and stylesheet references. Stylesheets list
selectors, transitions, animations and responsive conditions. This is static
coverage, including guarded branches. It does not imply the user is allowed
to enter a branch or that a callback ran. Route wrappers delegate to layouts.
Use the route and scene below to interpret the inventory.

| Surface | Composed controls | Business states and actions |
| --- | --- | --- |
| Root, restore, enrollment, recovery and not-found | Brand, account tabs, password fields, menus, feedback, action | Sign in, reveal, switch identity, challenge, recover, retry, return. Clear sensitive data on unmount. |
| Overview, messages and all shell routes | Header, service directory, regional scope, search, shortcuts, sidebar, inbox, account menu | Open, filter, select, mark read, favorite, change theme or language, leave role and return focus. A full directory covers the previous workspace immediately. |
| Catalog, regions, quotas, installations and seven product directories with overview, specifications, instances and quotas | Cards, metrics, directory table, detail panel and confirmation | Scope to region, order, inspect, grant, unbind, terminate, retry reads and reconcile unknown commands. |
| Applications, resources and operations | Filters, tabs, tables, timeline, progress and review | Inspect versions and placement, change configuration and tags, deploy, recover or roll back. Retain focus on return. |
| Access overview, users, groups, roles, tenants, keys, sessions and creation routes | Selectable table, pagination, transfer, steps, wizard, dialog | Search, select a page, inspect direct and inherited grants, acknowledge, submit once, resume drafts and resolve unknown outcomes. |
| Policies, configuration, language, service authorization, role access, profiles, federation, SSO, diagnostics, analysis, reports and settings | Editor, disclosures, evidence links, review, read boundary | Expand details, check evidence, manage trust, step up, leave safely and handle denied operations. |
| Audit, logs with search, topics and collection, monitoring with health and alerts | Toolbar, identifier, table, status, empty and loading feedback | Filter, inspect, verify a range, reset obsolete results and retry. |
| DevOps, pipelines and environments in both installations | Product workspace, enrollment, native project and repository choices, pool choices, delivery console | Activate, grant, bind, size a pool, track execution, deploy and roll back. Keep native values, form validation and disabled fieldsets. |

### Stable navigation and first paint

For the standalone and combined consoles, resolve the module title and the
return destination from the route before loading data. The banner owns the
module name. Keep one focusable H1 in the workspace. A detail, wizard or
explicit local command can require its own row. A pending session, directory
read or lazy module must never insert an extra title or command row. A public
route label conveys no permission to add a shortcut or enable an action.

In the authenticated console the destination renderer owns its entire frame.
While the router is waiting, signal a busy link and keep the committed
sidebar, banner and inactive content together. A product must never project
the portal or another product from its own menu definitions. A return to the
portal must replace the menu once, including on a delayed route or Back.

In an authenticated console, the persistent layout renders the registered
workspace. Use [Next's native history integration](https://nextjs.org/docs/app/getting-started/linking-and-navigating#native-history-api)
for these client-owned routes. An accepted selection updates the address
without waiting for a server component request. Preserve browser gestures
and guard unsaved edits before changing history. Use the selected menu item
for immediate feedback, independently of data subscriptions. Keep the top
edge of the content viewport stationary without a loading stripe or fade.
Following the [Ant Design](https://ant.design/components/skeleton/) and
[Semi Design](https://semi.design/zh-CN/feedback/skeleton) skeleton patterns,
show the destination's stable structure on first load. Reserve the space
for known controls and announce pending optional reads without inserting
rows. Keep authorized content in place during same-scope refreshes.

An installed product can own a nested selection in the same sidebar slot.
DevOps records its registered page in `tab` on both entry points. A page
change within a workspace keeps the authorized directory mounted. Only
scoped history can hint at the chosen project or change. Resolve the
project again on reload, ask for a choice on an ambiguous shared link and
check each protected read. Back and Forward restore the corresponding
selection. Verify that a new identity cannot inherit a project choice.

Keep MATRIX typography, icons, colors and the shared sidebar component.
Use [GitLab's workspace navigation](https://docs.gitlab.com/tutorials/left_sidebar/),
[Ant Design's separate selection and expansion state](https://ant.design/components/menu/)
and [Ant Design Pro's permission-aware menus](https://beta-pro.ant.design/docs/advanced-menu/)
as interaction references. Verify these behaviors in the MATRIX shell at
desktop and mobile widths.

The workspace owns the menu. Account capabilities and available products
determine its groups and their order. Child routes inherit their workspace.
Selecting a personal page, an IAM directory or a detail changes the active
item while preserving rows, scroll position and expanded branches. A deep
link may expand its parent. Show accepted navigation immediately on an
existing link and keep `aria-current` on the committed page until the
destination takes over.

The portal and registered products share the `@ui/xiak` `Sider`. The shell
supplies the home or return link, routing, unsaved-edit checks, collapse
state and mobile drawer. The sidebar keeps the first link and desktop
collapse control fixed, separated from the scrolling menu by dividers.
On pointer devices the scrollbar appears on hover. All workspaces share
row typography, icon spacing, keyboard controls and compact flyouts.

The active product publishes a `SiderMenu` through `Sider.MenuContext`.
Supply authorized actions with stable IDs, labels, icons and selection
state. A flat menu can group adjacent actions with `group`. For two levels,
use `outline(locale)` to group children by action ID. The sidebar omits
missing actions and empty sections. Only explicitly planned children
without an action can appear as unavailable. Update the menu when access
changes and publish `null` on cleanup. Discard contributions when the
product or identity changes. Check permissions on the server for every
protected read and command.

Measure click-to-selection feedback independently of content readiness.
With a delayed route, the authorized target must show feedback while the
current page remains committed. Switching among children of the same product
must not request the account identity or product inventory solely to rebuild
its navigation. Verify that navigating away and returning to that product
does not revive an old callback or a previous user's actions.

Mount a collection's search, actions and column headings in their final
positions. Place loading feedback inside the changing region. An announcement
without visible content must not occupy a flex or grid track. Preserve focus,
history and form state on revalidation. Remove unverified business data on
loss of access.

Verify cold entry, menu navigation, refresh and Back, including delayed or
denied reads. For a fixed viewport and navigation mode, compare the workspace
origin on each painted frame from first render through readiness, including
frames immediately after input. Allow at most one CSS pixel of rounding.
Measure the sidebar row, its icon and its label independently on round
trips from home to personal sessions and the product directory. Check
node identity as well as position under unchanged permissions. On first load,
publish ordered groups together when the earlier product group is known.
The home link and page content remain independent. Keep the same authorized
menu during a same-session recheck. A pending read cannot grant
entry to a product or keep a link after denial, sign-out or a scope change.
Check the search field and table header separately. A deliberate view change
with a return action, user expansion or scroll restoration has its own layout.

### Composition and acceptance

1. Basic controls own typography, color, focus, sizing, pointer feedback,
   native form behavior, icons and progress. Use semantic tokens from the
   current surface. Preserve visible labels and match text with its background.
2. Compositions own selection, overflow, close and focus return, validation,
   empty and loading layouts. Compose the existing public controls in
   `@ui/xiak`. A spinner indicates the submitting action only. A disabled
   sibling or an unavailable permission is not an in-flight operation.
   Use `Wizard.Page` for dedicated single-step and multi-step forms. Replace
   the list and its toolbar while editing. Share the return link, heading,
   form layout and actions. Supply progress only for multi-step forms.
   The feature owns the active step, validation and return destination.
   Start with the business fields. Generate technical identifiers for
   users and offer overrides in `Wizard.Options` only for fixed external
   references. Use `FormField.Group` to pair related, short fields. Below
   32rem of available group width, the pair stacks in reading order.
3. Business components own terms, permissions, requests, navigation, command
   recovery and cancellation in their feature. Keep API calls and domain
   decisions out of shared controls. Use the same table actions and choices
   in identity, audit, managed products and delivery.
4. Motion is a shared interaction contract across the three levels.
   [Semi states](https://semi.design/zh-CN/basic/button),
   [tabs](https://semi.design/zh-CN/navigation/tabs) and
   [overlays](https://semi.design/zh-CN/show/modal) inform the review.
   Use short feedback for controls and a separate timing for surfaces.
   Animate transforms and opacity for movement. Avoid per-row entrance
   sequences, layout polling, forced delays on navigation and hidden
   interactive copies. Reduced motion keeps the final state and busy signal.

Use the [shared size tokens](../../app/ui/platform/_frontend/src/styles/tokens.css)
for single-line controls. Buttons, inputs and selects have small, default
and large sizes. Toolbars align adjacent controls at the default height.
An icon button has a square target. Text buttons size to their label and
can grow when translations wrap. Separate controls by 8 CSS pixels at
the default zoom. Joined search actions and segmented choices share an edge.

| Viewport at default font size | Minimum heights in CSS pixels (small / default / large) | Search width limit |
| --- | --- | --- |
| 1600 and wider | 32 / 36 / 44 | 360 |
| 1200–1599 | 28 / 32 / 40 | 320 |
| 768–1199 | 28 / 32 / 40 | 280 |
| Below 768 | 44 / 44 / 48 | Available row width |

Coarse pointers use the touch heights at every width. Containers can wrap
actions or stack fields earlier to fit sidebars, drawers and long labels.
Check both sides of each breakpoint, focus visibility, touch targets and
clipping at 320 CSS pixels. Measure the visible field including its border.

Verify both static distributions, all themes on workspace and shell, keyboard
and focus recovery, narrow screens, state changes while requests are pending,
lightweight rendering and the production export with preview disabled.
An isolated preview is explicitly selected by `NEXT_PUBLIC_MATRIX_UX_PREVIEW=1`.
The `xiak.base` reset remains below component styles regardless of route chunk
order, including for an anchor styled as a primary action.

### Component review and performance contract

The review covers all 48 public components of `@ui/xiak`. The linked Semi
patterns are comparisons for similar use cases. An equivalent MATRIX outcome
can use a native element. A static surface should stay still. Only the control
whose state changes supplies motion.

| Public components | Appearance and interaction to verify | Motion and interruption |
| --- | --- | --- |
| App, Layout, Brand, Sider | [Navigation](https://semi.design/zh-CN/navigation/navigation) keeps the active area distinct, separates workspace and shell colors, and preserves named links in compact navigation. | Fade the resize affordance. Keep the brand and frame still. |
| ContentLayout, ContentPage, Card, PanelSections | [Layout](https://semi.design/zh-CN/basic/layout) reserves a stable heading and groups actions with their owning panel. Check reflow, return navigation and pending command availability. | Preserve the visible frame while preparing a destination. |
| Typography, Statistic, Badge | [Typography](https://semi.design/zh-CN/basic/typography) distinguishes labels, values, status and identifiers. Long values remain readable. Only linked metrics enter the tab order. | Give links hover and focus feedback. Keep status text stationary. |
| Button, FormField, Input, TextArea, PasswordInput, SearchInput | [Controls](https://semi.design/zh-CN/input/input) preserve name, field description, validation, focus, native form and IME behavior. Check clear, reveal, submit, disabled and retry states. | Short border, focus and press feedback. A busy button keeps its label. |
| NativeSelect, Select | [Select](https://semi.design/zh-CN/input/select) distinguishes the committed value, focused choice and unavailable options. Verify wrapping, typeahead, Home, End, Tab, Escape, outside press, reset and a dialog portal. | Native choices retain system behavior. A custom list opens visibly at the selected enabled choice or first enabled fallback. Closing releases it immediately. |
| Radio, RadioGroup, Checkbox, TagEditor | [Radio](https://semi.design/zh-CN/input/radio), [checkbox](https://semi.design/zh-CN/input/checkbox) and [tag input](https://semi.design/zh-CN/input/taginput) preserve exclusive, mixed, removable and limit states. | Selection changes within the control. Adding a pair does not replay previous rows. |
| Table, TableSelectionCell, TablePagination, TableActions, TableToolbar | [Table](https://semi.design/zh-CN/show/table) keeps row actions distinct from selection. Check loaded totals, cursors, filter chips, narrow layouts, half-selected pages and disabled actions. | Update results immediately, preserve focus and avoid staggered rows. |
| SelectionMenu, ActionMenu, Tabs | [Dropdown](https://semi.design/zh-CN/show/dropdown) and [tabs](https://semi.design/zh-CN/navigation/tabs) distinguish persistent choices from commands. Check shell theme, disabled hints and rapid reopen. | Briefly emphasize selection. Release popovers before focusing the next surface. |
| Steps, Wizard, Transfer | [Steps](https://semi.design/zh-CN/navigation/steps) and [transfer](https://semi.design/zh-CN/input/transfer) keep selection across pages and review. Check disabled items, limits, return and the active heading. | Move focus to the step heading and animate only completion feedback. |
| Dialog, UnsavedChangesProvider, HelpDisclosure | [Modal](https://semi.design/zh-CN/show/modal) and [collapse](https://semi.design/zh-CN/show/collapse) preserve focus ownership, cancellation and discard confirmation. | Separate mask and dialog timing. Rotate disclosure arrows without delaying content. |
| Alert, EmptyState, ReadBoundary | [Feedback](https://semi.design/zh-CN/feedback/banner) separates no matches, empty data, failure, recovery and permission denial. | Announce meaningful changes once. Keep recovery actions available. |
| Skeleton, CardGridSkeleton, PageSkeleton, TableSkeleton, LoadingFeedback, LoadingNotice | [Skeletons](https://semi.design/zh-CN/feedback/skeleton) reserve the destination footprint. Announce waiting once and preserve current content during a refresh. | Decorative placeholders have delayed motion. Reduced motion retains status and geometry. |
| Spinner, Progress | [Progress](https://semi.design/zh-CN/feedback/progress) distinguishes known completion from an unknown duration. The enclosing status supplies a spinner's accessible name. | Animate only while pending and honor reduced motion. |

The user directory and the trusted-user selector index normalized text only
while a query is active. Preserve tenant, permission and source changes in
row updates. The default bounded page updates in the input commit. Larger
and cursor pages can defer matching, with batch commands blocked until the
results catch up. Keep the loaded-page boundary and the server cursor intact.
A slow sibling directory may not block rendering a verified list. Its early
projection is private to the initial users view. It cannot authorize commands,
supply detail views, survive a session change or mask a later expiration.

### Browser evidence for the shared controls

The platform-only Go host served the embedded enterprise directory in
Chromium at 1440 × 900. With 18 enterprises in an isolated IAM database,
the first page contained ten records. The header measured 44 px and the
sidebar 188 px. Search, detail, refresh, return and the create form all
used the same shell. The test gateway returned unavailable responses for
platform readiness and the audit summary to verify that unrelated panels
could not block the directory. Those endpoints were outside this check.
The [DevOps acceptance](devops/FEAT-015-delivery.md#单制品发行的验收边界)
covers navigation in both installed-product layouts.

At the initial baseline the inventory covered 186 TSX files with render
sites. The public controls now include `NativeSelect` for native option
collections and `Spinner` for localized busy states. The selected theme
and surface are checked across 552 color pairs. Both static distributions
passed exact embed comparison locally.

Page menus share the application theme and render beside the console layout.
Opening a list must preserve its trigger's theme and leave the navigation
layout untouched. A dialog or drawer keeps its own menu inside its focus
boundary. Escape closes the menu first and returns focus to its trigger.
Keyboard navigation must scroll the last option into view. Authorization
steps choose their column count from the number of steps so that opening
an unrelated list does not force the browser to recount descendants.

The isolated Chromium preview exercised all 75 exported index paths including
the two error routes at 1440 and 390 CSS pixels. The IAM users journey
covered search clearing, immediate picker reopen after Escape, keyboard
selection, menu to confirmation dialog, disabled confirmation, dismissal,
focus return and rapid tab changes. No animation or transition started during
that sequence under reduced motion. A popover releases its outside-pointer
handler immediately on close. Its trigger supplies the closing feedback.
The preview does not prove a live identity mutation or product deployment.

### Live directory measurements

The embedded production UI uses IAM, PaaS and audit processes backed by
disposable PostgreSQL 18. The fixture creates 80 operators, 128 checkout
applications and a tenant read policy for each application through the service
APIs. This reaches the customer policy limit. The application directory also
contains the installation verifier's application. No customer data is used.

The console requests the current IAM identity during cookie restoration
with `Matrix-Browser-Identity: current`. IAM projects the same identity as
`GET /v1/auth/me` in the session read transaction. It never extends the
session or returns the identity during mandatory password change. Without
the header the response stays session-only. A server without the projection
still requires a separate identity read. An invalid or mismatched projection
blocks entry.

Only the initial user view at the same URL may consume the result, once,
within one second of receipt and under the same credential and session
revision. A role discards the user projection. A delayed or repeated read
returns to IAM. A blocked role session shows a loading notice while the saved
role is checked. Only a confirmed user visiting role self-service discovers
assumable roles. Identity and capabilities precede the parallel directory
reads. The application directory still requires an installed product and
independent authorization of every window.
An unreported access method keeps its explanation without rendering unused
switches. Explicit and partial profiles retain their individual states.

A complete, authorized directory keeps its first page and the current result.
Focusing the page-size selector on the default page lets React prepare up
to 40 more rows at interruptible priority in a detached table body. The
confirmed size alone determines which rows enter the table. Immediate
confirmation works even if preparation has not finished.
React renders later pages into a detached body before the focused pagination
button can become disabled and force layout. Only the visible result enters
the document, keyboard order and accessibility tree. Leaving a page closes
its details. Selection resets on page size, page and filter changes. A new
scene, scope, cursor or failed read cannot reuse the retained body. Search
on the ten-row page remains synchronous. When the complete first page is
already mounted, a search replaces that page directly. This avoids changing
the disabled state of every checkbox just before its row leaves the table.
When a different result is still waiting for the next frame, its visible
stale rows and batch actions remain disabled. A newer search supersedes the
pending update. Detached rows retain the authority of their own snapshot.

A divider separates the first ten rows from any additional rows. The last
visible row has no divider. Dismissing the size picker leaves the visible
row count unchanged. A cursor-backed directory uses only its authorized
window.

#### Directory performance budget

The required browser job runs on relevant MR and main changes and in full
acceptance. It covers the IAM and control-plane UI, shared controls, harness,
CI selector and standalone exports. Changes to the IAM and PaaS contracts,
application directory, authorization path or corresponding PostgreSQL
adapters and migrations also select the job without requiring a UI diff. A build ID change with unrelated product
sources does not select it. [Executable budgets](../../test/authorityprocess/directory_performance.mjs)
own the limits. Missing or invalid readings, a missing journey or either
percentile exceeding its budget fail the check.

- Alternate direct and keyboard clears after four warm-ups, with 40 samples
  per path and 102 individual keystrokes. Verify order, focus, empty results,
  reset, rapid replacement and zero additional IAM reads.
- Perform one warm-up and 20 measured rounds for each additional journey.
  Reload the signed-in user page for every first expansion. Measure visible
  rows and enabled commands separately, picker opening, the first 10 to 50
  switch, two more animation frames and both directions of pagination.
- Use the live Application resource directory at `/console/applications/`.
  Verify 50, 50 and 29 ordered rows and a return to the middle window.
  Every window requires a new authorized read. The aggregate resource
  center has no live inventory in this fixture. Preview data is excluded.
  Measure row readiness after response completion independently of total
  elapsed time on the user and Application directories. The Application
  gate also limits the HTTP duration of each read separately. The
  [IAM contract](iam/FEAT-IAM-002-policy-authority.md#应用目录的逐资源授权)
  owns decision persistence, rollback and migration checks.
- Choose checkout and billing operators from the trusted-user list, review
  and reset. Create one reconciliation role. Open the policy picker (136
  entries in this installation), verify all customer policies, keyboard
  navigation, selection and review. Only the final review is submitted.
  Reload the role and check both trusted principal IDs and the exact policy
  attachment. Check one role creation and one attachment write, drain the
  IAM and PaaS outboxes and verify the audit chain. Each 100 IAM deliveries
  must progress within the database wait deadline and the entire journey
  remains bounded by the process timeout. This measures an association. It does not enable role assumption or assert effective access.

#### Directory search and audit contention

The input stays controlled. When a complete authorized snapshot has no
remaining state or policy filter and the user chooses a large page, the
latest local query is applied once before paint. Pending results remain
busy and cannot be selected. A replacement edit supersedes a pending
clear. Only rows from the current authorized snapshot can return. The
checkbox state is independent of the identity and grant cells. The search
box reserves space for the clear action even while it is empty, with no
focusable clear action at that point. See the [IAM authorization
contract](iam/FEAT-IAM-002-policy-authority.md#应用目录的逐资源授权)
and [Audit ingestion rules](FEAT-006-platform-authorities.md#iam-dispatch-under-directory-load).

The [same-runner measurements](https://github.com/xiak/matrix/compare/b619250ab...b328e94ba) compared `b619250ab` with `b328e94ba`. Each of 18 Ubuntu runners used two clean PostgreSQL 18.4 databases, one CPU and 768 MiB each. Run order alternated by pair. Both builds used the same temporary probes, synchronous commit, fsync and full page writes. The workflow runs are [L](https://github.com/xiak/matrix/actions/runs/51957507954) · [M](https://github.com/xiak/matrix/actions/runs/51957533732) · [N](https://github.com/xiak/matrix/actions/runs/51957559463).

Each build contributed 360 first pages, 1,440 page transactions and 720 clear actions per input path. Values are pooled nearest-rank P50 / P95 / P99 / maximum in milliseconds. The gate still evaluates the original P50 and P95 in each run. First-page commit measures COMMIT for the first 50 items. AuthorizeBatch includes evaluation, SQL and commit. The first frame is the first animation callback after input.

| Duration (ms) | Baseline | Candidate |
|:--|--:|--:|
| First resource rows | 247.00 / 348.20 / 388.30 / 418.20 | 253.90 / 345.40 / 413.80 / 455.90 |
| Session restore | 21.20 / 30.40 / 36.30 / 41.60 | 21.20 / 33.30 / 43.70 / 47.20 |
| Resource HTTP | 85.00 / 136.10 / 168.50 / 224.00 | 88.70 / 129.00 / 186.20 / 280.20 |
| Resource rendering | 7.60 / 11.50 / 14.30 / 19.20 | 7.80 / 10.90 / 13.40 / 17.00 |
| First-page batch SQL | 24.47 / 38.97 / 53.48 / 64.09 | 23.62 / 38.04 / 51.31 / 65.71 |
| First-page batch commit | 3.00 / 8.22 / 38.43 / 143.33 | 3.06 / 6.40 / 54.29 / 105.86 |
| First-page AuthorizeBatch | 39.59 / 67.62 / 90.59 / 176.27 | 40.27 / 63.45 / 90.20 / 151.15 |
| All pages, batch commit | 2.88 / 6.88 / 64.96 / 204.47 | 2.91 / 7.07 / 37.92 / 356.92 |
| Keyboard clear to frame | 3.40 / 13.50 / 14.50 / 15.10 | 3.60 / 13.50 / 14.20 / 15.00 |
| Direct clear to frame | 6.50 / 8.80 / 9.60 / 13.90 | 6.30 / 8.60 / 10.70 / 14.80 |
| User expansion | 2.70 / 4.30 / 11.20 / 15.10 | 2.70 / 8.00 / 11.90 / 20.60 |

The candidate changed first-page P99 from 388.30 to 413.80 ms and first-page commit P99 from 38.43 to 54.29 ms in these 18 pairs. The biggest candidate commit and the slowest candidate first page occurred together on [one runner](https://github.com/xiak/matrix/actions/runs/51957559463/job/160643237533). The commit included 19 direct WAL sync samples. The baseline on that runner had 28 WAL write lock samples during its longest commit.

The directory gate, including all 38 budgets, browser assertions and outbox progress, passed 18/18 → 18/18 runs. The candidate reduced first-page P95 on 9 runners and first-batch commit P95 on 9.

Client WAL fsync counts during the browser interval totaled 44035 → 43749. First-page commits with an observed WAL write lock numbered 7 → 7. Direct WAL sync was observed in 23 → 16 first-page commits. Heavyweight locks were observed in 0 → 0. The 5 ms sampler can miss short waits and cannot establish the lock holder. The [archive gate](events/FEAT-016-delivery.md#独立-wal节点放置与持续性能门禁) reports ordered checkpoints and recovery separately. All failed samples remain in the comparison.

##### Directory evidence across both archive configurations

[The only difference](https://github.com/xiak/matrix/compare/d6a0f4f75...b328e94ba) between the two candidate commits is the isolated archive database configuration. Each pair finished both directory runs before starting either archive. Including [H](https://github.com/xiak/matrix/actions/runs/51954784085) · [I](https://github.com/xiak/matrix/actions/runs/51954865335) · [J](https://github.com/xiak/matrix/actions/runs/51955035645) · [K](https://github.com/xiak/matrix/actions/runs/51955238173) therefore gives 42 independent runner pairs for the same directory code, with 840 first pages and 3,360 page commits on each side. The following table pools only directory observations. The archive comparison uses its own 18 pairs.

| Duration (ms) | Baseline | Candidate |
|:--|--:|--:|
| First resource rows | 264.10 / 388.40 / 480.60 / 594.00 | 264.20 / 372.30 / 433.20 / 539.00 |
| Session restore | 21.80 / 33.70 / 41.60 / 57.30 | 21.90 / 33.60 / 42.00 / 47.20 |
| Resource HTTP | 92.70 / 160.60 / 215.00 / 409.40 | 93.30 / 154.40 / 205.90 / 280.20 |
| Resource rendering | 7.90 / 12.50 / 15.40 / 19.20 | 7.90 / 11.90 / 16.00 / 26.90 |
| First-page batch SQL | 26.00 / 45.18 / 60.83 / 85.17 | 24.21 / 45.35 / 73.07 / 112.12 |
| First-page batch commit | 3.17 / 15.11 / 99.65 / 314.19 | 3.25 / 12.94 / 92.18 / 144.64 |
| First-page AuthorizeBatch | 43.48 / 79.82 / 142.86 / 354.51 | 41.83 / 79.52 / 130.09 / 182.05 |
| All pages, batch commit | 3.02 / 15.15 / 87.08 / 314.19 | 3.05 / 14.22 / 83.35 / 411.25 |
| Keyboard clear to frame | 3.70 / 13.50 / 14.40 / 15.10 | 3.80 / 13.40 / 14.20 / 15.20 |
| Direct clear to frame | 6.20 / 9.20 / 11.20 / 14.60 | 6.60 / 9.20 / 12.00 / 14.80 |
| User expansion | 2.80 / 8.60 / 13.80 / 16.50 | 2.80 / 8.60 / 12.70 / 33.00 |

Directory passed 42/42 → 41/42. On [one candidate runner](https://github.com/xiak/matrix/actions/runs/51955238173/job/160635951230) direct filter input took 12.1 ms at P50 against a 12 ms budget. The candidate reduced first-page P95 on 21 of 42 runners. First-page commits over 20 ms fell from 35 to 29. WAL sync was observed in 58 → 41 first-page commits, WAL write lock waits in 30 → 29 and heavyweight locks in neither build. The all-page maximum rose to 411.25 ms on [page two](https://github.com/xiak/matrix/actions/runs/51955035645/job/160635324450) with 82 WAL write lock hits. These observations show variability across hosts and pages.

#### First application page and session tail latency

[Batch A](https://github.com/xiak/matrix/actions/runs/51922361034),
[B](https://github.com/xiak/matrix/actions/runs/51922928441),
[C](https://github.com/xiak/matrix/actions/runs/51923747274) and
[D](https://github.com/xiak/matrix/actions/runs/51924559010) compared
`e10e83153` with `d1a8c257f` on 24 Ubuntu 24.04 runners. A shared
Linux host ran eight pairs with fixed CPU affinity. Each pair ran both
versions on one machine, with order alternating across pairs and a fresh
PostgreSQL 18.4 database per run (one CPU, 768 MiB). Both sides kept
fsync, full page writes and synchronous commit enabled. They used identical
temporary timing probes. The required workflow ran the original test.

Every run retained one warm-up and 20 first pages. Each sample included
one restoration, one installed-products read, four authorized application
reads and no additional identity read. Entries are pooled nearest-rank
**p50 / p95 / p99 / maximum** in ms, with 480 samples per version on
hosted runners and 160 on the fixed host. The original p50 and p95 budgets
apply separately to each run. A full pass requires all 38 metrics and the
functional assertions. Session timings are diagnostic.

| Environment | Stage | Before | After | Full checks |
|---|---|---:|---:|---:|
| Hosted | First page | 286.4 / 403.2 / 480.4 / 605.7 | 275.0 / 375.9 / 427.4 / 447.7 | 24/24 → 22/24 |
| Hosted | Session restoration | 22.1 / 43.0 / 134.9 / 207.5 | 21.8 / 31.8 / 37.0 / 48.1 | — |
| Hosted | First application request | 102.1 / 171.7 / 216.7 / 363.8 | 97.2 / 157.9 / 217.7 / 243.3 | — |
| Hosted | Restoration commit | 0.6 / 10.8 / 117.6 / 181.5 | 0.3 / 1.8 / 2.7 / 4.2 | — |
| Hosted | 50-item SQL | 32.0 / 65.7 / 81.9 / 136.4 | 26.5 / 45.4 / 75.2 / 125.2 | — |
| Hosted | 50-item commit | 3.3 / 26.6 / 92.1 / 279.7 | 3.4 / 23.2 / 92.6 / 158.7 | — |
| Fixed CPU | First page | 400.0 / 456.3 / 470.4 / 471.3 | 360.1 / 419.9 / 454.0 / 476.5 | 8/8 → 5/8 |
| Fixed CPU | Session restoration | 25.3 / 33.6 / 37.8 / 38.5 | 23.6 / 30.6 / 37.5 / 41.0 | — |
| Fixed CPU | First application request | 193.5 / 226.8 / 250.9 / 252.9 | 163.7 / 210.2 / 240.1 / 274.8 | — |
| Fixed CPU | Restoration commit | 1.2 / 3.7 / 5.0 / 5.9 | 0.6 / 2.7 / 6.3 / 6.3 | — |
| Fixed CPU | 50-item SQL | 92.5 / 116.8 / 136.5 / 141.7 | 70.2 / 96.5 / 116.5 / 151.8 | — |
| Fixed CPU | 50-item commit | 8.4 / 13.3 / 18.1 / 18.2 | 8.0 / 13.7 / 20.1 / 20.9 | — |

All 64 runs met the first-page p50 and p95 budgets. Full checks also
include local search. On hosted runners the candidate exceeded the
12 ms keyboard clear-to-frame median twice, both at 12.1 ms
([B6](https://github.com/xiak/matrix/actions/runs/51922928441/job/160534247320),
[C2](https://github.com/xiak/matrix/actions/runs/51923747274/job/160536869206)).
B6 is counted as a failure using the Go verdict. The temporary wrapper
reported the exit status of tee until pipefail was enabled for C and D.
The fixed host saw candidate direct-clear medians of 20.1, 20.1 and
20.2 ms against a 20 ms limit. Neither build made additional IAM calls
during local search. The [current paired results](#directory-search-and-audit-contention)
separate row readiness from the input-frame budget.

- **Scope.** Hosted first-page p50 and p95 each fell in 19 of 24 pairs.
  Omitting each pair in turn left first-page p95 reductions of 20.2–27.6 ms
  and p99 reductions of 43.2–59.9 ms. The first request's p99 increased by
  1.0 ms. The authorization SQL median fell in every pair. The entire
  authorization window's p99 rose from 151.0 to 162.2 ms.
- **WAL.** Every sampled hosted baseline restoration acquired a transaction
  ID. No candidate restoration showed one. Across all journeys, client
  backend WAL fsync counts fell from 346,569 to 275,565. In
  [D4](https://github.com/xiak/matrix/actions/runs/51924559010/job/160539446818),
  baseline restorations 9 and 10 took 90.1 and 117.6 ms in commit.
  Probe counts on the two backends were 19 in direct WAL sync and 23
  waiting for the WAL writer lock respectively. In sample 15 the 605.7 ms
  first page included 24.9 ms of batch SQL and 279.7 ms in commit, with
  56 WAL lock observations. [D2](https://github.com/xiak/matrix/actions/runs/51924559010/job/160539446856)
  still showed 32 such waits in a candidate transaction with a 158.7 ms
  commit. Batch commit p99 stayed near 92 ms.
- **Scheduling.** In [C2](https://github.com/xiak/matrix/actions/runs/51923747274/job/160536869206)
  the candidate's slowest batch SQL took 125.2 ms. Commit took 7.5 ms.
  The database container reported 147.9 ms of cumulative throttling and
  the observer woke up to 24.1 ms late. No WAL or heavyweight lock wait
  was sampled on that transaction.
- **Fixed CPU.** First-page p50 fell in 8 of 8 pairs
  and p95 in 8. The median for 50-item SQL fell in 8 pairs.
  Client WAL fsync counts changed from 103,745 to 86,020. Session and page maxima rose
  by 2.5 and 5.2 ms. The longest candidate page included 151.8 ms of
  batch SQL, 16.3 ms in commit and no sampled WAL writer lock or
  heavyweight lock wait on the batch connection. In the last two pairs,
  seven of 40 baseline restorations showed direct sync and two showed
  WAL lock waits. No candidate restoration showed either.

The 5 ms sampler matched the restoration and batch transactions by
database backend and time window. Commit timings include deferred checks
and communication. Short waits can fall between probes. Early probes
grouped all direct I/O together. Only hosted batch D and the last two
fixed pairs separated `IO/WalSync` and `IO/WalWrite` after verifying the
PostgreSQL 18 event names. All runs distinguished `LWLock/WALWrite`
from heavyweight `Lock` waits. Container CPU and I/O counters include
concurrent audit delivery. The
[historical 954.1 ms navigation](https://github.com/xiak/matrix/actions/runs/51895497686/job/160446582949)
had no backend trace and cannot be attributed retrospectively.
[Policy authority](iam/FEAT-IAM-002-policy-authority.md#应用目录的逐资源授权)
owns the transaction protocol, upgrade and isolated database measurements.

#### IAM persistence and first application page

[Run A](https://github.com/xiak/matrix/actions/runs/51895497686)
and [run B](https://github.com/xiak/matrix/actions/runs/51896244386)
compared `4e44c1cdb` and `b8811db87` on 12 hosted Ubuntu runners.
Each runner ran both builds in alternating order across pairs, with a fresh
PostgreSQL 18.4 database per build. Both used the same UI, browser test and
budgets. The table pools 240 samples per build by nearest rank. Each
20-sample run retains its own verdict. The last column counts pairs in which
the candidate was faster at each percentile. Rows without a budget are
diagnostic.

| Journey in ms (p50 / p95) | Baseline | Candidate | Passes | Faster p50 / faster p95 (pairs) |
|---|---:|---:|---:|---:|
| First 50 applications | 439.0 / 556.5 | 292.1 / 409.8 | 12/12 → 12/12 | 12 / 12 |
| First application HTTP | 252.8 / 319.3 | 110.7 / 176.9 | 12/12 → 12/12 | 12 / 12 |
| Session restoration | 34.7 / 51.9 | 23.9 / 38.5 | — | 12 / 10 |
| Before application request | 179.0 / 232.7 | 167.2 / 212.1 | — | 11 / 7 |
| Response to rows | 8.5 / 11.9 | 8.2 / 11.1 | 12/12 → 12/12 | 8 / 7 |
| Expand users from 10 to 50 | 2.9 / 9.7 | 2.9 / 9.0 | 12/12 → 12/12 | 6 / 4 |

Both builds passed all 12 complete checks. Every measured application
journey made one session restoration, one installed-products read and four
authorized application reads, with no separate current-identity request.
Restoration is part of the time before the first application request.
The median paired reduction in first-page p50 was 144.5 ms. The largest
change was in the application request. See the
[IAM write and replay measurements](iam/FEAT-IAM-002-policy-authority.md#应用目录的逐资源授权)
and the [separate fixed-CPU comparison](https://github.com/xiak/matrix/pull/156).

Individual observations above 720 ms dropped from two to one. In
[run A, pair 4](https://github.com/xiak/matrix/actions/runs/51895497686/job/160446582949)
the slowest candidate sample took 954.1 ms. The first request started
504.4 ms after navigation, including 387.5 ms for restoration. The request
took 441.5 ms and rendering took 8.2 ms. The runner's first-page p95 fell
from 691.0 to 563.0 ms. A passing p95 still permits an isolated slow sample.

#### Hosted runner variance and paired directory checks

On the same tree and runner image, expansion and first Application page
p50s were [14.3 and 542.1 ms](https://github.com/xiak/matrix/actions/runs/51817969082/attempts/1)
on the first attempt and [7.0 and 278.5 ms](https://github.com/xiak/matrix/actions/runs/51817969082/attempts/2)
on retry.
The [first paired run](https://github.com/xiak/matrix/actions/runs/51822465771)
tested page preparation and declaration validation. Across the six machines
the baseline Application p50 varied from 334.7 to 544.8 ms.
The slowest pair crossed the 520 ms limit on both builds (544.8 and 530.9 ms).
The distributions show host sensitivity without attributing a specific
failure to hardware alone.

[Six independent Ubuntu 24.04 pairs](https://github.com/xiak/matrix/actions/runs/51826676882)
compared `f1fa9ca59` with `14feda560` including session projection.
Each host ran both builds with fresh PostgreSQL 18 databases. Three ran the
baseline first. Each side contributes 120 measured samples per row after
warm-up. The table pools samples by nearest rank. Passes use each original
20-sample gate, including failed runs. Rows without a budget are diagnostic.

| Journey in ms (p50 / p95) | Baseline | Candidate | Passes out of 6 | Faster p50 |
|---|---:|---:|---:|---:|
| Expand from 10 to 50 | 8.9 / 11.6 | 2.6 / 3.5 | 6 → 6 | 6 / 6 |
| Open page size selector | 7.1 / 10.2 | 6.9 / 8.5 | 6 → 6 | 4 / 6 |
| Open selector to 50 rows | 37.2 / 45.2 | 34.0 / 44.0 | — | 6 / 6 |
| Expand plus two frames | 28.7 / 32.4 | 25.1 / 30.1 | 6 → 6 | 6 / 6 |
| First 10 users | 274.7 / 312.9 | 239.2 / 297.9 | 6 → 6 | 6 / 6 |
| First 50 applications | 406.5 / 766.6 | 365.7 / 582.9 | 3 → 5 | 6 / 6 |
| Before Application request | 170.8 / 404.1 | 154.8 / 286.4 | — | 6 / 6 |
| Application HTTP | 207.8 / 408.0 | 198.7 / 329.2 | 6 → 6 | 5 / 6 |
| Response to visible rows | 7.2 / 8.4 | 7.3 / 9.3 | 6 → 6 | 1 / 6 |

The complete gate passed 3/6 times before and 5/6 after. The median paired
p50 reduction was 6.6 ms for expansion and 27.4 ms for the first Application
page. In [pair 3](https://github.com/xiak/matrix/actions/runs/51826676882/job/160225765462),
both builds exceeded the 720 ms first-page p95 limit. The candidate took
737.9 ms, including 470.0 ms before the Application request (296.6 ms for
session restoration), 260.8 ms for the request and 7.1 ms to show the rows.
[Pair 5](https://github.com/xiak/matrix/actions/runs/51826676882/job/160225765186)
also saw a higher first-page p95, from 493.2 to 679.8 ms. Neither the pooled
percentiles nor the faster p50s guarantee a pass on the next runner.

Every measured Application journey kept one restoration,
one installed-products check and four authorized page reads. The extra
current-identity HTTP call fell from one to zero. In a separate Chromium run the
session-only response still
required one current-identity call. A mismatched account, mismatched user
or invalid identity started zero inventory or application requests.

#### Paired measurements

Compare `8498dd6ab` and the updated UI in signed-in Chromium contexts at
1440 × 980, on the same service processes and persisted records. Alternate
which version runs first. Report nearest-rank p50 / p95 in milliseconds.
The full sequence has 40 measured pairs after one warm-up. Reload includes
session restoration. Row readiness requires the requested result without
a pending filter. Two further frame callbacks estimate settling. Keystroke
timing ends at the first animation frame callback after the input event.

| User journey | Before | After |
| --- | ---: | ---: |
| Refresh to ten rows | 341.6 / 516.0 | 323.7 / 442.5 |
| Commands ready | 342.2 / 516.3 | 324.0 / 442.9 |
| Next ten | 4.7 / 11.6 | 4.1 / 10.6 |
| Previous ten | 9.0 / 20.8 | 3.0 / 6.4 |
| Open page-size picker | 6.9 / 13.4 | 6.0 / 11.4 |
| First switch to 50 | 14.6 / 30.7 | 10.2 / 21.1 |
| Switch plus two frames | 38.3 / 81.9 | 32.3 / 62.3 |
| Next 30 | 21.4 / 49.8 | 12.5 / 27.5 |
| Return to 50 | 12.6 / 29.4 | 4.5 / 9.4 |
| Filter 50 | 8.1 / 25.2 | 7.1 / 14.3 |
| Restore 50 | 13.2 / 22.6 | 12.8 / 24.8 |
| Continuous direct clear, 40 pairs | 8.3 / 22.7 | 8.9 / 22.9 |
| Continuous keyboard clear, 40 pairs | 16.5 / 19.8 | 15.9 / 20.5 |
| Single characters, 204 per version | 2.6 / 12.3 | 2.5 / 11.7 |

The reload includes the [request-local IAM policy checks](iam/FEAT-IAM-002-policy-authority.md#用户目录的请求内校验)
and excludes initial password entry. An authenticated reload went from
seven IAM requests to six. Local filters
made none. The full-journey clear p95 rose by 2.2 ms. The two separate
continuous-clear measurements rose by 0.2 and 0.7 ms while staying inside
the existing budget. No search or key budget was relaxed.

| Trusted principals, 20 pairs | Before | After |
| --- | ---: | ---: |
| Trusted user match | 1.5 / 2.7 | 1.2 / 2.2 |
| Restore 20 candidates | 2.1 / 3.4 | 2.0 / 3.3 |
| Review two principals | 2.2 / 3.2 | 2.2 / 3.0 |

The touch journey at 390 CSS pixels with reduced motion exercised page
resizing, forward and return trips, detail reset, fast search, application
paging and policy review. The isolated component checks cover disabled
choices, draft discard, retry and loading for each theme and viewport.

Live user rows share translated status and unreported-access labels for
the current locale. Each row still owns its native disclosures. Reported
access, action availability, selections and target IDs are resolved from
the current user and workspace. Table and access disclosures use CSS
chevrons to avoid mounting repeated SVG trees when adding forty rows.

#### Application directory

Measure `ac3b0addd` and the updated production stack side by side. Each
installation has its own IAM, PaaS, Audit and PostgreSQL 18 processes. The
same API setup creates 80 operators, 128 checkout Applications and 128
customer policies. Installation verification supplies one more Application.
Use separate authenticated Chromium contexts, one warm-up and 40 measured
pairs at 1440 × 980. Alternate the first version in each pair. Verify all
ordered names on every window. Return to the middle window via a new request.

| P50 / P95 in ms | Total before | Total after | HTTP before | HTTP after | Response to rows before | Response to rows after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Navigation to 50 | 568.1 / 757.3 | 381.1 / 491.1 | 461.7 / 642.2 | 281.2 / 381.5 | 10.7 / 15.4 | 9.8 / 14.7 |
| Next 50 | 468.7 / 632.4 | 291.5 / 390.9 | 453.7 / 615.7 | 275.2 / 377.2 | 8.2 / 12.7 | 8.0 / 12.6 |
| Last 29 | 309.9 / 406.2 | 206.7 / 297.2 | 300.4 / 392.5 | 196.2 / 279.2 | 6.1 / 8.9 | 5.2 / 8.5 |
| Previous 50 | 462.3 / 671.7 | 288.4 / 391.6 | 452.9 / 651.8 | 278.6 / 381.2 | 7.5 / 11.0 | 6.8 / 10.2 |

Each total improved in all 40 pairs. End-to-end timing begins at navigation
or the click. HTTP runs from Resource Timing start to response end. Compute
percentiles independently. With warm-up, both installations made 164
candidate queries, 164 snapshot rechecks and 7,503 decision writes (179
instances and four collections per round). PostgreSQL recorded mean
execution times of 0.194 / 0.186 ms, 0.323 / 0.287 ms and 4.139 / 3.080 ms
respectively, before / after. Server execution time excludes the cost of
database round trips. The changes preserve the tenant-scoped candidate
query and full snapshot recheck. Most of the measured gain is in the
authorized request path. These local timings do not define a production SLA.

#### Long policy menus

The shared Select keeps every option in the DOM. At 64 or more choices,
the browser can defer layout outside the viewport. The initial height
estimate uses one control line. Wrapped identifiers expand naturally. The
native form field, selected option, disabled choices, keyboard navigation
and assistive names use the complete current list.

The baseline is `ac3b0addd`. Each build used a separate installation of
the same business scenario. A reconciliation role trusted the checkout
and billing operators. Both versions loaded all 128 customer policies
before timing any local interaction. After one warm-up, 40 alternating
pairs measured the same 136-option picker in Chromium at 1440 × 980.
Each trial checked every customer option, Home and End, selection and
review of the exact requested application. Only the final attachment
was submitted. The role reload showed the selected policy ID.

| Local interaction, p50 / p95 ms | Before | After |
| --- | ---: | ---: |
| Open and focus the selected option | 21.4 / 28.1 | 15.3 / 20.2 |
| Open plus two frame callbacks | 31.2 / 40.0 | 32.5 / 42.7 |
| Choose a policy | 2.7 / 3.6 | 3.4 / 4.4 |
| Review the attachment | 1.6 / 2.1 | 1.6 / 2.2 |

Opening was faster in 39 of 40 pairs. The two-frame and selection tails
increased by 2.7 and 0.8 ms. Both remain independently budgeted. After
attachment the menu contained 135 entries. At 390 CSS pixels with reduced
motion, focus stayed visible at both ends and the menu's scroll width
fell from 550 to 368 pixels for a 368-pixel viewport inside the menu.

#### Visible menu acceptance

**Proposed diagnostic.** Keep the existing open, focus, two-animation-frame,
selection, search and typing gates. Two animation callbacks do not establish
when pixels appeared. In a separate browser trace, correlate the opening input
with the first presented frame showing the selected option, correct accessible
name and visible focus. Use the accessibility tree for the name and frame
evidence for visibility. Report a missing presentation timestamp as unknown.
Keep trace and screenshot overhead out of the normal budget run.

Compare ordinary menus, the 64-option boundary, the 136-option role picker
and its 135-option state after attachment. Cover pointer and keyboard,
Home/End, typeahead, long wrapping labels, disabled options, a narrow viewport
and reduced motion. Recheck the submitted policy and directory after reload.
Try reducing synchronous layout reads and measuring only visible content
before considering windowing. Reject blank frames, focus jumps, clipped
options, incomplete assistive navigation and hidden pre-rendering that moves
the delay to typing or first load. Use the
[paired performance protocol](iam/FEAT-IAM-011-acceptance.md#目录延迟与投递成本验收).

## Ownership and boundaries

| Concern | Owner |
| --- | --- |
| User, password credential, session, organization, role, authorization decision | `iam` |
| Offering, quota entitlement, quota consumption, service installation, provisioning state | `managedservice` |
| Local region registration and normalized machine capability | `managedservice` through its local-infrastructure port |
| Managed-product lifecycle effects and credential-file custody | fixed managed-service product provisioner adapters |
| Application, ApplicationRevision, Deployment, application placement, and application execution | `apphosting` |
| Browser composition, navigation, non-secret session references, order draft, and result rendering | `app/ui/platform` |
| Immutable accepted security and business facts | `audit` |
| Offline artifact inventory, installation, upgrade, rollback, backup, and recovery | `installation` |

`managedservice` owns tenant orders and provisioning in the modular monolith.
An installed service definition and its fixed provisioner are explicit bindings.
Neither the API nor the worker infers a catalog from the control plane's
software or enables a default catalog when the binding is missing. Application
workloads cannot specify provider volumes, native configuration or credentials.

Closing a service to new sales makes all its offerings unavailable. Closing a
single offering affects only that offering. New quota purchases and instances
require an available service and offering, even when quota remains. Replays
of accepted commands return their original results without a new audit fact.
Provisioning, compensation and deletion retain the accepted offering and
shape. A missing binding must never select a substitute provider.

The UI imports only versioned public contracts. It never imports a service
`internal` package, receives an internal service credential, proxies a user
credential through its Go process, or calls the APISIX Admin API.

## Enterprise target model

### Service offering

`ServiceOffering` is a code-owned immutable catalog entry with:

- stable ID and kind;
- display name and bounded description;
- engine family and supported major version;
- allowed quota shapes;
- supported region capability selector;
- server-owned installation profile version;
- availability state.

The current catalog admits seven available entries: PostgreSQL 18, MySQL 8.4,
Elasticsearch 8.19, RabbitMQ 4.1, Logstash 8.19, Kibana 8.19 and Redis 8.2.
The browser cannot submit an
image, digest, command, Compose document, port, volume, environment value,
extension, superuser name, or provider-native option.

### Quota entitlement

`QuotaEntitlement` is organization-owned and contains an immutable offering,
quota shape, purchased instance count, resource version, activation time, and
current reserved/consumed counts. Allowed shapes are code-owned and use checked
integer CPU, memory, and storage values. A request chooses a shape and instance
count only; the server resolves all numeric resources.

Activation uses `(organization, idempotencyKey)` plus a canonical request
digest. Equal replay returns the same entitlement. Changed reuse conflicts.
Concurrent reservations lock the entitlement and cannot exceed its purchased
count or any capacity dimension.

### Local region

`Region` is an operator-owned installation target. The first profile is
`LOCAL_MACHINE`, backed by an exact LocalMachine binding and a normalized
capability observation. Tenant users select only a region ID. They cannot see
or set an endpoint, host key, credential reference, Docker socket, host path,
provider payload, or target ID.

Phase 2 exposes a read-only local-machine configuration view to organization
administrators. Region registration, its display name, and capability
inspection remain installer-owned exact configuration. A browser mutation or
inspection trigger is deferred until a real infrastructure authority owns that
workflow; the browser never accepts a private key, plaintext machine
credential, endpoint, socket, or host path.

### Service installation

`ServiceInstallation` is organization-owned and contains:

- immutable ID, name, offering, engine version, quota entitlement, and region;
- exact reserved quota and installation profile version;
- desired state and monotonic resource version;
- normalized phase, current Operation, endpoint reference, credential
  reference, and safe failure code;
- creation and observation times from database time.

Create validates authority and all referenced current facts, reserves quota,
stores the installation and one durable Operation in one serializable
transaction, then returns `202 Accepted`. The worker acquires a bounded lease
and fencing token, reconciles uncertain effects before retry, and records a
sanitized Audit outbox fact in the owning transaction.

The service instance list shows the persisted phase, last observation time
and safe failure reason. After submitting, the console returns to the list
on acceptance or a lost response. Opening the list in a fresh browser reads
the current identity's visible instances. Reconnecting or returning to the tab
refreshes the directory. Visible installations in progress are checked every
four seconds. When exact-instance reads are denied, progress follows the
authorized directory. A transient read failure retains the last observation and backs
off before checking again. A missing create receipt triggers bounded read-only
checks for the original request. A matching receipt refreshes the independently
authorized directory. An empty result leaves acceptance unconfirmed.
Manual summary import and export are available under **More actions → Recover
original operation**.

Each local product provisioner uses only its release-owned digest-pinned
artifact and server-generated restrictive credential material. It performs no
pull or build, never executes caller input, and owns only objects labeled with
the exact installation identity. Persistent storage is installation-owned and
must survive process restart and compatible platform upgrade. Product-specific
filesystem and process constraints stay inside the corresponding adapter; for
PostgreSQL 18 the bind-mount root preserves the fixed image's sticky traversal
contract and PGDATA remains owned and confined by PostgreSQL. A terminal
provisioning failure releases only the reservation proven to belong to that
installation; retry or equal command replay cannot create a second instance.

Platform backup captures an opaque local-provisioner inventory witness before
dumping control-plane state and refuses to publish a snapshot if that inventory
changes during the dump. Recovery checks the witness before changing the
platform, and again after stopping its writers. A service created since the
snapshot makes the old backup ineligible; recovery must not orphan that
service or silently return its quota to the pool. The operator can select a
backup that includes the current inventory. A concurrent inventory change
during recovery fails closed before database restore. Managed PostgreSQL data
is preserved in place, not rewound by the platform snapshot. If the change is
detected only after shutdown, the existing recovery failure contract requires
operator intervention; automatic availability recovery is not claimed.
Backups lacking this required witness are rejected rather than interpreted as
an empty inventory.

## Docker MySQL 租户隔离

本切片先覆盖 `mysql-8.4` / `local-primary`。目标是两个真实 IAM 租户各自创建
MySQL 后，容器身份、网络、数据、业务凭据和删除效果各自独立。它是共享宿主机
上的运行隔离，不是独立物理机、独立内核、完整 VPC 或全平台隔离认证。

### 保证及实现边界

- Matrix 拥有租户身份、授权、实例、配额、Operation、审计及产品声明的隔离要求；
  Provider 实现这些要求。不能满足要求时失败，不回退到直接发布数据库端口。
- MySQL 每实例独立私有网络；数据库容器只有该网络、没有主机发布端口与默认出口。
  Docker 实现使用 `internal` 加 `gateway_mode_ipv4=isolated`。交付包的最低 Engine
  要求归 [FEAT-005](FEAT-005-offline-platform-lifecycle.md#supported-phase-1-profile)，
  实际保证以本节运行验收为准。
- 平台受信 TCP 入口只转发到本实例 `mysql:3306`，保留原宿主机回环端点。
  入口没有数据、凭据或 Docker socket 挂载，关闭 IP 转发，使用非 root、只读根、
  有界资源与最多 128 条连接；空闲或阻塞 I/O 上限 8 小时。MySQL 认证和协议内容
  端到端传递，不由入口读取密码、终止 TLS 或记录载荷。
- 本机管理员和平台执行器属于受信边界。宿主机入口仍需数据库凭据；不能将
  回环地址视为面向任意其他容器、远程电脑的授权策略。未授权的跨租户路径应拒绝，
  不要求所有 Docker、K8s、VM 工作负载互相可达。
- PostgreSQL、Elasticsearch、RabbitMQ、L/K 样例及应用托管不自动继承此保证。
  同租户实例间授权连接、跨运行环境的依赖路由、K8s/VM Provider 和通用网络策略
  为后续真实产品切片；本次不增加空的 Provider 框架、VPC API 或 CNI 组件。

### 已安装实例的迁移

本地 worker 在独占启动、领取任务前迁移已有 MySQL 部署文件。运行中的旧实例
原位重建网络与入口，保留数据库镜像、数据、密码、端点和平台资源身份；连接会短暂
中断。迁移只处理受保护目录内、身份与挂载均匹配的资源。未知归属或失败使 worker
启动失败，保留数据供恢复，不能调用创建失败的数据清理逻辑。

原先停止的实例不自动启动；撤除旧网络与容器，保留新部署文件及数据，运维恢复时
按新文件重新创建。迁移重试须恢复中断的网络效果，不重新生成密码或重新扣配额。
兼容已安装手册 `.4` 的平台拓扑仅用于升级源、回退与恢复识别；它不能作为新安装
候选。回退到旧 worker 不提供新 MySQL 网络拓扑的生命周期保证。

### 验收与证据

验收 owner 是现有 `TestManagedProductProviderProcesses`，增加第二个真实 IAM
租户的 MySQL。必须同时证明：

1. 两租户经真实 API 开通、领取独立配额并创建，数据库业务协议可读写。
2. 双向错误密码由 MySQL 返回 1045；列表、实例、Operation 和删除保持租户边界。
3. 数据与凭据挂载不共享，容器无法读取对方文件及 Docker socket。
4. 自身 TCP 探测成功；双向对方私有 IP、容器 DNS、Desktop 主机入口和实际
   宿主机桥地址的发布端口均不通。重启后重复正反向检查及数据读取。
5. 删除 A 后其容器、网络、数据、凭据清除；B 的容器、网络、端点、密码、原数据
   及配额保持，且仍可完成新的写入。等值重放与 B 自身清理成功。
6. 旧网络迁移保留数据，已停止实例不启动，失败不删除数据，可重试恢复。

2026-11-02，本机 Docker Desktop 29.6.2 的旧版本基线已发现：不同 Compose
项目及网络仍能双向访问对方私有 IP 与 `host.docker.internal` 发布端口；密码、
数据、API 归属和删除独立性通过。因此不能用“网络名不同”判定隔离。

同日，干净运行实现 `6b37737a7ffdf774072ce6a27e40bff5268f7156` 在同一宿主
Docker 上完成下列核对，没有启动 DinD。签名候选、前驱及安装器命令结果归
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)。

| 真实运行核对 | 结果 |
| --- | --- |
| 已安装 B 与新建 A | B 从旧直连网络迁移；A 经租户 API 新建。两者均 `READY`，实例身份、地址、数据目录、业务及管理密码各自独立 |
| 数据与凭据 | 各自读取自己的 SQL 标记；双向互换业务密码均返回 MySQL 1045；迁移前 B 的地址、业务密码、原数据和 API 资源事实保持 |
| API 租户边界 | 列表仅包含本租户对象；跨租户读取实例、读取 Operation 和终止均返回 404 |
| 网络与文件 | 自身 TCP 正向探测成功；双方私有 IP、容器 DNS、Desktop 主机入口及实际桥地址的发布端口均阻断；挂载独立、对方文件及 Docker socket 不可见 |
| 重启与停机恢复 | B 的数据库与入口重启，A 停止后按原部署文件恢复；旧密码读取原数据成功，双向网络正反向探测仍通过 |
| 删除独立性 | 终止 A 清除其容器、网络、数据和凭据；B 的容器身份、启动时间、重启计数、网络、挂载、端点、密码、资源事实及配额未变，能读旧数据并写新数据 |
| 清理与重放 | A、B 最终均 `TERMINATED`，端口关闭，配额返还，等值终止重放成功；测试实例的运行资源、数据及凭据均清理 |
| 停止实例保留 | 升级前停止的手册 MySQL 未被启动，业务数据见证保持；原 PostgreSQL 容器身份和停止状态未变 |

自动化验收沿用当前 owner，不另建平行套件：

- `TestLocalMySQLRealRuntime` 在真实 Compose 旧默认网络上完成迁移、原密码与
  原 SQL 数据读取、终止及重放，55.83 秒通过。该回归同时进入现有
  `authority-managed-products` CI；它覆盖了假 Runtime 无法暴露的网络替换冲突。
- `TestManagedProductProviderProcesses` 在本机独立 PostgreSQL 夹具上 277.73 秒
  通过，包含四种产品的实际协议、完整生命周期、权限撤销、Audit 及本节双租户验收。
- 单元、架构、vet、race、控制台与产品接入回归由
  [PR #13 的独立门禁](https://github.com/xiak/matrix/pull/13/checks)持续核对。

上述结果接受本节界定的 Docker/MySQL 切片，不外推为其他产品、物理隔离、
跨运行环境互通、完整发布 Gate C 或旧 worker 对新拓扑的回退保证。

## 产品团队接入契约

本节拥有受管产品团队的实现责任、配置边界与验收要求。读者流程由
[产品接入手册](../product-guide/managed-service-onboarding.md)维护，执行命令归
[接入验证运行手册](../runbooks/managed-service-onboarding.md)。公开契约、L/K 可运行
样例与验证工具已完成适配器验收；ELK、Redis 已通过准确 main 源码的独立平台门禁，
以及正式签名组合的断网空缓存安装、升级回滚、恢复、引擎重启与真实浏览器验收。
准确发布身份、交付状态及限制归
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)，
适配器报告本身仍不能代替平台和发布验收。

### 正式接入的交付目标

L/K 的后续正式接入同时验证产品团队的接入成本：类似 Elasticsearch、Logstash、
Kibana 的团队应能按同一份手册，交付产品定义、固定制品、封闭配置、部署适配器和
真实协议验收；平台复用现有开通、权限、配额、Operation、审计、恢复与页面流程。
不能把每新增一种产品都复制业务用例、修改 IAM 求值器或另建任务系统作为接入方式。

按独立纵向切片推进：先将无外部服务依赖的 Logstash 接入真实平台，再以 Kibana
验证已授权 Elasticsearch 依赖的选择、不可变绑定、专用服务凭据和删除保护。
ELK 闭环后，再以 Redis 作为第二种产品家族复用相同接入路径，检验契约与工具没有
绑定 Elastic 产品。Redis 的版本、持久化、凭据与实际运行证据由下文切片拥有，
完成验收前不加入已发布能力声明。
每片都须补齐 P1/P2 证据后才可标为已发布；S1/S2 证据只证明适配器与样例。
验收还须从产品团队视角复跑手册，列明实际需要改动的 owner，并解释每个接入点的
责任；重复登记和重复实现应在其现有 owner 内收敛，不能用一个不受约束的通用
模板、脚本或原生配置透传接口换取表面的接入便利。

### Logstash 平台集成候选

目录、worker、共享实例页面及签名制品组装已包含 Logstash `8.19.23`。此处验收范围为
`http-json-file-v1`，复用服务开通、配额、Operation、IAM 和 Audit。另见
[可选受管输出及验收范围](cloud-solutions/FEAT-014-delivery.md#t03-受管输出与文件输出)。
固定实现 `67a8dee905b060d24ec510609bcb0fac865f4e7a` 的
[Verification](https://github.com/xiak/matrix/actions/runs/41420489245) 全部 19 项通过，
含 2,141 项控制台测试和真实五产品生产进程门禁。签名 `.3` 已完成下述本机生命周期，
该次证据接受私有候选的功能闭环；后续正式签名组合与发布状态统一见
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)。

接入复核发现数据库也持有一份硬编码产品清单，导致目录可开通而 Logstash 配额返回
`INVALID_ARGUMENT`。持久化约束现由已验证的编译期 domain 目录生成，继续检查产品与
规格、产品与引擎版本的精确组合。受限 API 数据库身份的真实写入门禁覆盖全部规格、
其他产品的规格、错误版本和未登记产品；重复迁移及旧 MySQL 行的保留、终止验收通过。
这不是运行时上架入口；租户仍不能提供 SQL、镜像或部署模板。

控制台的受管产品路由、发现入口、导航与图标由现有产品描述维护，页面继续读取真实
后端定义与权限。新增产品不再重复维护三处导航及图标分支。

本片本机生产进程门禁通过，耗时 428.32 秒，包含原有四种产品与 Logstash：真实账号
开通、配额、创建到 READY、HTTP 认证与事件落盘、精确成员授权、下次请求撤权、
跨租户读取/删除拒绝、终止与幂等重放、容器/网络/数据/凭据清理、配额归还及审计链。
MySQL 的两个真实租户隔离回归也通过。Logstash 的两个运行作用域网络证据仍归下节
S2；本片不将它扩大为物理隔离或 Kubernetes/VM 支持。

真实签名候选 `matrix-v0.3.0-logstash.1-bd74051e19a5` 已在同一宿主机 Docker
升级并通过验证；实际浏览器创建 `handbook-logstash`，到达 READY。未认证写入为
401，业务凭据写入为 200，事件落盘且不含请求认证头；仅重启所属容器后，原数据、
密码和端点保持，并能继续写入。平台升级与回退边界归
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)。

页面复核发现打开的详情未随列表进度更新。修复后，列表版本变化只触发一次新的
精确实例读取，当前权限仍由服务端判定；撤权时清除旧详情。新增推进及撤权回归、
137 项本机控制台渲染回归和 337 个嵌入文件一致性检查通过。独立 CI 暴露终止夹具仍
返回旧详情的问题；夹具现从同一模拟权威返回已接受状态，四项相关回归通过。
签名 `.2` 候选的真实页面创建 `handbook-logstash-check`，详情保持打开并自行从
PROVISIONING/2 更新为 READY/3，端点 `http://127.0.0.1:25091`，操作
`operation-e2f767e756b40f0737effbb43207d3b0`。未认证写入 401、认证写入 200、
准确事件落盘及不含认证头检查通过；手册保存真实安装、运行与终止截图。
随后由同一页面终止该临时实例，自动到达 TERMINATED/6，操作
`operation-a20776f144d65276ebe826d1954ea320`；容器、网络、数据及凭据目录均删除，
发布端口拒绝 TCP 连接，配额恢复可用 1。旁观 `handbook-logstash` 的容器身份、
启动时间、重启次数、网络、挂载、数据及密码保持，并继续接受真实写入。该页面
检查证明同一测试账号内的独立生命周期；跨租户保证仍以 P1/S2 的对应证据为准。

独立适配器测试发现容器挂载列表的返回顺序不稳定；同一未变更实例连续十五次
检查得到两种顺序。运行见证现按唯一挂载目标排序，仍比较全部挂载属性、容器身份、
启动时间、重启次数与网络附件；不以原始 JSON 顺序作为租户互相影响的证据。
最终源码 `67a8dee905b060d24ec510609bcb0fac865f4e7a` 的
[独立接入门禁](https://github.com/xiak/matrix/actions/runs/41420489173)通过，附件
`13130505645` 为 `PASSED`、十一项齐全；该适配器报告的 P1/P2 仍为
`NOT_RUN`，平台证据来自单独的 Verification 与签名包验收。此前本机同类门禁中
Logstash 六项通过（441.07 秒），Kibana 依赖未在期限内就绪；不将独立 CI 的成功
改写为那轮本机全组成功。

签名 `matrix-v0.3.0-logstash.3-67a8dee905b0` 从 `.2` 升级、兼容回滚至
`.2`、再次升级及恢复到本版本备份均为 `SUCCEEDED / READY`。这些操作没有重建
原 Logstash 容器：容器身份、启动时间、重启次数、网络、挂载、端点和凭据保持；
各阶段均以原密码写入并确认落盘。恢复保留备份之后的产品事件，撤回备份之后新增的
未使用配额；旧浏览器会话在下一次读取失效，当前凭据重新登录后读取正常。
发布身份、命令关联及恢复点归
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)。
平台备份不因此成为 Logstash 业务数据备份。
恢复复核完成后，通过真实页面终止原 `.1` 创建的测试实例，操作
`operation-2f96b41f4eba43e8b550a1aafee56f75` 到达 TERMINATED/6；容器、网络、
数据和凭据目录均已清理，端口返回 `ECONNREFUSED`。这证明新版 worker 可以精确
清理已跨越升级、回滚和恢复的同一实例。

### Kibana 依赖接入切片

最小目标是单节点 Kibana `8.19.23` 连接一个当前账号内已经 READY、同版本同区域的
Elasticsearch。用户只选择准确实例与观察版本；不接收 URL、网络名、密码或原生配置。
依赖引用进入创建摘要、事务记录、worker 请求及恢复清单；读取权限不能代替使用依赖的
专用 Action。等值请求也重新检查当前权限，外部租户、已终止或版本变化均拒绝。

创建 Kibana 与终止其 Elasticsearch 必须锁定同一依赖行：先接受依赖绑定时，终止返回
依赖冲突；先接受终止时，创建拒绝。只有 Kibana 的资源与专属凭据清理完成后才释放绑定。
不从前端选项或旧授权回执推导依赖许可，不在 IAM 求值器新增产品名分支。

Docker 实现先将 Elasticsearch 迁至单实例内部隔离网络，保留数据、密码和主机端点；
已有停止实例保持停止。已有 MySQL 网络迁移的共同执行机制归 `localcontainer`，两种
产品各自声明固定挂载与入口，拒绝归属不明的运行对象。Kibana 使用自己的隔离网络和
仅通往准确 Elasticsearch 的固定连接入口，不直接加入其他产品的整个私有网络。

Kibana 的服务凭据按实例发行和撤销；丢失响应后的重试不能轮换其他实例的身份。
保存对象和报表的加密材料随 Elasticsearch 数据保留，同一依赖下的 Kibana 使用一致材料；
浏览器会话密钥和 cookie 名按 Kibana 实例独立。
删除 Kibana 保留 Elasticsearch 数据及密钥。外部凭据效果开始前先保留受管实例目录，
使平台恢复的资源清单栅栏能够发现未完成接入，避免恢复后留下无主凭据。

验收覆盖当前依赖授权与撤权、跨账号拒绝、创建/删除竞争、同一 Elasticsearch 下两个
Kibana 的独立凭据与保存对象、故障重试、网络正反向隔离及删除保护，再执行 P1/P2。
新增存储与权限契约要推进相应版本及受支持前驱；不能用旧 profile 数字承诺旧 worker
能管理新依赖或网络。当前候选的运行契约与跨版本拒绝边界由
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)拥有。
当前已实现 Kibana 的平台 API、当前依赖使用权限、数据库绑定及删除保护、默认目录、
生产 worker、签名制品组装和控制台选择流程。存储门禁已通过同账号依赖、跨账号
拒绝、创建/终止的两种锁定顺序、失败清理重试及配额保留；该存储测试不启动产品容器。
2026-11-02，本机生产进程 P1 `TestManagedProductProviderProcesses` 通过（611.82 秒）：
六种产品完成真实创建、协议操作、终止、配额归还与 Audit；Kibana 另外验证读取不能
代替使用、错误实例授权拒绝、准确实例授权、等值重放重新检查当前权限、撤权后拒绝，
以及活跃依赖阻止 Elasticsearch 终止。原生数据视图由同一依赖下的两个 Kibana 读取，
删除其中一个后另一个继续可用。测试自身精确清理本轮运行对象，未接管原安装。
固定源码 `c34eec1a1cd8472afbbb842a656e232cb2834838` 的
[Product onboarding 41452227464，attempt 2](https://github.com/xiak/matrix/actions/runs/41452227464/attempts/2)
已完成十二项 S2；实际 artifact `13147966162` 为 `PASSED`，明确标记平台和发布
门禁 `NOT_RUN`。同源码 [Verification 41452216037](https://github.com/xiak/matrix/actions/runs/41452216037)
仍失败：服务目录夹具漏掉 Kibana，前版本迁移重用了已发布模板版本；后继仅文档提交的
[Verification 41452442408](https://github.com/xiak/matrix/actions/runs/41452442408)
还暴露了 MySQL 重启后健康采样时序与会话随机 ID 的六位 OTP 碰撞。不能用 S2 的成功
替代这些平台失败。修复后 IAM 前版本真实迁移通过（52.97 秒），授权 Profile 推进
通过（51.24 秒）；Windows 上完整后台旅程触及原六分钟时限，仍记为失败，未延长
该门禁。修复源码 `a162c1cc25591139aaa9ec5f662488da7ad30084` 的
[分支 Verification 41462108500](https://github.com/xiak/matrix/actions/runs/41462108500) 与
[PR Verification 41462128410](https://github.com/xiak/matrix/actions/runs/41462128410) 均全部
19 项成功，包含实际六产品、前驱迁移、恢复和权限门禁；
[Product onboarding 41462126164](https://github.com/xiak/matrix/actions/runs/41462126164)
的实际附件 `13150478207` 为十二项 `PASSED`，其 P1/P2 仍明确为 `NOT_RUN`。
这些固定源码的 Linux 成功结果不改写此前 Windows 超时；该 ELK 源码不包含 Redis。

签名候选 `matrix-v0.3.0-elk.1-c34eec1a1cd8` 安装后，APISIX 对真实控制台返回 502：
原静态服务器将所有页面的内联脚本哈希合并到每个 CSP，新增路由使响应头超过网关缓冲区。
当前实现只授权实际响应 HTML 中的脚本，保持严格 CSP；回归遍历全部内嵌页面，校验
脚本哈希、页面间隔离与网关响应头上限。UI 全包 race 与架构检查通过；固定 `a162c1c`
重建的签名 `.3` 安装真实登录页与控制台正常。安装成功判定的对应修复由
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)拥有。

当前切片的三个真实 PostgreSQL 18 存储门禁带 race 通过，包括固定前驱迁移、租户
旅程和依赖创建/删除竞争；前端 83 个测试文件、2164 个用例及九项导出脚本检查通过，
类型、lint、架构、样式和 352 个页面资源的可重复构建及内嵌一致性检查通过。
这些检查分别证明各自边界。签名 `matrix-v0.3.0-elk.3-a162c1cc2559` 的真实浏览器
在独立示例账号开通并创建 `elk-search`、`elk-views` 与 `elk-ingest`，均到达 READY/3。
Kibana 表单只选择准确 Elasticsearch；业务账号登录后创建数据视图，在 Discover
看到实际索引事件。用户手册保存安装、运行、数据视图、读取、维护和终止的真实截图。
平台 API 在 Kibana 活跃时以 `409 DEPENDENCY_IN_USE` 拒绝 Elasticsearch 终止，
恢复平台备份后同一保护仍有效。

同源码 `.3 → .4` 升级、`.4 → .3` 回滚及 `.3` 备份恢复后，ELK 的七个容器身份、
启动时间、重启次数、网络、挂载和端点均保持，七份凭据/配置及加密材料摘要保持。
各阶段均以原业务凭据实际读写 Elasticsearch、Logstash，并读取原 Kibana 数据视图。
恢复后浏览器重新打开数据视图可见五个阶段的事件；Matrix 旧会话下次读取失效，
原密码重新登录后读取正常。平台备份没有回退产品业务数据；发布身份与命令回执归
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)。

随后通过公开 API 终止 `elk-views`，操作 `operation-5cded9ffed1a77af28d408dddf4e6a0c`
到达 TERMINATED/6；真实页面显示终态、端点释放和配额归还。其后台服务令牌从
Elasticsearch 认证 200 变为 401，容器、网络及保护目录删除，端口拒绝连接；其他
四个产品容器保持，Elasticsearch 中的原数据、保存的数据视图和共享密钥保留，
Elasticsearch 与 Logstash 继续可写。最后按依赖顺序终止其余两个测试实例，三份
配额均无占用，三个实例的容器、网络、数据和凭据目录无残留。此证据接受本机
私有候选的功能闭环，不扩大为跨 Profile 升级、完整断网空缓存门禁或公开发布。

失败安装可能留下资源而从未获得端点。此时终止允许端点和凭据引用均为空；清理
失败后的再次终止保留原来的 RESERVED/CONSUMED 配额归还类型。只有确实清理完成
才能释放配额及依赖保护；非法产品配置也不能跳过清理直接标记 FAILED。

原生依赖管理通过 Compose runtime 的固定容器内 HTTP 能力执行，只访问已核对的
依赖容器回环端口，秘密通过标准输入传入，输出与时限有界，不跟随重定向。该实现
适用于 worker 自身运行在独立容器网络中的安装，避免把 worker 回环地址当作宿主机。
业务流量仍通过 Kibana 私网中的准确依赖入口，不向 worker 或其他租户开放整个私网。

### Redis 接入切片

本片先交付单节点 Redis `8.2.11`，以 `redis-8.2` 为封闭产品定义。8.2 是上游
[扩展支持系列](https://redis.io/docs/latest/operate/oss_and_stack/install/version-mgmt/)，
补丁身份依据 [8.2.11 发布记录](https://github.com/redis/redis/releases/tag/8.2.11)，
Linux/amd64 官方镜像固定为
`redis@sha256:8faf1ffc0fa573b9b0f5a8f886e45e27b498cdd5e9c7ee3c611856d30d0d4401`。
目录、worker、共享控制台和固定制品组装已完成集成；发布状态由 FEAT-005 统一维护。
2026-11-03，本机宿主 Docker 的完整 ELK/Redis 组合十八项通过（1526.59 秒），
其中 Redis 六项耗时 48.97 秒，覆盖认证、管理命令限制、TTL、AOF 确认落盘后的
重启保留、双作用域的私网/入口/数据/凭据隔离、结果丢失重放与独立删除。
真实 PostgreSQL 的前驱迁移、租户旅程与依赖竞争三项 race 门禁通过；相关契约、
适配器、目录、worker、发布/旧拓扑/回退保护及架构检查通过。
组合报告明确保留平台/发布门禁 `NOT_RUN`。固定实现
`764cff427698377f70c24264be59a9fc5606d123` 的
[独立 Verification](https://github.com/xiak/matrix/actions/runs/41485948364)
十九项全部通过，真实七产品 P1 为 325.39 秒；覆盖目录、原生读写、IAM 精确授权与
撤权、跨账号拒绝、配额、Operation、删除及 Audit。主线集成提交
`fd1eaa88879edb5d18879c2e55fb9175a190711d` 的
[main Product onboarding](https://github.com/xiak/matrix/actions/runs/41580343839)
十八项在 702.94 秒内全部通过。该次运行直接检出 main 的准确源码，不使用 PR 合成提交。
已读取实际制品 `13205378632`，SHA-256 为
`6244f617b69460feb7c57a18e24a2dc63aefa88216c894370f6c903891ec9a7e`；
报告为 `PASSED`，平台/发布状态仍为 `NOT_RUN`。同源码的
[main Verification](https://github.com/xiak/matrix/actions/runs/41580270859)
十九项全部通过，实际日志确认真实七产品 P1 在 409.50 秒内通过。
上述独立门禁不替代签名包的完整离线生命周期和浏览器验收。

当前离线门禁在原生引擎重启验收后，用同一签名安装中的真实页面完成 ELK、Redis
开通、单份配额、实例创建与详情读取，再按依赖顺序终止并确认端点释放及配额归还。
Kibana 从页面选择准确 Elasticsearch 依赖；每种产品保留安装、运行、终止三张截图。
浏览器只使用已有私有夹具中的管理员登录，不注入 Session 或改写产品响应。
浏览器驱动沿手册中的产品入口及菜单导航保留内存会话，并读取实际配额卡片确认
成功。固定 main 源码 `fd1eaa888` 的正式签名运行已通过全部 27 项浏览器检查，实际报告
与十二张截图均已读取复核；页面与服务器错误均为零。准确的生命周期、归档与
源码证据由 [FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)
拥有。该运行使用受保护正式密钥；公开发布状态也以该 owner 为准。早先本机手册截图的
固定源码归属保持不变。

本机 Windows P1 首次因 Docker 默认地址池耗尽而失败；有界探针复现后，只回收归属
明确的停用测试平台容器和网络，保留安装数据。重跑在第二个 Kibana 的三分钟就绪
观察边界失败（总计 734.74 秒）；未放宽边界，也未把该次运行改写为通过。上述 Linux
成功结果分别证明其运行环境，不承诺 Windows 启动时延。

同一固定实现的私有签名包已通过已有 ELK 安装升级、Redis 真实页面开通与创建、
原生端点读写和 AOF 确认落盘后的强制重启。两个 Redis 的兼容升级、回滚、指定备份
恢复与不含 Redis 旧包的回退保护由
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)拥有。
用户流程与真实截图见[Redis 使用示例](../user-guide/services-and-applications.md#示例开通并验证-redis)。
恢复后经公开 API 分别终止两个测试 Redis。第一个实例的容器、网络、数据、凭据
和端口精确释放，对照实例的容器身份、启动时间、网络、挂载与凭据保持一致，
仍能读回原值并继续写入；最终两个实例均 TERMINATED，两个配额全部归还。
终止后的真实页面展示端点释放与配额归还，不把请求已接受当作清理已完成。
这仍不是全新安装的断网空缓存 Gate C 或公开发布证据。

产品使用每实例独立的 `matrix` 业务账号和随机密码，关闭匿名默认账号；原始凭据
仅保存在保护目录中，ACL 使用密码摘要。配置固定为 AOF、每秒同步和
`noeviction`；可用数据内存限定为规格内存的一半，为运行时和持久化保留余量。
开发型为 0.5 vCPU/512 MiB/10 GiB，标准型为 1 vCPU/1024 MiB/20 GiB；
StorageGiB 沿用平台的规格声明，不由该值推导文件系统硬配额保证。AOF 机制和
业务备份不同，异常断电仍可能丢失最近约一秒写入，依据
[Redis 持久化说明](https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/)。
平台升级/恢复须保留已有数据与密码，不重建实例来模拟恢复。

业务账号支持普通数据读写、连接、事务及发布订阅；禁用配置、ACL、模块加载、
复制拓扑和外连迁移等管理能力。实际白名单与拒绝行为须由真实 Redis 协议证明。
固定私网及连接入口沿用 `localcontainer`，输出不含密码的连接端点；租户不能提交
镜像、启动参数、ACL、文件路径或原生配置。Cluster、Sentinel、主从、模块、Lua
扩展、引擎升级和业务数据备份不在本片范围。

现有 owner 继续分别持有产品目录/数据库约束、公共契约、worker、共享页面、制品
与发布恢复；只有 Redis 自身的原生配置/协议差异新增 `localredis` 适配器。
S1/S2 扩展现有 `test/managedserviceonboarding`，P1 扩展实际产品进程门禁，
不复制 IAM 求值、配额、Operation 或生命周期用例。验收包括未认证/错密码拒绝、
真实读写与 TTL、AOF 确认落盘后的重启保留、双租户私网/入口/数据/凭据隔离、
删除一方后另一方继续读写、结果未知重放和无残留清理，再完成真实页面及同
Profile 签名包维护。未通过相应门禁前不填入已验收状态。

### 双方交付边界

- 产品团队交付固定版本的产品定义与规格、不可变制品、封闭配置、`Provisioner`
  实现、真实协议探针、数据及凭据处理规则和自己的运行验收结果。
- managedservice 拥有租户资源、开通、配额、幂等命令、Operation、事务、工作租约
  和 fencing；IAM 决定权限，产品入口执行检查，Audit 接受事务中的事实。
  适配器不能根据租户传来的 ID 自行推断已经获权。
- 平台团队集成目录与 worker 注册、配置解析与依赖授权、控制台、制品清单、安装
  拓扑和恢复清单，并执行产品 API、IAM 与签名发布组合的门禁。
- 基础实例生命周期复用 `managedservice` 的资源与 Action。新增专用操作时先由
  产品 owner 定义版本化 API、资源和当前对象校验，再按 FEAT-IAM-008 接入权限；
  不因新增一种服务就复制 IAM、配额或另建一个通用产品引擎。

### 适配器 v1

`api/adapter/managedservice/v1` 是产品实现消费的公开 Go 契约；worker 的 composition
root 注入实现。它不是远程注册 API、运行时插件 ABI 或租户上传的部署模板。
`ProvisionRequest` 的 tenant、instance、operation、offering、version、region 与
quota 均来自已经接受的权威事实，`ProvisionResult` 只返回端点和非秘密凭据引用。

| 方法 | 必须满足的行为 |
| --- | --- |
| `Ready` | 核对运行环境、固定制品及产品前置条件；不创建租户实例。它不是全量实例巡检 |
| `Ensure` | 校验精确身份与产品配置，先观察再执行；首次、等值重放、进程重启及结果丢失后收敛到同一实例。成功必须证明产品真正就绪，保留稳定端点、凭据引用及已有数据 |
| `Delete` | 只删除能证明属于该实例的运行资源与按约定应删除的数据、凭据；等值重放成功，依赖服务与其他租户不受影响 |

操作超时、取消或错误不证明效果回滚，调用方须以原身份重新观察和收敛。适配器返回
可脱敏的失败，权威服务映射公开错误；本地路径、原生命令、秘密及原生日志不进入
公开错误、Operation 或 Audit。工作状态和审计事实仍由 owning use case 写入。
worker 从领取工作之前开始使用同一绝对租约期限，开通、终止及补偿删除共用剩余预算；
领取响应迟到或租约到期后不再启动效果、补偿或写入终态，留待权威队列重新领取。
单次效果期限不能长于租约；数据库 fencing 仍须验证每次结果写入的当前令牌。
适配器不能自行从仓库拉取镜像或构建；制品必须已由受信交付准备并固定身份。

### L/K 适配器配置契约

运行验收 owner 为 `test/managedserviceonboarding`，版本固定为 Elastic `8.19.23` 与 Redis `8.2.11`。
Logstash 与 Kibana 实现分别由 `app/adapter/managedservice/locallogstash`、
`localkibana` 拥有，验收直接调用实际适配器。旧的测试专用 Kibana 实现已删除。
适配器输入来自受信权威；其运行结果不替代当前用户的依赖使用授权与平台事务验收。
两种产品复用 `localcontainer` 的目录、配置保护、生命周期与固定网络入口。
Elasticsearch 与 MySQL 的旧网络迁移共用现有迁移机制，各产品仍拥有准确挂载和入口。
Kibana 在本实例的进程间锁内发行、校验、撤销专属凭据；恢复清单在外部效果前可见。

| 项目 | Logstash | Kibana |
| --- | --- | --- |
| 配置修订 | `http-json-file-v1`，固定 HTTP JSON 输入和持久 JSON Lines 输出 | `elasticsearch-ui-v1`，固定对应版本的 Elasticsearch 依赖 |
| 不可变绑定 | 精确租户、实例、规格、镜像及配置修订 | 同左，另绑定同租户 Elasticsearch 的准确实例、观察版本、引擎版本、区域和固定制品 |
| 秘密 | 生成的输入认证密码只写保护文件 | 每个实例的 `elastic/kibana` 服务 token 独立发行和撤销；会话材料按实例隔离，保存对象和报表密钥由 Elasticsearch 持有 |
| 依赖 | 不要求 Elasticsearch；通过真实输入及落盘证明处理效果 | 依赖必须同租户、版本和区域一致；由受保护实例记录解析固定入口，Kibana 只连接本实例私网内的准确依赖转发入口 |
| 变更 | 已创建实例的配置不能原地改写；漂移拒绝并保留原实例 | 同左；删除 Kibana 不删除其 Elasticsearch 依赖 |

原生 Pipeline DSL、任意环境变量、主机路径、URL、镜像、shell 或 Compose 均不是
可直接添加到租户请求的通用扩展字段。正式产品需要更多配置时，先由产品 owner
增加有界类型、校验、不可变修订及敏感字段交付约束；将精确配置引用纳入原命令
摘要、持久化、worker 恢复、当前依赖授权与 Audit。依赖不能仅凭调用者提供的
tenant 或 endpoint 视为可信；适配器也不能根据存在的目录或网络推断 IAM 已授权。

### 接入验收与发布交接

| 门禁 | 判定与责任 |
| --- | --- |
| S1 契约与隔离 | 产品团队证明非法身份、规格、跨租户依赖、版本或配置漂移在运行效果前拒绝；秘密不出现在部署清单与返回值 |
| S2 真实运行样例 | 用真实 ELK 制品验证就绪、业务协议、等值重放、重启后数据及身份稳定、结果丢失后恢复、精确删除与重复删除；依赖和旁观实例保持 |
| P1 平台集成 | 平台团队证明目录/worker/制品/UI 对应一致；真实用户开通、配额、创建/读取/终止、跨租户拒绝、撤权、幂等恢复及 Audit。没有运行实现的产品不能发布 |
| P2 发布验收 | 在同一固定源码上完成独立 CI 和签名包的离线安装、浏览器旅程、平台升级/回滚/恢复与数据保留；结果归本 FEAT、FEAT-IAM-008 和 FEAT-005 各自 owner |

接收单必须给出固定源码、制品身份、配置修订、测试命令/结果、数据与删除语义、
依赖清单、失败恢复及负责人。S1/S2 可以作为产品团队交接证据；缺少 P1/P2 时
保持未发布，不对外声称已纳管。业务引擎升级、HA、业务数据备份、任意 Pipeline
编辑及动态产品上架各自需要明确合同与门禁，不从基础样例成功推导支持。

### 产品团队适配器验收证据

2026-11-02，替换测试专用 Kibana 后，实现源码
`f057b231780b7975ab67b64b78088f5f6f291036` 的 ELK 适配器完成本机门禁。
运行使用 Linux/amd64、Go 1.26.3 与 Docker Desktop 29.6.2 的宿主机 Engine；
工具容器连接主机 socket，没有启动 DinD。固定镜像摘要由
[制品清单](../../test/managedserviceonboarding/artifacts.json)拥有，临时入口镜像从当前
源码显式构建；适配器本身不构建、不下载制品。

- S1：Windows 的全部受管产品适配器与相关业务回归通过；Linux 的 K/E/MySQL、
  共享容器层、reconciler 和架构检查通过。Kibana 覆盖两个 provider 对象并发收敛、
  依赖漂移、缺失凭据、外部保存对象缺失密钥、凭据发行及撤销失败。已有 Logstash
  绑定不增加空依赖字段，其他产品拒绝意外依赖。相关 worker、安装契约回归与 vet 通过。
  另有三个 worker 租约回归先在旧代码复现，再在 Windows/Linux 修复通过：过期不能
  开始补偿、补偿不能延长原租约、迟到的领取响应不能开启新效果。
- S2：完整 ELK 真实运行 **1105.35 秒**，报告 `PASSED`，十二项齐全。
  Logstash 231.13 秒、Elasticsearch 530.98 秒、Kibana 336.97 秒。
  报告中的 `platformAndReleaseGates` 保持 `NOT_RUN`。
- Logstash 与 Elasticsearch 分别使用两个受信租户作用域，证明网络、端点、数据及
  凭据独立，外来密码被拒绝，私有地址与主机入口双向不可达。重启后重复验证；
  删除 A 后，B 的容器身份、启动时间、网络、挂载和数据保持，且可继续写入。
  Elasticsearch 还从真实直连端口前驱迁移，保留数据、凭据及端点，停止实例保持停止。
- 同一 Elasticsearch 上的两个 Kibana 使用独立服务 token、会话密钥、cookie 和端点。
  真实 API 创建的数据视图由两者读取；重启与等值重放保持身份。Kibana 之间及
  Kibana 与 Elasticsearch 私有地址之间双向不可直连，准确依赖转发通路可用。
- 原生服务 token 创建已生效但响应丢失后，由新 provider 以原身份收敛；撤销已生效
  但响应丢失时，容器已停止、保护材料仍保留，重试完成清理。删除 A 只使 A 的 token
  返回 401，B 仍通过原生认证；全部删除后重建，原数据视图及共享密钥继续使用。
  随后补充逐字节核对删除及重建前后的共享密钥和重建配置，Kibana 定向运行
  332.54 秒通过；其报告为五项 `INCOMPLETE`，不另称完整 ELK 门禁。
  这些检查不声称执行了付费连接器的加密秘密解密测试。
- 本轮产品实例、数据、凭据、网络与临时入口镜像已由各自 owner 精确清理。
  原生协议的秘密与日志没有进入验收报告。失败时保留现场，不能确认清理就不报告通过。
- 适配器基线的测试同步修复固定为 `deb7287f2`。其
  [push Verification](https://github.com/xiak/matrix/actions/runs/41438812501) 全部十九项通过；
  [Product onboarding](https://github.com/xiak/matrix/actions/runs/41438819177) 的实际制品报告
  `13137893156` 为 `PASSED`、十二项齐全。该提交的
  [PR Verification](https://github.com/xiak/matrix/actions/runs/41438819205) 在 MySQL 原生运行
  状态断言失败，未把它记为通过；后继断言补充非秘密实际状态，当前平台切片需重新执行全部门禁。
  平台权限、并发删除保护、默认目录、控制台和签名交付不由这份适配器报告证明。
  Logstash 已验收的私有候选与对应固定源码仍归上节，不把旧报告改写为本轮结论。

[重型验收](../../.github/workflows/heavy-acceptance.yml)在全仓回归通过后执行
产品接入、权限和真实运行门禁。产品接入报告由 `managed-product-contract` 生成。
该切片的独立检查见
[PR #14 检查](https://github.com/xiak/matrix/pull/14/checks)。交接须同时检查测试退出码、
报告结论与源码，不将跳过或部分子测试生成的 `INCOMPLETE` 解释为通过。

## Console architecture

The replacement UI is a Matrix-owned Next.js 16 and React 19 App Router
application. It preserves the fixed donor's complete route, provider,
repository, scene, renderer, and public-component architecture rather than
reducing that application to a component library. Next.js performs a static
export at build time and the immutable result is embedded into the existing Go
UI binary. A Next.js server, React tooling, package manager, and donor source
are never production runtime dependencies. Production installation remains
offline and makes no browser-side external asset request.

Client navigation prefetch is part of that delivery boundary. The pinned
Next.js exporter has a [Windows segment-path encoding defect](https://github.com/vercel/next.js/issues/92339);
the build normalizes only generated segment filenames into the router's flat
URL convention before embedding, without duplicate paths or runtime aliases.
Already-correct exports are unchanged and target collisions fail before moves.
Go embeds underscore-prefixed files throughout this owned generated directory,
as required by [Go's directory embedding rules](https://pkg.go.dev/embed#hdr-Directives).
Source, assets and build scripts participate in the deterministic build ID.
The preview flag has one compiler-boundary interpretation: only explicit `1`
enables it; unset, `0` and other values compile as `0`. The build ID and Next.js
environment replacement consume that same canonical value without changing
the caller's environment. Development uses the same explicit flag: hot reload
does not substitute MOCK repositories for the real API. The runtime gate
covers unset, zero, invalid and explicitly enabled development configurations.
The embedded-export gate builds real production output twice, with the flag
unset and explicitly `0`, and requires both inventories and the committed
embed to match by path and SHA-256. Drift remains an error, with bounded
missing/unexpected/changed diagnostics rather than rewritten asset payloads.

The static transport and presentation query contracts are deliberately
separate. The host admits only bounded, singleton presentation keys used by the
console. These include workspace navigation (`view`, `action`, `item`, `service`,
`section`), entity workspaces (`id`, `tab`, `resource`, `method`), directory state
(`scope`, `state`, `association`, `q`, `kind`, `retention`, `check`, `category`,
`read`, `topic`, `environment`) and the shared `region` selector. The static host checks
the admitted overview, tenant, security, DevOps and SSO query combinations.
React owns filter normalization and visible feedback. Next's `_rsc` token is admitted only
on exported text segments. Invalid UTF-8, control characters, duplicate or
empty values, unknown keys and authority selectors are rejected. Queries never
select different static content or grant API authority; every API independently
authorizes requested data. A rejected browser document renders a branded,
non-secret recovery page, while router segments retain the machine-readable
problem contract for the existing route error boundary.

The first end-to-end component chain is:

```text
Next.js App Router entry
  -> route parser
  -> ControlPlaneProvider
  -> ControlPlaneRepository (real public API adapter)
  -> ConsoleScene
  -> internal ConsoleShellRenderer
  -> @ui/xiak Layout, Sider, Header, Button, Input, Badge, and Typography
```

The donor shell is translated as a whole into PaaS language:

| Donor shell responsibility | Matrix control-plane responsibility |
| --- | --- |
| guild rail | favorite-service shortcuts and the Dashboard entry |
| channel/context sidebar | platform directories at platform scope and overview, specifications, instances and quotas within each managed product |
| chat/content page | selected control-plane workflow or resource detail |
| right workspace | order review, installation Operation, or contextual inspector |
| user settings dock | authenticated principal, role summary, and revoking logout action |

The social domain, labels, content, and mocked workbench data do not cross the
boundary. The route and scene vocabulary is rewritten around offerings,
entitlements, regions, installations, and Operations; no guild, channel,
direct-message, friend, or social billing type remains in target source.

Public components use semantic Ant Design-style names and a stable
`@ui/xiak` facade. Parser, wire, scene, and renderer types never leak through
that facade. Business clients do not fetch from leaf components. Server data
stays behind the repository and in the owning provider/application state. Only
transient cross-region shell state may enter a client store. Global CSS owns
reset and the palette-to-functional-to-semantic theme tokens; components use
scoped styles and functional tokens instead of donor hash classes, inline
styles, or raw theme colors.

The application defaults to a Figma-inspired neutral-gray dark theme with blue interaction states. `next-themes`
registers three explicit preferences: dark, mixed and light; system follows the
OS light/dark preference and never resolves to mixed. Palette primitives and
semantic tokens remain in `tokens.css`; `data-theme` selects their mappings at
the root. Light covers the whole interface, including the brand header,
favorite rail, global popups, content dialogs and portalled dropdowns. Mixed
keeps a light workspace and content dialogs, while `data-surface="shell"` on
the global header, favorite rail and header popups reuses the complete dark
semantic mapping. Dark applies that mapping to the entire interface. A
portalled Select carries its originating surface identity, not a frozen theme
value, so an already open menu follows theme changes without a remount.
The cascade order is `base` reset, `xiak` public controls, `features` loading
compositions, then unlayered feature composition. Every layered stylesheet
declares that complete order before its first layer block, so a lazily loaded
control cannot register `xiak` before `base` and have the form-font reset
override control typography. The style gate enforces the shared prelude;
layout and control overrides do not depend on Next.js chunk order.
Public controls share sizing, radii, focus, disabled, and semantic status treatments.
The style gate resolves all three themes at workspace and shell boundaries,
including brand, normal text, status, input boundaries, focus and notification
badge contrast. It also rejects light surfaces with dark backgrounds (or the
reverse) and mismatched native color schemes. Content grids respond to the
available width so a contextual workspace does not make the overview unreadable.

`AppearanceProvider` composes the theme and locale providers without remounting
IAM state. `next-intl` owns typed message lookup, ICU interpolation and locale
formatting; `src/i18n/messages` owns `zh-CN` and `en` resources with key-parity
and message-format tests. Dates and numbers in migrated views use its locale
formatters rather than string concatenation; the initial formatter time zone
is explicitly UTC. The static console does not introduce locale routes,
middleware, cookies, or a production Next.js server. Only non-secret display
preferences (`matrix.theme`, `matrix.locale`) may enter local storage. Blocked
storage remains usable for the current page; language changes synchronize
between tabs and update the document language. Authentication errors remain
language-neutral codes in application state and are translated at rendering.

Login, IAM, the global shell, Dashboard, managed-service workflows, resources,
Operations, DevOps, monitoring and logs use the same theme and keyed-message
boundaries for interface copy. Source-provided names, descriptions, environment
names and event contents remain data; changing language does not rewrite them.
The existing Next.js 16, React 19 and TypeScript stack is retained; Radix UI
supplies tab and radio-menu keyboard/focus semantics behind `@ui/xiak`, with
CSS Modules owning their appearance. The static host's CSP is unchanged:
`next-themes`'s bootstrap script is covered by the exact embedded script hash,
native color-scheme is set in CSS, and Radix tab wrappers omit generated inline
styles at the public-component boundary.

The desktop shell has a product sider, stable header, primary content, and an
optional contextual panel. Compact mode uses one overlay at a time and leaves
the active task reachable. The login route and every authenticated route must
remain keyboard usable, visibly focused, reduced-motion compatible, and
readable at 360 CSS pixels without horizontal page scrolling.

The shell builds navigation from the current identity and the authorized
product list. Personal and authorized management links share the portal
menu with the installed products.
A layout change must preserve each permission check and the route of every
shortcut. Permission changes apply to the header and the empty-state action
together.

`ContentPage` owns the page heading and action area. Use `Card` with
`variant="plain"` for a full-width section and retain an accessible table
name even when the page title makes a second visible heading redundant.
A populated enterprise directory keeps onboarding in the header. Names
and IDs align with the first column heading in both the directory and
the overview. The company mark appears on the detail page. The tenant
limit dialog uses the shared panel radius and control sizes independently
of the surrounding table. An empty directory presents onboarding once
below the illustration. Filtering retains the query and hides pagination
when the result count reaches zero.
Opening a company or starting onboarding captures only the search text,
page and page size in the current session. Returning reloads the directory
and restores the available page and scroll position. A new session starts
with an unfiltered list. Long IDs use the table's expandable identifier.
Details, onboarding and tenant creation use the shared heading and return
control. A tenant limit or a failed read cannot expose a creation form.

The platform tenant directory distinguishes a successfully read empty
collection from an empty cursor page and from a failed read. The first
keeps one permitted action in the empty state. Cursor pages retain their
navigation. Protected accounts and recovery instructions stay below the
directory. An unresolved operation or recovery error takes priority above
the current task. Expanding help must keep the main action in place.

Enterprise and standalone tenant onboarding share `FormField.Group` and
`Wizard.Footer`. Fields use two columns when space permits, with 16px
between rows and 24px between columns. A group at or below 26rem wide
(520px at the default scale) uses one column.
The last unpaired field spans the row. The action bar keeps the focused
input visible and leaving a dirty form requires confirmation. Installed
products and platform status share a product table. A failed readiness
check leaves readable product data accessible and can be retried.
Tenant identity, product details and platform status use the summary
layout of `Card.Facts`. A customer's enterprise link is the last fact. It
requires a verified tenant read and cannot enable either lifecycle action.

Enterprise and IAM workflows use `Wizard` to separate progress, fields
and actions with spacing and two subtle rules. The full step list shows
the current label once. At 40rem and below it gives way to a progress
indicator and the current heading. The full-page action bar stays at the
bottom of the available content area through short and scrolling steps.
Embedded reviews and results keep their actions beside the content.
Step changes focus the heading, and returning to edit a policy focuses its
name. Fields that receive focus behind the action bar scroll just far
enough to clear it. A completed IAM workflow replaces progress and
editing hints with a single result and its next actions. An unresolved
request retains its recovery path.

`Statistic.Group` presents related overview metrics on one muted surface.
Short separators divide the metrics. The layout wraps into two columns
or one as the available width shrinks. A secondary link or retry sits
outside the metric link and shares the space reserved for its hint.
Retrying a failed metric reloads only its source. A single divider
separates the main directory from recent activity or account shortcuts.
Recent activity excludes the platform's own audit reads and describes
only the window that was read.

Direct entry to the audit directory consumes the authorized first page
once, within the current credential and scope. Refresh, filter changes and
cursor navigation each request a fresh page. Pending rows keep their
current page number and cannot open a detail until the read finishes.
An unavailable service offers retry. A denied read exposes no records.
The filter form uses three, two or one column according to its width.
On small screens the result aligns with the event name and the time and
sequence use the full row below it.

The frame and `@ui/xiak` own overlay appearance and interaction. A feature
provides the trigger, content, and task state.

- Use `SelectionMenu` for choices, `ActionMenu` for commands, and `Select` for
  form choices. A custom anchored panel uses `popoverSurface` and `usePopover`.
  These surfaces share an opaque theme background, border, radius, shadow and
  reduced-motion behavior. An outside press or focus moving away dismisses
  the panel without redirecting focus. Escape returns focus to the trigger.
  `App.Base` hosts portalled controls in the shell's stacking context.
  A menu inside a drawer or dialog stays inside its focus boundary.
  On touch, a tap to dismiss a command menu cannot also activate a row below it.
- Use `Drawer` when an inline panel becomes a blocking compact surface. It
  preserves the form subtree, isolates sibling controls and covers the full
  viewport including the header. The backdrop and Escape dismiss the drawer.
  Use `Dialog` for a task that requires an explicit decision. A dialog above
  a drawer takes over its mask and focus until dismissed. Backdrop clicks
  leave the task intact and a pending mutation blocks dismissal.

Table-backed directories use `Table.Footer` and `TablePagination`. The page
summary stays on the left and page size and navigation stay together on the
right, including when all results fit on one page. A complete client
snapshot with no matches omits the local page counter. Cursor navigation
and continuation actions remain reachable when the loaded subset has no
matches. A server cursor never implies an unknown total or a page size the
server cannot honor. Embedded relationship and evidence lists use the
adaptive controls described below.

IAM directories use the shared `TableToolbar`. Search and structured
conditions are independent. Applied conditions and their clear action
share a row below the filters, so selecting a value leaves the fields in
place. Escape closes a nested select before collapsing filters and
returning focus to the trigger. Resetting a search with no matches returns
focus to the input. On compact screens, rows retain field labels and
group related values under the identity. Selection applies to the visible
page. User directories without batch support omit selection controls and
explain the restriction beside the result count.

### Unified cloud UX system and preview

#### UX release and live-adapter continuity

The combined console under `app/ui/platform` owns the UX release baseline. Preserve its approved pages, service navigation,
public components, themes, locales and complete isolated MOCK journeys.
Useful fixes from another branch are reviewed as bounded slices through the
existing adoption record; they do not replace this shell or silently remove
accepted workspaces.

MOCK acceptance is an intermediate UX release, not production authorization
or real-runtime acceptance. Subsequent public-API integration adapts the
existing repository and composition boundaries so the accepted renderers and
interactions are reused. Contract gaps must be explicit; they do not justify
a second implementation of the same UI. Installed-product visibility and
resource authorization still come from the accepted backend authorities,
never from preview state or the presentation registry. Formal login/API
verification remains deferred until the other UX acceptance is reviewed;
the separate one-click MOCK entry remains available meanwhile.

#### Product service-enablement experience

The managed service catalog uses one responsive table for product identity,
engine version, availability, published shapes and actions. Each supported
offering links to specifications and its own workspace. Both
destinations use the product service reference. The catalog does not read
activation status. Small screens retain labelled fields and both links in
each record. The specifications table and instance directory share the
page gutter. Quota records align purchased, in-use and available counts
across rows. Their status and activation time remain with each entitlement.

Product overview places the offering identity and actions above one
`Statistic.Group`. Its four links keep the product scope and apply the
available-quota or ready-instance filter where indicated. First-use
details share the page surface with one muted band for the account.
The gate keeps activation, quota, resource access and authorization
recovery separate.

First-use enablement is an Account-scoped service state, separate from quota
entitlement, human IAM grants and resource-level service-role consent. The
reusable `ServiceActivationGate` receives the current Account/service facts,
independent enablement and workspace-access facts, and optional preview notice.
The isolated MOCK requires its explicit acknowledgement; the accepted LIVE
`PERMISSION_ONLY` contract is a direct action and does not invent legal consent.
The gate keeps product identity visible while checking, handles unavailable,
failed and pending states locally, and admits resource content only for the
matching Account/service scope and presentation admission fact.
Presentation admission is not a request-time IAM decision: every LIVE directory
and mutation still depends on its owning service's authorization.

The identity matrix is capability-driven rather than inferred from login names,
policy names, a generic administrator label or the fact that the service was
enabled:

| Operator context | Enablement | Resource access after enablement |
| --- | --- | --- |
| Account resource owner | Subject to the service's current enablement capability and Account eligibility | Existing ownership rules remain the authority; enablement adds no user-policy attachment |
| Subuser or customer Role delegated enablement authority | Allowed only when the exact service enables delegation and the current caller is authorized | Still needs separate resource Actions; authority to enable does not imply authority to create/read/delete resources |
| Subuser with product-resource grants only | Cannot enable without the separate enablement capability | May use the already-enabled service within those grants |
| Ordinary ungranted subuser or collaborator | No default enablement authority | No default resource authority; collaborator access is evaluated in the target Account context |
| Automated service identity | Requires an explicitly supported API/capability and applicable consent rules | Uses its own service-role grants; never inherits the human operator's grants or ownership |
| Installation/platform or external directory administrator | No default authority to enable services for customer Accounts | Product publication, directory administration and customer resource access are separate authorities |

Account is the resource-owning tenant boundary, not another login identity.
Opening a tenant Account, enabling a service for that Account, delegating a
human's Actions and allowing a service Role to operate resources are separate
workflows. A collaborator's ownership of its source Account does not grant
ownership in the target Account; an administrator child remains a child. The
UI never derives any of these abilities from the display name or identity label.

The four private managed-product designs use permission-delegated activation,
not a root-only rule. A future product requiring original-primary, human legal
consent, verified identity, billing or third-party consent may not be published
as available until its closed prerequisite, server validation, stable denial,
Audit and real-runtime gates exist. The current UI does not fabricate a positive
owner-only flow or treat MOCK acknowledgement as legally effective consent.
Product prerequisites can narrow eligibility; they never grant resource Actions.

LIVE activation-directory reads and activation commands must be independently
authorized. Neither a readable activation record nor permission to activate
authorizes product-resource reads or mutations; resource-only authority likewise
does not prove authority to read the activation directory. The preview's
workspace-admission flag is only a scenario input, not an adopted generic permit
or backend field. LIVE composition uses the exact collection capability only for
the activation button. A forbidden activation read permits an ordinary product
resource probe rather than fabricating a disabled service; the product API still
authorizes that request. Switching Account, product or effective credentials
invalidates prior activation evidence before any resource read is admitted.

Product activation is an Account-scoped capability independent from product
resource reads and mutations, service-role consent, billing eligibility and
organization policy. The console admits each control only from the exact current
capability and resource scope; a generic administrator label never implies
activation or resource authority. Product-specific restrictions must be supplied
by the owning service contract rather than guessed by this component.

Managed products use this gate for their overview, instances and quota pages.
Their specifications pages read only the same authorized offerings as the
platform catalog. A reader can compare a product's engine versions, CPU,
memory and storage before activating it. The product is identified by the
offering's service reference. Results for other products never fill an empty
specification list. Isolated MOCK consent is stored
per Account and presentation service key, survives product-page navigation, and
can be reset for repeated review. Its scope and first operator/notice/time are
strictly parsed; records contain no bearer, credentials or user-policy data.
Four explicit preview capability scenarios cover owner, enablement-only,
resource-only and ungranted subuser, with failure/retry. Scenario changes do not
switch the authenticated identity. Header/workspace installation and quota
actions are absent until the same gate admits the product workspace.

The existing data provider and product gate share matching-product presentation
admission. A closed first-use, unavailable or no-resource-access page projects
its fixed service frame immediately without loading quota/installation data,
display metadata enrichment, resource refresh or installation polling. Opening
one product cannot admit another product's reads. On reset or loss of admission,
the product returns to its independent first-use state; late resource failures
and terminal-poll completions cannot restore resource controls or initiate a
directory refresh. Resource errors are rendered inside the admitted product,
not above its opening workflow, and never reverse a confirmed opening fact.
Authentication feedback remains independent. This controls UI side effects,
not backend authorization.

The strict LIVE client adapts fixed managed-service source
`b015b07864c2fcdf85129d57a0babe8332e3356f`, whose public activation wire is
unchanged from parent `599d994cddda5f1cb2ee1b4f53b84eafd1458e58`. It reads the
sorted service-definition directory and exact collection
`activationCapability`, reads one Account-scoped activation by service ID, and
submits only `{service:{id,revision,contentDigest}}` with a caller-owned
`Idempotency-Key`. A `404` activation read keeps first use closed; a `403` does
not block an independently authorized resource page. Unknown write results are
reconciled through the exact activation read while the client freezes the
credential owner, Account/service, full service-definition commitment, request
body and original key. A matching `200` is the only result that opens the
workspace. A `404` remains an unknown command outcome but permits an explicit
operator replay with the same key and byte-equivalent body; `403`, temporary
read failure and mismatched commitment remain UNKNOWN and offer only explicit
GET inspection. None of those states automatically submits another POST. The
ordinary, pre-command `403` resource-probe behavior remains separate from this
original-command recovery. Malformed, extra-field, route-mismatched or stale
commitment evidence fails closed. Activation creates neither a human policy nor
a service Role, and quota, resource access and service-role consent remain
separate workflows.

The combined console separates the tenant product launcher from administration.
Application hosting has a direct product link. The account menu opens IAM,
audit, and region administration. These destinations remain available when
managed product discovery fails, stay outside product counts, search,
favorites, and recent services, and cannot be promoted into the launcher by
a colliding service identifier. Each resource API authorizes its requests.
Preview-only services remain absent from LIVE.

Managed products are added only from the backend service-definition directory,
which is read lazily while the launcher is open. Loading and retry use the
single progress track on the global Header's bottom divider. The hosting
link stays usable while the request is pending. Failure and its retry action
appear beside the directory results. Closing the launcher clears its progress.
An accepted destination hands progress to the content Header until the route
commits; it does not keep or duplicate the global product-launcher track.
Backend entries provide managed-product membership, names and descriptions; the
presentation registry supplies only implemented destination/category/icon
metadata. Missing permission, expired authentication, transport failure and an
empty result are distinct managed-directory states, never a fallback to the
static MOCK managed-product list. Unknown service IDs are shown as not yet
supported without inventing a link. Changing effective credentials hides old
managed entries immediately and discards late reads. Saved navigation preferences
cannot make an absent managed product visible. Catalog cards enter the exact
product route named by their backend service-definition reference rather than
skipping first use into generic quota management. Neither source grants
activation or resource authority; the existing product gate remains authoritative
for presentation admission and every request retains its server-side checks.

Existing quota/installation interfaces retain their own contracts. The four
frontend product route keys are service-definition IDs, not IAM ProductIDs:
current authority still has one `managedservice` ProductID, with exact Offering
IDs `postgresql-18`, `mysql-8.4`, `elasticsearch-8.19` and `rabbitmq-4.1`.
Offerings carry their exact service-definition commitment and product scenes
filter offerings, entitlements and installations by that relation. When optional
catalog enrichment is unavailable, the route's published Offering identity still
scopes the independently authorized installation read. Browser MOCK state is
never read by LIVE. This is strict client and regression evidence. IAM fixed the
corresponding response-loss authority-process gate at `e00f17726f`; its adoption
of the current UI and successful real-IAM browser run remain required before
release acceptance.

#### IAM workspace interaction contract

The console contract is Matrix-owned and must be recorded before its
implementation slice starts. The browser never becomes authorization authority;
custom policies, resource-granular decisions, role sessions and conditions stay
explicit preview capabilities until IAM publishes and accepts the corresponding
contract.

| Workspace | Matrix interaction contract |
| --- | --- |
| Overview | Keep one evidence-first information flow: counts and recent actions, then an actionable security snapshot, permission principles and high-privilege candidates. The snapshot derives from the same workspace state, keeps exports secondary, and never presents simulated protection as real MFA or a real security assessment. |
| Users | Project Account + RootIdentity as a compact owner summary and independent protected detail; only User rows participate in group, grant, credential and lifecycle tasks. Copying permissions must describe precisely which direct bindings or memberships are copied; it never clones passwords, keys, boundaries or role sessions. |
| Groups | Use a two-step group-only journey: details, then review. Creation produces an empty group and opens its detail. The fixed LIVE contract reviews and changes one member or direct-policy relationship per request. The isolated MOCK may select up to 30 members only as an explicitly labelled future-batch interaction preview; it does not add a LIVE endpoint or turn client-side request loops into an atomic command. Group detail explains inherited-grant impact. A group is not a login identity and cannot be assumed. |
| Policy directory | The default tab puts search and filters directly above the returned policy name, type, scope, lifecycle status and update time. Search accepts the name and stable ID. Returning from a detail keeps the current identity's query, filters and page. Only the policy tab offers the authorized creation action. Permission refresh has a labelled icon button. The other tab is a read-only product reference for actions and scopes. Both directories page the bounded snapshot locally when it exceeds the smallest page size. |
| Policy inspection | A readable policy opens on its authorization statements. Tabs switch to version sources, original JSON and, for authorized customer policies, version history. The adjacent information panel exposes the directory's full stable and default-version IDs even if the document read is denied. Each statement pairs its effect with its own resources and conditions. Every statement, including historical versions, uses the same counted tabs for actions, resource scope and any conditions. Each tab has its own search. Browsing actions shows service groups even for one service. Searching matches individual actions directly. Each version shows its published action set once, using the authored exact actions for legacy versions. Original JSON preserves authored wildcard expressions. Product reference details present the calling service, revision and total Actions together, with the full content digest available on demand. Search covers all Actions before paging, including condition keys and localized targets, credential methods and scopes. IAM evaluates effective access for each request. |
| Policy creation | Four entry points share one content-area edit/configure/review draft and save contract. The product-function entry selects registered Matrix capabilities; project permissions are explicitly unavailable. Templates copy into custom policies, never mutate presets. Resource-tag conditions remain distinct from policy metadata tags. |
| Policy editor | Use a code-owned preview capability catalog and structured statement editor. Invalid drafts remain editable; errors block progression, warnings explain broad access. Unsupported syntax cannot be silently dropped when switching modes. |
| Policy detail | Present a readable effect/action/resource summary, full JSON, bounded versions, exact linked subjects and separate boundary references. Group links lead to affected members and their named inherited grants. Previewing an old version never activates it. |
| Roles | Keep `CUSTOMER` and `SERVICE_LINKED` roles as different product workflows. Customer-role create/edit accepts only explicit same-account `USER` identities and keeps trust, permission policies, optional boundary and sessions separate. Service access is observed or consented through the service-authorization workflow backed by a trusted template, registered service principal and exact workload binding; it never enters the customer-role editor as a free-form principal. |
| Identity providers and SSO | Keep the routes under Identity providers, not Identity security. IAM currently classifies `IdentityProvider` and `ExternalIdentity` as deferred and publishes no consumable object, mutation, login, mapping or external-trust contract. The console therefore renders only an explicit planned-state architecture, target journey and enablement prerequisites, without a fake directory, writable lifecycle, successful connection, sign-in or issued session. |
| Enterprise integration | The synthetic member-import demonstration remains explicitly MOCK and is not evidence of a connected corporate directory. |
| Access keys and settings | Keep AccessKey management User-scoped and explicitly MOCK: one-time Secret acknowledgement, versioned state changes, disabled-before-delete and unknown-result recovery remain distinct. Resource versions and idempotency identifiers remain command/recovery inputs instead of dominating the normal hierarchy; an operation reference appears only when an uncertain result must be recovered. A carrier declaration links to the same User's permission-source inspection as the next task, but never presents that configuration review as a request-time permit. |

The preview security snapshot requires an explicit `unknown` state because the
current IAM contract does not expose authenticator enrollment, complete
credential activity or a report collection watermark.
`Not applicable` is reserved for a control that truly does not apply to the
identity or credential carrier. This preview contract is aligned with
`63ad9fd6cfb29525fcf6a51bc652e791adc49fc5:docs/features/iam/FEAT-IAM-009-security-governance.md`
S4; it does not invent that document's pending report API, score risk, infer
effective access or automatically apply a recommendation.

#### Account lifecycle recovery experience contract

Account creation, status changes and Root-credential recovery retain their
existing content-area forms and public controls. Before a write, the Provider
saves only the original actor, operation, target, command identity and expected
version, plus the intended status for a status change. Password fields clear
on submission; passwords, bearers, complete commands and digests never enter
the portable summary or persistent recovery state. Unavailable or invalid
summary storage blocks dispatch instead of losing the original identity.

An unknown result offers only original-completion inspection. The recovery
block belongs to the USER content frame, independent of directory loading or
`canReadAccounts`; the service still checks current authority on every query.
A fresh same-actor Session may import or restore the original non-sensitive
summary. Foreign, malformed or secret-bearing input never issues a request;
missing, denied, unavailable or mismatched results retain UNKNOWN and never
unlock a replacement write. The credential-bearing retry path is replaced,
not renamed or retained as a compatibility path.

A completion describes the original committed command, not current Account,
credential or permission state. Root recovery preserves the actual ACTIVE or
DISABLED status at commit and does not enable a suspended Account. Completion
inspection neither reads the target nor projects Account facts or capabilities;
pre-command detail/capability views retire, and subsequent resource work needs
an independent authorized read. Acknowledgement clears only the exact local
summary. Current-session fences discard late results after ownership changes.
The existing isolated MOCK remains separate. A pre-fix client that never
preserved a non-sensitive summary cannot recover missing command identity
from current Account facts or have its lost inputs resurrected by this UI.

#### MFA and self-session experience contract

The LIVE Account editor replaces all four explicit security segments together:
MFA, password, Session idle timeout and AccessKey source networks. It starts
only from a complete authorized current read, freezes that source revision,
and reviews every before/after value without inferring missing fields or
silently rebasing a draft. A changed authentication/repository owner invalidates
an old read or review. Empty, fractional, out-of-range and unchanged inputs
cannot create a step-up or PUT. All changes, including relaxing the user MFA
rule, use the pre-change password/TOTP proof and the existing frozen full-intent
workflow. Root/platform protected identity floors remain server-owned.
Successful application ends only the original caller Session and requires
normal login again. UNKNOWN retains the original complete intent for the
existing completion GET after re-login; a current read is not completion or
the original before-state. Historical absent fields are never filled with UI
defaults. This editor does not enable a preview environment's authentication
requirements or add phone login, SMS or a phone factor.

The login challenge, restricted first enrollment, personal TOTP lifecycle,
notification address and self-session pages have fixed LIVE clients as well
as an explicit isolated MOCK. IAM-009/IAM-012 own their server-side rules and
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md) owns the combined runtime
acceptance. These are not future API placeholders. Existing or subsequently
reported IAM browser evidence must not be inherited as a new UX candidate's
independent browser, device, CI or signed-install acceptance.

Phase 1 uses email as the contact-verification and security-notification
delivery channel, not as an alternative login or MFA factor. Phone-number
login, SMS delivery, phone-number binding and physical-phone integration are
deferred until a later explicit business requirement. Existing authenticator
pages and the isolated MOCK remain available; this scope decision does not
enable mandatory login or MFA in the UX preview.

- When IAM requires MFA, password success enters a challenge or restricted enrollment state without
  creating a normal login session. Only a fresh, unused authenticator code may
  complete login. A forced password change invalidates the old challenge and
  requires a new login attempt.
- First binding and lawful post-removal binding share a guided setup, but lost
  factor recovery never falls back to that path. A recovery code opens only a
  restricted rebind flow and never signs the user in. Installation recovery or
  missing recovery material remains unavailable rather than becoming an admin
  reset button.
- Replacement keeps the existing factor valid until the new factor is
  confirmed. Removal requires current policy to permit it plus fresh strong
  reauthentication. Recovery-code regeneration also requires strong
  reauthentication, invalidates the old batch, and shows the new batch once.
- Sensitive-operation proof is operation-, target-, version- and input-bound,
  short-lived and single-use. The preview must not present a reusable elevated
  session or imply additional IAM authority.
- When IAM proves a sessionless first-enrollment state but no trusted security
  notification address exists, the existing restricted address-verification
  client runs before authenticator setup. Failed or unavailable delivery stays
  local and issues no Session. Email is security notification, not an MFA or
  password-recovery factor.
- The shared authenticator setup material renders a locally encoded SVG QR
  from the exact provisioning URI, plus the manual seed and optional URI view.
  Normal first binding, restricted enrollment, recovery and replacement retain
  their original parent-owned eligibility, first-response-only custody, intent/Session
  guards, deadlines and confirmation behavior. Rendering the QR is not factor
  confirmation. No remote QR service, image URL, secret persistence or new IAM
  call is introduced. The symbol has a four-module quiet zone and remains dark
  on opaque light paper in every theme. Encoding failure removes any old symbol
  and leaves the manual alternative with an explicit not-confirmed message.
  Only an unambiguous `otpauth://totp` URI carrying the same setup seed can
  produce a QR; other schemes, HOTP, duplicate/mismatched secrets and embedded
  URI credentials do not become scannable links. No URI is canonicalized or
  rewritten before encoding. More than 1,024 UTF-8 bytes uses manual setup
  without invoking the encoder; this is an on-screen rendering bound, not a
  new wire limit or factor-confirmation rule.
- Explicit MOCK codes and recovery material remain fictional and isolated from
  IAM. The settings page separates personal factor management from the
  account-wide `requiredForUsers` policy; a preview does not activate real MFA.

The stable page shell renders immediately, only data-dependent regions load,
and setup requires explicit verification before activation. These are Matrix
interaction requirements, not compatibility claims or runtime evidence.

The fixed self-session contract additionally exposes
`POST /v1/auth/sessions:revoke-others`. The console sends only the retained
`requestId`, verifies the complete account/user/current-session receipt, keeps
the current session, and reports the actual atomic revocation count. Unknown
outcomes retain and replay the exact original intent; they never create a
second bulk operation. Confirmation is shown inline in the content area so the
page title and action positions remain stable on desktop and compact layouts.

Current frontend gates belong to the shared-navigation evidence below. The
original preview's geometry and fictional QR cells are not proof that a real
authenticator can scan new LIVE materials. The local QR contract is checked by
independently decoding rendered vector geometry; physical-device and current
signed-browser acceptance remain separate gates.

The generator and association contracts use Matrix components, product
semantics and registered capabilities. Preview associations resolve their
policy's current default version; no external preset or version-pinning rule is
adopted.

#### Policy workspace refinement contract

The policy-mode slice keeps the existing preview domain and replaces its
directory and review presentation. Acceptance requires:

- A compact policy directory with kind tabs, service/category filters, one
  keyword search, sorting and pagination. The custom-only view hides and clears
  preset-only filters and columns. Global presets have no specific product;
  custom policies have no inferred preset category. Last modified time changes
  with policy content, metadata or versions, not associations or no-op saves.
  Returning from details retains view context within the account session; it
  never persists drafts, bindings or credentials to browser storage.
- A searchable, paginated service summary grouped by Allow/Deny, derived from
  the registered action catalog. Selecting a service opens inline operation
  details with localized descriptions, access classification, resource
  granularity and exact resources/conditions. Each operation row retains its
  source statement. Multiple statements never become a unioned resource or
  condition rule; their independent branches remain inspectable. Returning
  restores the service search, page and keyboard focus. The same viewer works
  in creation review and historical inspection without submitting its parent
  workflow. Original wildcard expressions and complete JSON remain unchanged.
  Preset descriptions are localized without translating user-authored content.
- Generator, JSON, resource-tag and product-feature starting paths share one
  document draft, validation owner and final save. Going back retains the mode
  and draft. Editor projection is separate from authorization validity: empty
  and incomplete representable drafts remain switchable without changing their
  JSON. Unsupported fields and lossy values stay in JSON; saving and diagnostics
  continue to use the strict policy validator. Product-feature selection starts
  empty, uses explicit registered actions and current-account resource scope,
  and cannot erase Deny, conditions,
  specific resources or wildcards when converting an existing draft. Project
  authorization is not simulated by inventing a new project model.
- The tag path requires resource-tag conditions on every submitted statement;
  all configured tags must match. Only supported operations are offered, while
  incompatible prior selections remain visible for correction. Account-level
  actions cannot be narrowed by tags or specific resources. Request-tag
  conditions remain unsupported, and no helper flow adds unscoped permissions.
  Policy metadata tags are organization metadata, not authorization conditions.
- One validation owner for execution and editor diagnostics. Diagnostics have
  severity and a document path; errors block saving, warnings and suggestions
  are review guidance, never proof that a request will be authorized.
- Policy association changes use the same content-area workflow shell as other
  multi-step IAM work: select -> review -> confirm. The page header owns return
  navigation, the shared Wizard owns progress and sticky actions, and only short
  discard/error confirmations may use a dialog. Review names additions/removals
  and explains remaining group grants. Batch attachment is bounded, additive and
  atomic; it never replaces unrelated bindings.
- Content edits and rollback show statement additions/removals and named
  affected users, groups, roles and boundary uses. The comparison is structural
  and must not claim that removed text necessarily removes effective access.
- Existing immutable revisions, tenant isolation, unsupported-syntax rejection,
  keyboard/draft protection, theme and locale gates remain intact. Browser
  acceptance covers desktop and a 360 px viewport, search/detail/return,
  create/associate/edit/inspect/rollback and failed validation retaining drafts.

#### Policy, identity and resource semantics

The preview must explain this model rather than presenting policy names as
permissions:

```text
Tenant owns resources; a user creating a resource does not acquire ownership
  User -> directly attached policy IDs ------------------+
       -> group memberships -> group policy IDs ---------+-> current default
  Role -> permission policy IDs -------------------------+   policy documents
       -> trust document: who may assume this identity       |
       -> optional maximum-permission boundary               v
  Request(identity, action, resource, context) -> explain allow / deny
```

A user is an authenticated principal, a group distributes grants, a role is
an assumable identity, and a policy describes actions on resources under
conditions. Console/programmatic access enables an authentication method,
not a grant. Resources remain owned by the tenant even when a User creates
them. These distinctions are owned by the Matrix IAM contract.

Matrix retains its own `version: "1"` preview document dialect; this is not
an external policy-document compatibility promise. Each statement has an effect, nonempty
action list, nonempty resource list and an optional supported condition. The
syntax version is different from a policy's stored revision number. The
preview capability catalog owns service keys, action IDs, read/list/write/
permission-management classification, explicit operation/resource granularity,
applicable resource types and each action's supported condition keys. The
directory's presentation registry does not become an authorization registry.
The existing catalog is the single owner; no parallel vocabulary, persisted
summary model or alternate policy dialect is introduced.

The completed editor contract is:

- One document is the source of truth for visual editing, JSON, summary,
  validation, review and simulation. Never truncate a multi-statement policy
  to make it fit the visual editor. Invalid JSON stays as a local draft.
- Unsupported root/statement/condition fields are blocking diagnostics, not
  silently discarded data. Reject unknown actions or mismatched resource
  types in executable preview rules; never claim a condition is enforced if
  it is not implemented. Draft size and statement counts remain bounded.
- Resource references identify service, tenant, region, resource type and ID.
  The structured editor explains each part and produces the same canonical
  value used by the simulator. `*` means all applicable resources **inside
  the current tenant**, never bypassing tenant isolation. Operation-level
  actions that require `*` must be distinguished from resource-level actions.
- Conditions start with typed resource-tag equality, source IP/CIDR and UTC
  time bounds. A statement matches only when every configured condition
  matches. Missing/invalid context cannot turn a restriction into an allow.
  A missing context needed to establish a deny is reported as indeterminate
  and cannot produce an allow result. Unsupported operators remain explicit;
  Matrix publishes and tests its own bounded supported set.
- Presets have actual, inspectable documents for Matrix services, including
  read/list coverage and explicit high-privilege warnings. Do not generate a
  fake thousand-policy catalog for services the platform does not offer.

Policy identity and immutable content versions remain stable. LIVE display-name
changes use the separate versioned metadata command, not a content publication;
preview description-only edits likewise do not manufacture a content version.
Content edits create a new immutable revision.
Retain at most five revisions, block removal of the effective revision, and
require an explicit choice of a nondefault revision to delete when full.
Revision identifiers increase monotonically and are not reused after deletion.
Selecting a previous default is a rollback: show the old/new documents and
affected associations before confirmation. Do not silently evict history or
activate a version merely because it was inspected. This lifecycle is defined
and tested as a Matrix policy invariant.

Associations are references to policy IDs, not copied JSON. The same binding
must be visible from both the policy and identity side. User-group changes
affect inherited permissions; detaching a direct policy does not remove an
equivalent group grant. Policy deletion is blocked while referenced, including
as a boundary. Selection is bounded and paginated, retains selections across
searches, counts selected items explicitly and distinguishes no data from no
search results. Initial selection grants nothing automatically.

LIVE metadata rename and whole-Policy retirement share the current detail's
conditional request actions, not guessed permission capabilities. Only a
same-Account ACTIVE CUSTOMER/TENANT target is eligible for review; IAM still
authorizes the actual command. Rename reviews the old/new display names and
freezes stable ID, current revision and request ID without changing content,
default version or attachments. Whole-Policy retirement has a distinct
irreversible-impact review and exact-name confirmation; references are rejected
by IAM rather than implicitly revoked, and immutable history is retained.
Neither action is the nondefault-version retirement in the versions tab.
Cancellation and invalid names never issue a write. An uncertain response
retains the original intent and offers only explicit equal retry; current reads
are not original-command completion evidence, and no completion route is
invented. Every retry retains its target/version/request ID and is independently
authorized by the server. Full reload or a different authentication owner must
not reconstruct or silently replay a lost intent from current directory facts.
Starting a new metadata or version write still requires the current exact
Policy capability and revision. Equal retry is a different recovery boundary:
after the current Session/Account/principal owner completes authority recheck,
it replays only the frozen original request and does not require that the target
remain readable or eligible for a new write. This is required when a committed
whole-Policy retirement removes the target from ACTIVE detail reads. A current
403 on the retried original request keeps UNKNOWN locked; it never authorizes a
replacement request. Read-only observation of a PolicyVersion UNKNOWN likewise
does not depend on version-write capability and never proves original completion.
The same controlled browser profile retains one closed metadata-only recovery
record per Account and principal: original Policy metadata, default-version
digest, operation, proposed display name when applicable, resource revision,
request ID and local creation time. It contains no declaration, credential,
Session ID, decision or proof. UNKNOWN has no automatic TTL eviction. After
reload or re-login, only the same verified Account/principal may explicitly
retry with its current bearer; storage is not an authorization permit. A
different Account/principal cannot inspect or replay that owner's record.

Claim, equal retry and exact-record removal require an exclusive, nonwaiting
browser [Web Lock](https://w3c.github.io/web-locks/), held through the network
attempt. This coordinates tabs of the same origin/profile, not devices or
server authorization. Missing secure-context/browser support, unavailable or
full storage, and malformed/oversized records fail closed; no unlocked fallback
or silent cleanup admits a replacement write. Storage events make the pending
intent visible to other tabs without replay. A late response from an old
Session/repository cannot clear recovery or publish into the new owner. The
recovery region stays mounted during explicit retry. Explicitly abandoning a
matching local record requires acknowledgement that it neither undoes server
effects nor proves failure. Clearing browser data can lose this record; the UI
does not rebuild it from current facts. A pending metadata intent blocks new
Policy/version changes in that view, while independent reads remain available.

Only a strictly correlated successful response confirms the metadata command.
Rename correlates Policy metadata plus the original default-version identity
and digest. Whole-Policy retirement returns only Policy metadata; the UI must
not claim that this response verifies version content. After success, the
existing Account policy-directory read owner refreshes independently of the
failure-retry control; a failed refresh is unavailable data, not fabricated
success, emptiness or an inferred original-command outcome. A later 401, 403 or
409 on an equal retry leaves the original UNKNOWN unchanged.

For the supported same-tenant identity-policy subset, evaluation is default
deny, any applicable explicit deny wins, otherwise an applicable allow is
required. A user combines direct and group grants. A role session uses role
permission policies, not an automatic union with the caller's user policies.
Trust checks control whether a role may be assumed; trust alone grants no
resource action. An optional user/role boundary limits the permitted set by
intersection and never grants access by itself. A role must not be assumable
because its name was guessed; caller authority and trust must both pass in
the preview's supported scenario. These rules are owned by the Matrix evaluator
and permission-boundary contracts.
Resource-based policies, ACLs, cross-account delegation and provider-specific
exceptions are outside this preview evaluator and must not be labelled
compatible or inferred from the simple identity-policy rule.

The isolated current-access diagnosis is an explanation preview, not a login,
authorization switch, `Decision`, permit or proof that a resource exists. It
accepts only predefined synthetic scenarios; the browser cannot nominate an
arbitrary real subject, claim a product resource or manufacture trusted
network/time context. Fixed identity, Action, resource and provenance facts
render before the operator requests an explanation. The result then separates
identity-policy evidence, an optional permission boundary, SessionPolicy and
the unobserved product-execution boundary. Even an `ALLOWED` sample cannot
authorize an operation, be cached as authority or replace the current session.
Unknown or cross-tenant fixture resources are rejected before wildcard
evaluation. A future live diagnosis must be mediated by the owning product
service, carry its real request/resource context to the single IAM PDP and
remain non-authoritative. Enforcement still belongs to every owning backend's
read, list and mutation path; a hidden button, route guard or browser diagnosis
is not a security boundary. FEAT-006's closed live role/action contract remains
unchanged by this UX work.

#### Fixed IAM console contract

The live IAM contract, per-slice implementation status and acceptance belong to
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md); fixed source decisions belong
to the [adoption review](../adoption/FEAT-007-control-plane-console.md).
This FEAT owns the shared shell, navigation, visual system and isolated MOCK
experience. Its UX evidence does not accept an unintegrated live IAM runtime.

The UI-side review of IAM-UI-01–06 uses the delivery matrix fixed at
`9dd117e918aadfd6b0459e591d263dc98de99090`. Remaining browser gates in that
matrix must not be described as missing screens or replaced by fake forms:

| Path | Existing UI owner | UI-side conclusion |
| --- | --- | --- |
| IAM-UI-01 | `LiveAccountTenants`, `AccountTenantWorkspace` | Account opening, protected lifecycle and recovery controls exist; complete lifecycle/UNKNOWN browser acceptance is distinct from a new page. |
| IAM-UI-02 | `AccountLoginForm`, `PasswordChangeForm`, `SessionProvider`, console shell | Realm, restricted password change, logout and identity rendering exist; HTTP-assisted completion is not pure-browser completion. |
| IAM-UI-03 | `AccountUserDirectory`, `AccountLiveGroups`, `PolicyAttachmentChangeFlow` | Individual CRUD, membership and source-aware relationships already have LIVE paths; User batch operations remain isolated MOCK, not a new live form. |
| IAM-UI-04 | `AccountPolicyDirectory`, `LivePolicyCreationWizard`, `PermissionBoundary` | LIVE authoring, versions and boundary controls exist; full conflict/UNKNOWN browser gates do not require a second policy editor. |
| IAM-UI-05 | `AccountLiveRoles`, `LiveRoleSelfService`, `LiveRoleSessions` | Role/trust/assume/return and session controls exist; administrator revocation and exact Role-bearer resource tests remain integration evidence. |
| IAM-UI-06 | LIVE credentials, personal-security, recovery and session renderers | The identified setup usability gap is local scannable provisioning in the existing four ceremonies, addressed by `AuthenticatorSetupMaterial`; actual device and failure-matrix gates remain independent. |

External identities, WebAuthn, cross-Account authorization and Role chaining
remain explicitly unavailable in LIVE. No matrix item authorizes a browser
endpoint, backend capability or successful form to be invented.

#### IAM implementation slices and acceptance

The scenario-driven preview uses the same pages and repository boundary as
future fixed-contract integration; its one-click DEV entry remains available
for ongoing UX review. Backend candidates without a fixed, accepted revision
are not integration evidence and never cause automatic fallback to MOCK.

The independent explanation slice uses a coherent six-scenario set covering
an ungranted console User, duplicate direct/group sources, resource-path and
resource-tag conditions, a matching explicit deny and permission-boundary
intersection. Examples select complete input fixtures; they never alter
associations or carry a canned result. Each run resolves the current isolated
workspace snapshot. Changing the scenario removes the prior explanation so a
stale result cannot be displayed beside new evidence.

The request region renders stable facts and their provenance immediately.
Only the local result region appears after the explicit action and receives
focus. Its information architecture follows the fixed current-access diagnosis
contract: the result is only `ALLOWED` or `DENIED`; denial uses the closed reason
codes; sources contain matched direct, group, Role or service-role associations
only; and user, Role and session restrictions are distinct ceiling layers. The
page never exposes unmatched statements, policy documents or actual condition
values as server evidence. An incomplete or indeterminate local result becomes
`UNAVAILABLE` instead of being disguised as `DENIED`. Resource existence and
business outcome remain explicitly `NOT_EVALUATED`. The LIVE route has no local
evaluator, no fallback and no submit action before the fixed backend dependency
is integrated; it renders `LIVE · NOT_CONNECTED` instead.

Overview shortcuts identify the exact referenced policy. High-privilege review
uses allowed permission-management actions from the closed catalog, including
service wildcards and specific actions, in the current default version. The
same content classification owns editor, detail and role-creation warnings.
This is a review candidate, not an effective-access verdict: resource scope,
conditions, explicit denies and boundaries still apply. User review counts
include direct and inherited candidates once per user. The identity-security
snapshot replaces the former duplicate guidance/download cards with one main-
column evidence flow: active long-lived keys, direct User grants, sign-in and
sensitive-operation policy settings, pending password changes and unavailable
MFA enrollment evidence. Every item links to its owning page when one exists;
exports remain a secondary menu. Review, configured, not-applicable and
unknown are separate states. Empty groups are not evidence of distributed
permissions, zero active keys do not complete a security assessment, and a
saved MOCK protection policy does not prove real MFA enrollment.
The MOCK user directory displays and filters direct/group policy associations;
LIVE directory summaries and detailed direct/group grant sources are separate
server-owned projections, not locally inferred effective permissions.
Empty-group membership and a boundary alone are not grants. A directory
management action opens the same user detail. Role/trust, bounded USER
assumption, administrator sessions and group inheritance have fixed LIVE
counterparts. Local effective-access explanations remain explicitly preview
or unavailable where the owning product contract is not connected; no live
platform-role projection or role-name authority is synthesized.

The MOCK user-settings page presents an isolated password-rule design flow.
It labels proposed defaults as neither loaded nor effective account settings;
the operator can edit only an in-memory sample, review it, inspect denial,
stale-version and unknown-result designs, and compare ordinary, forced-change,
restricted-challenge and protected-identity new-password scenarios. The
scenario card now labels its source as an unpersisted draft or proposed sample,
never the current Account configuration or a User's actual requirement. Its
collapsed historical-completion explanation shows that an omitted password
section remains unavailable rather than being reconstructed from a draft or
newer configuration; ending the original caller Session does not end a later
authenticated Session. It does
not send or save a password setting, claim a successful change, or derive an
IAM permit. Protected identities retain the fixed product floor regardless of
the sample Account draft. The actual account policy and password-change
requirements must come from IAM-009's accepted, versioned contract; the
frontend does not synthesize that response from preview values. The preview
does not invent password expiry, lockout controls, field limits or enforcement
semantics.
The policy author's statement rows are keyed and memoized with stable draft
commands, so editing one statement does not render every unchanged sibling.
At the development runtime the revised preview was inspected in the 4317
one-click MOCK at desktop and a 390px mobile viewport, including the expanded
historical-completion explanation; the document width stayed 390px without
page-level horizontal overflow. The full 45-file/792-case frontend run passed
with a 20-second test ceiling, including sample-only editing, invalid bounds,
review, protected identity, historical-result omission and unconfirmed-outcome
copy. Type, lint, architecture, 228 contrast pairs, 41-page static export,
228-file Go embed equality, three normalization cases and full Go test/vet
passed. This remains preview evidence, not IAM password-governance backend
acceptance.

The existing `auth` workspace domain/repository remains the owner of preview
invariants and state. Page composites remain in its renderers; shared
Wizard/Steps, Transfer, Table, Dialog, form fields and themed selection
controls remain in `@ui/xiak`. No generic workflow engine or new IAM backend
is introduced. Draft state is local to the active workflow; request/error
state does not rerender the whole console. Open a workflow or dialog before
loading data, and show a meaningful loading/error/retry state in its body.

Unsaved workflow protection has one public interaction owner, separate from
the feature-owned draft. User, group, policy and role workflows register only
dirty/busy status, localized confirmation copy and a focus-return target;
passwords, policy documents and identity selections never leave local state.
The console routes menu, product, favorite, search and imperative navigation
through the same leave decision, as well as explicit cancel and sign-out
actions. Read-only data revalidation preserves the mounted draft and is
not misrepresented as a discard. Confirmation precedes the destination frame,
router transition and regional loading feedback.
Staying retains the current step, validation and every field; confirmed leaving
executes the original destination once. A save already in flight cannot be
discarded or silently queue another destination. Save completion clears the
guard; failed saves retain it. Forced authentication expiry remains authoritative
and clears the local workflow rather than being blocked by a draft.

Next Link retains prefetching, anchor semantics and modified/new-tab clicks,
using its supported [onNavigate boundary](https://nextjs.org/docs/app/api-reference/components/link#blocking-navigation).
Same-document browser history traversal uses the browser's cancellable
[Navigation event](https://html.spec.whatwg.org/multipage/nav-history-apis.html#fire-a-traverse-navigate-event)
and resumes the exact existing entry after confirmation. Do not patch router
internals, manufacture history entries or trap browser-forced traversal.
Refresh, document departure and browsers without a cancellable traversal use
the native [beforeunload safeguard](https://developer.mozilla.org/en-US/docs/Web/API/Window/beforeunload_event)
where the browser permits it; mobile process termination and non-cancellable
same-document traversal cannot be promised a confirmation. No draft is saved
to browser storage or reconstructed across a complete reload. Only the dialog
subscribes to pending confirmations; keystrokes and guard registration must not
invalidate the header or unrelated workspace content.

Policy authoring uses one content-area workflow for create, copy and content
editing: document -> metadata/optional associations -> review. The document
step preserves all statements when switching between visual and JSON modes;
templates require an explicit apply action and confirmation before replacing
an edited draft. Metadata tags organize a policy and are not permission
conditions. Review lists the exact selected identities without preselecting
new grants. Creation and optional associations commit atomically. At the
five-version limit the same draft can nominate a nondefault version for
removal, inspect that version and save the replacement atomically; failure
must preserve both the draft and all existing history. This workflow replaces
the modal authoring implementation, not a second maintained authoring path.

The executable preview language uses a closed action catalog for the existing
infrastructure, application hosting, PostgreSQL, log, delivery, monitoring and
IAM workspaces. It is a domain vocabulary, independent of navigation labels.
Read/list/write/permission-management categories and resource-level versus
operation-level granularity come from this catalog and are visible separately in
the action picker. Each operation row sizes to its name, identifier, description
and granularity inside one bounded scrolling list; filtering many operations must
never compress row tracks until adjacent content overlaps. These are explicit
Matrix preview contracts, not rules inferred from Create/List/Describe names or
a copy of external product capabilities.
An action pattern must match
at least one registered action. Canonical resource patterns are
`matrix:<service>:<tenant>:<region>:<type>/<id>`; only region and ID can be
`*`, and ID additionally allows a trailing prefix wildcard. Account and type
cannot be wildcarded. Concrete test resources have no wildcards. Account-level
operations require `resource: ["*"]` and do not support resource-tag conditions.
Unknown actions, incompatible resource types and cross-tenant references block
save/evaluation. Structured resource service/type choices and inventory entries
come from the selected operations, not every type offered by their product.
An incompatible existing resource remains in the draft and blocks saving; it
is not silently changed when the selected action set changes.

Supported `condition` keys are `resourceTag` (up to ten exact, case-sensitive
key/value pairs, all required), `sourceIp` (up to ten IPv4/IPv6 CIDRs, any range
may match), and inclusive UTC `notBefore`/`notAfter` bounds. Different condition
keys combine with AND. Empty or unknown conditions are not silently removed.
IPv4-mapped IPv6 request addresses normalize to IPv4; address parsing/CIDR
matching uses the small, pinned `ipaddr.js` dependency, not a network call.
The parser and editor share the selected actions' supported-condition
intersection. Existing incompatible conditions stay editable/removable and
produce a blocking validation result rather than being dropped; new unsupported
conditions cannot be selected. Policy summaries display every supported
restriction without merging distinct statements. Invalid drafts retain their
raw JSON. The visual editor preserves mixed-service statements through
its custom action-list mode rather than replacing them with one service.

The request-explanation view evaluates a selected synthetic user or preview
role session against current default policy versions and a code-owned synthetic
resource inventory. Users combine direct and group grants; sessions use only
the role's grants. Each decision retains policy/version/statement and source
evidence, including separately identified boundary restrictions. No matched
allow means implicit deny; matched deny wins, including over an allow from
another source. If a potentially applicable restriction needs missing or
invalid context, return indeterminate rather than allow. Role assumption is
checked separately before a preview session can be created; a direct user-policy
simulation cannot bypass trust or serve as a session.

Group creation is a two-step content-area draft: name/description, then review.
It creates only an empty group and opens its detail; it cannot add members or
attach policies in the same request. Metadata, membership and direct-policy
changes are separate commands that each change only their owned fields. The
confirmed relationship-integration target changes one member or policy attachment at
a time, with an independent request intent; the UI must not present several
requests as an atomic batch. LIVE selection therefore uses the public Transfer
control with a one-item limit. The isolated MOCK member workflow may select at
most 30 loaded regular Users in one local workspace command, but labels that
journey as a future batch-command concept rather than a backend capability.
Its review shows the exact set; cancellation or failure preserves that set and
does not apply a partial preview write. A future real batch contract must accept
or reject the complete set and must not split-retry an unknown result or version
conflict. Direct-policy changes remain one item in both modes. No selector
preselects a grant. Each change shows the selected object set and affected
members before saving.
Removing a direct grant or membership does not imply all access is revoked when
another source still grants it.
The reusable group directory and detail consume normalized presentation records
and actor-relative action controls. Preview owns its local-record mapping; the
live adapter will own the fixed wire mapping and must not leak transport fields
into the presentation component. A member-count column is rendered only when
the repository supplies an authoritative total. The first live slice omits it
rather than reading every membership page or presenting the loaded page size as
a total; the isolated Preview may show its known complete local sample count.
The first live membership projection treats the stable user identifier as its
authoritative label. A same-account, exact-ID user summary already held by the
directory may enhance it, but a missing summary neither proves deletion nor
causes per-row reads. Relationship capabilities alone control displayed
mutations. Opaque continuation values are returned unchanged and never parsed
as identifiers or authority context.
Groups, users and policies cross-link to the precise referenced entity; the
IAM workspace accepts a URL entity identifier, including direct visits and
Back/Forward navigation, without trusting it as authorization.

Customer-role creation is a content-area workflow: choose explicit same-account
`USER` identities, choose permission policies and an optional boundary, enter
name/description/tags and session settings, then review. Nothing is granted by
default. The role type is fixed as `CUSTOMER` and its name is immutable after
creation; metadata, trust, attached-policy deltas, boundary and session settings
have separate commands. Cross-account, wildcard, external-provider and
free-form service principals are rejected rather than rendered as future-looking
success paths. Service access uses the separate service-authorization workflow:
a trusted platform template, registered service principal, Account consent and
exact `WorkloadRoleBinding` are independent from a tenant-managed customer role.

Trust editing reviews the affected role and both the previous and proposed
identities before saving. Human-readable identity names and stable IDs identify
added/removed trust; the two complete Matrix trust documents remain inspectable.
The comparison stacks on compact screens instead of widening the page. Reordering
the same identity set is not a change. Empty or unsupported trust is rejected
before review using the same domain validator as the command. Saving revalidates
the proposed trust and changes neither role policies, metadata, settings nor
existing sessions. The review explains that trust removal is not immediate
session revocation and never grants the caller an assumption permission.
Role metadata, trust, policy, boundary, settings and session changes use
content-area workflows and retain their draft/review after a failed command;
only destructive deletion keeps a focused confirmation dialog. The workflow
focuses the localized error, prevents duplicate submission, and locks exit only
during the mutation. A retry is explicit; cancellation creates no partial
changes. Both the pending and error paths require interaction regression tests.

A user requesting a preview role session must pass both explicit role trust
and `iam:assumeRole` evaluation against that role's canonical resource. The
user's boundary also limits this request. The customer-role preview never
creates a service/provider session; service-account sessions are read-only
observations owned by the separate service-authorization and administrator
session contracts. A customer-role session has a bounded duration, an immutable
expiry and explicit revocation.
Assumption is checked again by the domain command when saving, not authorized
by a UI result. Existing sessions are not extended by changing role settings;
trust changes affect new sessions. Resource diagnostics resolve the role's
current policy versions and current boundary, never the caller's grants. A
deleted role/caller, expired or revoked session cannot allow access. The
diagnostic time supplied by the adapter cannot be overridden by request context.

Boundaries reference current default policy versions and only intersect grants;
they cannot grant permissions on their own. Their references protect policy
deletion and are visible separately from grant associations. The policy syntax
parser is separated from workspace transitions so the pure evaluator can be
used by session commands without a domain import cycle. This is a local MOCK
slice, not a replacement of FEAT-006 or a published live authorization API.

| Slice | Required outcome | State |
| --- | --- | --- |
| Policy lifecycle | Strict, lossless supported document handling; readable summary/JSON; metadata vs content editing; five-version history, protected effective version and reviewed rollback. | Implemented and locally verified for the supported effect/action/resource/condition MOCK dialect. Unsupported fields and condition keys are rejected without stripping the draft; summaries and history retain every supported restriction. |
| Policy authoring | Full-page generator/JSON/template flow, typed action/resource/condition selection, diagnostics, review and optional atomic associations. | Full-page create/copy/edit, lossless multiple statements, guarded template/service replacement, typed operations and resources, IP/tag/time conditions, metadata tags, review, optional atomic associations and capacity recovery are implemented. Shared in-app unsaved-navigation protection preserves even invalid JSON drafts. |
| Group authorization | Full-page empty-group creation, separate membership/policy operations, permission provenance and cross-navigation. | Two-step group-only creation, isolated metadata updates, a bounded and explicitly future-looking multi-member MOCK review, one-item direct-policy changes, named policy sources and query-addressable user/group/policy/role details are implemented. The fixed LIVE group contract remains one relationship per request, reuses the same normalized directory/detail components, keeps group requests local to the workspace, renders group facts before the independently loaded membership relation, omits non-authoritative member totals, discloses loaded-record search scope, keeps continuation representation out of presentation semantics and retries only one unchanged uncertain command. Preview retains its explicitly complete sample count. Shared in-app unsaved-navigation protection preserves creation drafts. |
| Role authorization | Customer-role content wizard, trust vs permission vs boundary, bounded USER temporary-session preview, plus a separate service-linked authorization boundary. | Four-step `CUSTOMER` creation, isolated metadata/trust/settings commands, reviewed policy deltas, boundary and before/after trust changes, and exact same-account `USER` trust are implemented. Generic service/provider principals are absent. Bounded preview sessions recheck USER assumption, retain immutable expiry and support individual revocation; service-linked authorization remains in its dedicated template/consent/binding workflow. Shared draft protection, unchanged/invalid trust, pending locks, cancellation and failure/retry across role commands are locally verified. |
| End-to-end access explanation | A no-grant user, group-derived allow, explicit deny, default-version rollback, boundary intersection and role-session case all lead to reproducible resource/action decisions. | Domain and interaction tests cover direct/group grants, deny precedence, conditions, current-version rollback, user/role boundary intersection, dual trust/caller authorization and session expiry/revocation. A real local MOCK journey proves caller denial before an exact assumption grant, role-only resource access limited by a boundary, then denial after revocation. Locally functionally verified for the documented subset. |
| Supporting workspaces | Review overview, users, provider/SSO readiness, settings and one-time MOCK keys against the documented scope without faking external activation. | Overview links and candidate guidance, source-aware user filtering, localized policy metadata, planned-state provider/SSO architecture, settings failure-retry, enterprise visibility/import and one-time MOCK keys are locally regression-verified. No provider directory, external-identity mapping or successful external session is fabricated. These MOCK checks do not accept real device scanning, payment or LIVE security enforcement. |

Acceptance requires all of the following, not just screenshots:

1. Pure-domain tests prove default deny, deny precedence, tenant confinement,
   source-preserving group/direct grants, version immutability/limits/rollback,
   referential integrity and supported condition/boundary/trust behavior.
   Unsupported syntax and incomplete context never yield an allow.
2. Interaction tests cover create/edit/copy/cancel, required fields, unsaved
   drafts, filter/selection persistence, preview-before-confirm, failure/retry,
   keyboard/focus restoration and immediate loading feedback. Cancelling a
   wizard must leave every related collection and association unchanged.
3. Real browser checks cover the complete Matrix MOCK journeys, direct URLs
   and Back navigation, empty and populated lists, Chinese/English, light/dark
   themes, 360px compact layout and desktop. No page-wide horizontal overflow;
   tables/code have labelled local scrolling and the action footer does not
   obscure validation or focused controls. While pinned, the footer reaches
   the scrollport bottom without exposing continuing form content beneath it.
4. Existing UI type/lint/unit/architecture/style/contrast, static-export and
   Go host gates pass. Live IAM has no preview fallback or changed grants.
   No external account identifier, private inventory or credential is stored
   in implementation, documentation, fixture, export or report.
5. Evidence explicitly distinguishes reference inspection, local MOCK
   acceptance and live backend support. Scan-dependent enterprise activation,
   real key issuance, MFA/security mutation, paid features and real SSO are
   skipped, not accepted through an alternate verification method.

#### Product-independent shell and design system

The console shell is product-independent. The global layer owns organization,
region scope, product discovery, cross-product search, a single message-center
bell with running-Operation access, and principal identity. Each bounded product owns
only its workspace entry, local navigation, resource pages, and
contextual workflow. This keeps the interaction model stable while private-
cloud foundation, PaaS, DevOps, and observability capabilities are added, and
does not require a second console shell if a later release introduces public-
cloud regions. Project membership remains resource metadata, not a global
header selector or a top-level product destination.

The preview has three distinct navigation responsibilities:

- the header service directory discovers all registered services by category,
  subgroup, keyword, recent visit, or favorite;
- the narrow rail contains only the user's favorite services and a stable
  Dashboard shortcut, not an ever-growing product inventory;
- the adjacent context sidebar contains only the current service's pages. Its
  header shows one localized product name beside its icon, without a duplicate
  English eyebrow. Pages follow directly, without a generic Service navigation
  caption; meaningful groups such as identity and permission management remain.

Product discovery exists only in the Header directory; the duplicate products
page and local-navigation entry are removed. Dashboard discovery actions open
that same directory. The console's local navigation contains Dashboard,
Resource Center, Operations and tasks, and the full Message Center.

The service registry owns category, subgroup, entry route, section ownership,
and local navigation. Directory, global search, Dashboard shortcuts, favorites,
and contextual navigation consume that source. It is a presentation registry,
not a runtime plugin loader, deployment control, or authorization boundary.
Frontend registration never grants backend authority. IAM is a service even
though it is an administrative workspace; billing can use the same model when
there is a supported workflow. Unimplemented billing or audit products are not
advertised as available solely to reproduce another vendor's directory.

The platform-wide product catalog, quotas and instances share the Managed
services context. The live rail opens the catalog, where each registered
product has links to its specifications and its operational workspace. Only
an explicit product route selects that product's local navigation or favorite.
Live browser checks opened all seven products from the catalog, compared
the two PostgreSQL 18 plans and followed the instance link after a 390px
refresh. Browser Back restored the platform catalog.

```text
Matrix Cloud header -> Service directory
  -> Cloud foundation -> Regions and nodes
  -> Application hosting -> Applications
  -> PostgreSQL -> Instances / engine and plans / quotas
  -> DevOps -> Delivery overview / pipelines / environments
  -> Cloud Monitoring -> Overview / service health / alerts
  -> Log Service (MOCK) -> Overview / search / topics / collection
  -> Access management -> Overview and service-local IAM workspaces
```

The visual contract is owned by semantic tokens and `@ui/xiak`; feature
renderers compose these primitives without competing control dimensions.
At 100% browser zoom and a 16px browser font preference, the shared
`--xiak-ui-scale` makes one rem equal 20 CSS pixels. Navigation and content
respond to available width, pointer type and language. The Chinese platform
console at 1440 × 900 with a fine pointer is the reference for the following
measurements. Text and controls follow the same root scale.

| Region | Layout | Interaction |
| --- | --- | --- |
| Header | One 44px bar with a Matrix mark and product identity | Product switcher, language, appearance, notifications and the account menu stay available during navigation. |
| Navigation | One 188px sidebar, 38px navigation rows | Section headings group available destinations. The active item uses a full-width selection. The collapse control and compact drawer preserve navigation. |
| Title and actions | A 21px heading with actions aligned to the right | Keep a single title and return path. Place the primary action and refresh next to the page context. |
| Directory | A 24px desktop inset shared by the heading, filters, header row and table. Use 16px in compact mode. | A record title opens details. Keep the identifier separate. Filter the authorized set before pagination. |
| Table | One header row, aligned status and time cells and a common footer | Page size and navigation stay in the footer. Changing size respects the server cursor boundary. Keep the empty, loading and denied states distinct. |
| Content | A flat directory or a set of related panels with shared spacing | Preserve a narrow table's primary action and expose any hidden fields through its detail view. |
| Inspector | A bounded, independently scrollable panel | Keyboard focus stays in a modal and returns to its opener on dismissal. |

The product-specific launcher rail is reserved for views with independent
shortcuts. It must not duplicate the contextual sidebar. The organization
editor can reserve space for its canvas. A long English label can occupy
more width than its Chinese counterpart. Coarse pointers receive larger
hit targets. Users who request reduced motion can switch views without
waiting for animated transitions.

The shared `--xiak-*` tokens in `src/styles/tokens.css` own color, type,
focus, spacing, control size and motion. The dark canvas uses `#1e1f23`,
the navigation surface `#26272b` and the selected row `#34353b`. Mixed mode
applies dark surfaces to navigation and light surfaces to content. Portalled
controls inherit the theme of the surface that opened them. Semantic tokens
distinguish normal, hover, pressed, disabled and focused controls. Links
change color on hover. Forced colors retain an outline for keyboard focus.

The [Semi web interface](https://semi.design/zh-CN/start/introduction) informs
the visual hierarchy. Local Inter supplies Latin text. System Chinese fonts
include PingFang SC, Hiragino Sans GB and Microsoft YaHei. The Matrix mark,
browser icons and font are local static-export assets. The font's SIL license
ships under `public/licenses`. The server serves WOFF2 as `font/woff2`
independently of the host MIME registry.

Both the platform-only and combined exports must match their respective Go
hosts byte for byte. A directory visit must use its admitted route and
current session, including on a direct load or refresh. The delivery
workbench and software release directory use the same shell. The
[DevOps delivery acceptance](devops/FEAT-015-delivery.md) owns the
release, evidence and deployment checks.

Page headings and scrolling content use the same inline spacing and
reserve the same space for a scrollbar. The organization workspace keeps
its own scrolling regions. In Chromium the 72 preview routes at 1440,
1024, 390 and 320px in light Chinese and dark English with touch passed
576 layout checks. Both edges aligned within one CSS pixel. Header controls
remained visible and the document and main region had no horizontal
overflow. A separate pass with reduced motion covered each route in
Chinese at 1440px in light mode, 1280px in mixed mode and 390px in dark
touch mode. Each had a single primary heading and aligned edges. The
preview made no API calls.

The live enterprise empty state, first opening step and isolated tenant
policy list retained that alignment at 13 widths. Inline spacing measured
24px on desktop and 16px on small screens. The live platform portal and
isolated enterprise portal covered navigation, permission-specific links,
light and dark themes and English labels. Desktop collapse, keyboard
restoration and crossing the 1150px drawer boundary retained the
authorized destinations. The enterprise directory used the live empty
state and browser-only responses of five and 53 enterprises. The checks
covered no-match recovery, long IDs, a second-page
return using both the header and browser history, a full tenant allocation,
denied reads and the leave confirmation in both creation workflows. Chromium
opened enterprise links directly in both embedded hosts, reloaded the
organization workspace and confirmed that the isolated enterprise identity
could not open the platform directory. The four onboarding steps reached
review at 320px, 360px and 1440px in touch mode, with 55px controls
and one row of actions. At 1440 × 900 and 390 × 844px, each theme
preserved the same action bar position across all four steps. The tenant
limit dialog and success page used the shared button sizes. Browser-only responses
covered the directory, details, creation receipt and return to the new
company. No enterprise command reached the live service. On the local
development server, required-field validation focused the first invalid
input and preserved the action position at six viewport sizes.

The user, group, role and policy wizards retained their action bar at the
top and bottom of the scroll range across 12 viewport sizes in Chinese
and English, including a 568 × 320px landscape viewport. Opening each of
the three tenant disclosures at 1440px, 390px and 320px moved the
primary action by 0px.
A 101-tenant browser fixture covered cursor navigation and returning from
the last tenant with one read per window. The direct entry test includes
React's development mount replay. Readiness failure and retry were tested
with a readable inventory. The shared component tests exercise the read-only
state and the transition between empty and populated results.

Chromium exercised a simulated tenant read failure and recovery on the
live platform home at 320, 360, 390, 811, 1030, 1151 and 1440px. The
metric group height changed by 0px at each width with touch and a fine
pointer. Only the tenant count was read again. Direct platform activity
entry used one ten-record query. Invalid actor input issued no request.
Filter application, cursor navigation and returning from a record restored
the expected page, focus and scroll position. The English overview,
activity table and query controls fit 320 to 1440px in light and dark
themes. Tests cover the platform and tenant query scopes, refresh after
initial admission, rejected access and pending pagination.

Chromium exercised the user, group and policy directories against an
isolated IAM deployment. Both embedded hosts fit the table and search
hint at nine viewport widths from 320 to 2560px, using Chinese with a
fine pointer and English with touch. A direct role request with the same
enterprise administrator returned to the enterprise workspace. The role
directory itself was exercised in preview. At 833px, applying a condition
did not move either user filter or any of the three policy filters. Checks covered
the nested Escape sequence, keyboard focus after clearing conditions,
page navigation on narrow screens and the absence of unsupported bulk
selectors. An 80-user browser fixture used one directory read for the
initial ten rows, a change to fifty rows, the last thirty rows, the
return trip and four searches. Tests also cover loading more groups with
no local match and restoring the policy selection after a query reset.

Chromium exercised enterprise onboarding through review and back on the
embedded control-plane host at six widths from 320 to 1440px. Neither
password appeared in review. With isolated IAM, both hosts exercised
user and group drafts, validation, review and discard. At ten widths
from 320 to 1920px, the required user inputs kept their positions on
validation in light Chinese and dark English layouts. No enterprise,
user or group was submitted. Role creation and policy authoring were
checked in preview only. Returning to edit retained the selected action
and resource. At 320px the focused resource input cleared the action bar
by 15px for both direct entry and Tab navigation. The 72 preview routes
retained their page headings and fit the viewport at 1440px and 390px
in light mode, and 1151px and 320px in dark mode.

In isolated preview, Chromium followed the specification and workspace
links for all seven products, enabled each using preview consent and
opened its quotas and instances. It exercised denied enablement, failure
and retry for PostgreSQL, including Back from the available-quota view.
An English touch run checked the catalog and activated overview at
16 widths from 320 to 1920px. At 320px, Chinese and English instance
records allowed the region and status the full row width. These preview
checks issued no API requests and do not establish live product access.
For the live negative case, a platform administrator and an isolated
enterprise administrator without product admission each followed five
direct links on the combined host. The console showed restricted access
without rendering product tables, enablement or installation actions.

Chromium checked 15 preview destinations across ten widths from 320 to
1920px in light Chinese and dark English. Both passes kept the page within
the viewport and the service trends visible with aligned metric columns.
The preview issued no API requests. The interaction pass followed the firing
and degraded links, removed the filters and returned to monitoring. It also
cleared a keyword within the healthy resource filter, opened an environment's
run history, reset a trace search and returned focus to the unread selector
after reading a message. These scenarios use the isolated preview snapshot.

The combined embedded host blocked each of eight direct destinations for
both the platform administrator and an isolated enterprise administrator
without product admission. No preview records appeared. The platform
inventory returned HTTP 200 and the regional capability endpoint returned
HTTP 404, so the populated region layout has preview coverage only. The
control-plane host retained dashboard, audit, enterprise directory and
organization access. The combined host retained IAM directory interactions.

The application detail view uses the shared content layout. A single rule
and 24px gutters separate deployment and tag work from the resource facts.
When space is limited the facts follow the main column. Embedded wizards
retain the change target, current value, proposed value and concurrency
information through review. Retrying a failed read brings the resource title
back into view. Chromium exercised 90 layout cases in each of light Chinese
and dark English across widths from 320 to 1920px. The isolated preview
issued no API calls. It exercised denied and unavailable reads, a simulated
version conflict, uncertain delivery and retry, and a tag update. At 320px
the focused title cleared the content header by 8px in both languages.

On the combined host, direct application, detail and installation links
remained restricted for the platform and isolated enterprise administrators
without product admission. A separate browser run used local product and
managed-service responses with the isolated identity. It traversed 129
applications in windows of 50, 50 and 29, read the second window again,
opened its last row and recovered from 403 and 503 without retaining
metadata. The application center displayed dependency preflight blockers
and required a new review after refreshing the same design. Tests also
invalidate approval on edit and reset rollback confirmation on reload.
These fixtures establish UI behavior only. No product command was sent to
the installation.

The personal security page groups login credentials, the notification
address and the authenticator without nested panel outlines. Settings use
8px between related values, 16px within a section and 24px across sections.
On narrow screens the address precedes the authenticator. An active
authenticator operation retains its workflow even during a state refresh.
Self-service password errors replace the field hint and return focus to
the invalid input. Session confirmations focus Cancel, and cancellation
returns to the row action or the overflow menu trigger.

Chromium exercised both embedded hosts with a platform administrator and
an isolated enterprise administrator. It checked password draft retention
and discard, disclosure expansion and session reload at widths from 320
to 1440px. Invalid length and mismatched confirmation moved the password
submit button by 0px relative to the form at 320, 390 and 1440px. The
browser blocked business writes during these checks. Isolated Chinese
light and English dark previews exercised single and bulk session
confirmation, kept the current session, filtered key owners and opened
security editors. Those previews sent no API requests.

The shared status badge wraps long labels within its parent. At 320px this
keeps service authorization, role SSO, user SSO and access analysis from
clipping English labels. Across 72 preview destinations, Chromium verified
the requested path and console content before checking page width, hidden
card overflow and badge fit at 1440, 390 and 320px in light Chinese and
dark English. All 432 layout cases passed without API requests. On the
local installation, both test identities retained access to personal
security and their sessions. Direct links to account security, account
aliases and key administration remained restricted for both identities.
The platform administrator opened the enterprise form from the empty
directory and navigated back without provisioning an enterprise.

Access analysis and security reports use borderless sections, aligned
coverage rows and a responsive summary. Preview directories keep their
search, filter, page and page size on return from detail. Focus returns
to the originating row or to search if a review removed the finding
from the active filter. Switching accounts or sessions resets this state.
The current scan status stays visible when sample guidance is collapsed.

At widths from 320 to 1440px, Chromium exercised report retention filters,
expired evidence, review, pagination and return focus with local preview
data. With isolated clients, the live renderers accepted known identifiers
by keyboard and moved focus from the user total to the user evidence tab.
Direct links to both pages on the embedded hosts remained restricted for
the platform administrator and the isolated enterprise administrator.
Neither saw preview data. These checks do not establish live report
issuance or write access.

User and role SSO share the sign-in steps and prerequisites layout.
The two paths retain separate trust, mapping and authorization text.
The current path is marked in the comparison. The shared
`Card.Comparison` aligns facts across options in wide containers and
stacks each option with its own field names in narrow ones. Cross-account
collaboration uses the same layout for role assumption and direct resource
sharing. Its organization tab stays separate from account provisioning.

Chromium exercised user SSO, role SSO, cross-account collaboration and
organization governance at ten widths from 320 to 1440px in light Chinese
and dark English. It checked field and step alignment, tab selection by
pointer and keyboard, and a single row of tabs at 320px. All 80 preview
layouts rendered without API calls. Direct links to the three preview
routes on the embedded hosts remained inaccessible to the platform
administrator and the isolated enterprise administrator. No provider,
trust, invitation, guardrail or session issuance is implemented here.

The member role directory, review and active session share the same
identity summary and role rows in preview and live mode. Cancelling review
returns focus to the original role when it is still eligible. Exit
confirmation focuses Cancel and accepts Escape before submission. The
service authorization directory retains the current account cursor or
template search and page when returning from detail. A client replacement
discards the old detail and its directory state. The template, account,
binding and runtime stages show separate statuses. Only the isolated
diagnosis preview offers scenario selection. Changing the scenario clears
its previous result while keeping the new request evidence visible.

Chromium covered 28 preview states at ten widths from 320 to 1440px in
Chinese light and English dark modes. These included role conflicts,
uncertain results, session revocation review and six diagnosis scenarios.
The preview made no API calls. In isolated client tests the live service
directory restored focus on page two and reused the template snapshot.
Replacing the client removed the selected detail and search text.
With the embedded hosts connected to the live platform and an isolated
enterprise, the enterprise administrator reached the role directory.
The platform administrator could not open that directory. Neither account
could open service authorization or diagnosis, or see preview data there.
These checks cover UI behavior only and do not issue credentials or
establish live service consent or diagnosis.

Policy configuration review groups the subject and resource fields above
a single request summary. Scenario help stays with the preset on narrow
screens. Selecting a role session disables user presets in place. Returning
to the fields preserves the worksheet until an input changes. Product
permission details share a summary and action list with the tenant catalog.
The internal publishing walkthrough remains limited to preview.

The policy editor uses the same JSON feedback for new policies and new
versions. Invalid input keeps focus in the editor and a correction clears
the error. The visual editor restores the statement selector after a change
in the statement count and focuses the safe choice on removal. The shared
wizard also reveals focused buttons, links and disclosures above its
sticky footer.

Chromium checked 28 states at ten widths from 320 to 1440px in light
Chinese and dark English, including six sample worksheets, the product
walkthrough and policy review. The 560 preview layouts made no API calls.
On the embedded hosts the platform and isolated enterprise administrators
could not open any of the three preview pages. The isolated administrator
could open product details through the tenant policy catalog, inspect the
digest and return to the selected product. The publishing walkthrough was
absent. These checks do not evaluate policy decisions or publish versions.

These layout checks leave the IAM security and release gates independent.

The installed DevOps workspace uses one shared page heading with the
version and refresh action. Project, pipeline and environment summaries
use the same facts layout. The setup steps distinguish selected choices
from the command that submits them. Closing a draft restores focus to
its entry point. Rollback review focuses cancellation first and restores
the trigger on cancellation. The native project and repository fields,
disabled fieldsets, consent checks and permission gates remain in force.

Chromium exercised 15 installed component states with isolated responses
at ten widths from 320 to 1440px in light Chinese and dark English with
touch. These 300 layouts included denied access, closed sales, partial
discovery, pool and repository choices, pipeline logs and rollback review.
The live platform administrator and isolated enterprise administrator
could not open an unavailable delivery workspace on the embedded hosts.
These checks grant no service permissions and run no delivery or rollback.

The shared full-page empty state provides a localized 404 page and an
explicit retry for an ordinary render failure. Both hosts returned HTTP
404 for an unknown console URL. Keyboard navigation reached the console
link in Chinese and English at six viewport sizes down to 320 × 215px.
The render error keeps the previous operation warning visible in the
scrollable content and the retry action reachable on short screens.
The isolated retry ran once on Enter without a reload or business request.

Four page compositions are admitted: a cloud overview with readiness and
attention-first metrics; a collection page with local search, filters, table,
empty state, and resource links; a product dashboard with health or delivery
metrics and recent activity; and an action workflow with a contextual review
panel. New products must adopt one of these compositions before adding a new
template. A new public component requires demonstrated reuse or an existing
accessible interaction contract that warrants one owner; feature-specific charts, pipeline rows, and alert
summaries remain product composites meanwhile.

ContentLayout owns the introductory heading and actions, and separates
the main column from the supporting column with a single rule. The rule
moves above the supporting content when the columns stack. In the
monitoring view, each service keeps its trend, availability, P95 latency,
error rate and status at every supported width. The full alert list
identifies acknowledged items separately from the firing count. Operation
and log details use the same wrapping facts layout. The region list keeps
the installer boundary visible once below the rows.

The compact information-flow revision uses one page context bar for lists,
details and creation workflows. ContentPage owns one persistent title element,
return control and action slot; it does not alternate a shell breadcrumb tree
with a feature-owned header tree. Same-level pages show only their title;
details and creation flows add explicit parent navigation. Route identity is
available before feature data loads, including creation parents and entity
deep links. Feature metadata updates that same title; contextual actions retain
their feature providers through an action-only portal. Input does not subscribe
the shell or title frame to draft changes, while return actions use the current
draft guard. Pending navigation masks outgoing actions; cancellation restores
the original context. ContentPage owns the header-to-content gutter for every
composition. Compact canvases use a `16px` inset on all sides.
Console navigation disables framework document-scroll adjustment because
the stable ContentPage viewport owns route scroll position; navigation must not
consume that inset or make content touch the context header. Same-path
collections, details and workflows contribute distinct scroll keys, replacing
feature-level `scrollIntoView` calls that could collapse the shared gutter.
Same-path workspace query changes use Next's supported native-history
integration instead of fetching another page tree. They retain draft guarding,
encoded entity IDs, replacement and Back/Forward behavior; cross-page visits
continue through the prefetched router transition with an immediate destination
frame and immediate, shape-matched regional placeholders. A valid directory deep link
keeps the same shell, page title and controls, applies only its visible filter,
and exposes that filter through the existing toolbar or removable filter
context; it never replaces the console with a transport problem document. The
content begins with meaningful resource summary, tabs or data, not another
generic title, return toolbar or repeated preview banner. Header MOCK identity and mutation-level limitations
remain visible; errors, risks and destructive confirmations are never hidden
as optional help. Details use aligned multi-column facts when space permits,
with a single-column compact layout and full readable values. The policy
overview separates its readable description from muted field labels and
semibold values; identifiers retain the theme-owned monospace text style.
Classification badges keep intrinsic width instead of becoming a mobile banner.
The policy classification and description share one lead row at every width;
the description wraps only within the remaining inline space.

Collection search uses one keyword field per independently searched collection.
The shared TableToolbar separates commands, query, structured filters and result
status. Structured filters are disclosed from a labelled Filter control rather
than a permanently expanded row of selects. Active conditions remain visible as
removable chips while the controls are closed, with a visible count and reset.
Search clears independently from structured conditions. Results update with the
existing local/repository contract; filtering never claims to search unloaded
backend pages. Sorting and pagination remain distinct from filter conditions.
The visual hierarchy distinguishes object names, supporting descriptions and
identifiers without removing those facts. Neutral classification labels do not
pretend to be status indicators; state uses explicit text as well as color.
Table headers, selection hit areas, row rhythm and paging controls have one
public owner. User and policy directory commands use the same select-then-act
flow in the context bar, without a repeated operation column. Policy kind stays
visible beside the name, and full descriptions and permission scopes remain
readable. Existing batch limits, cross-page selection semantics, eligibility
reasons, review, cancellation and retry remain unchanged. The refinement must
work in light/mixed/dark and Chinese/English, retain local horizontal scrolling
on compact screens, and preserve the route/draft rendering-isolation gates.
The shared form label derives its required marker from the control's native or
ARIA required semantics, retaining the existing validation and accessible name.
Wizard spacing prioritizes fields and candidate rows over repeated headings;
its opaque sticky action bar remains inside the scroll boundary. Narrow Transfer
tables wrap long names and keep the search and selection filter above the rows.
Resource names have consistent link affordances. Operation and message metadata
use the small-text token, and collapsed messages
allow two title lines while expanded messages expose the complete title.
Clearing structured conditions restores focus to the stable Filter trigger
without clearing the keyword or closing the disclosed panel. A themed select
accepts its focused choice and closes on Tab or Shift+Tab; the next Tab
continues from the trigger in the form's normal order. Escape cancels an
uncommitted choice and returns focus without dismissing the enclosing form.
Global search still discovers products/resources/pages; Transfer candidates and
policy operation explorers retain their own scoped search. They are separate
collections, not redundant fields to delete. Theme, locale, keyboard/focus,
empty/recovery states, selection limits and existing draft guards are preserved.

Optional explanations of permissions, data scope, and configuration rules use
the shared `HelpDisclosure` next to the relevant task. Its localized topic
opens a native disclosure by pointer, touch, Enter or Space. Related
explanations share one initially collapsed control. Field requirements stay
with their inputs. A failed validation, blocked action, incomplete result,
pending operation, preview warning, or consequence that needs review stays
visible where the user acts. Expanding help does not submit the form or
change its selection.

The IAM Role directory opens with search and filters. Its toolbar includes
an “About roles” control that reveals the definition below the search row
and keeps keyboard focus on the trigger. Compact layouts retain the labelled
info icon in that row. A search-scope note accompanies the option to load
more roles while a continuation is available. Empty results omit the local
page controls and keep the continuation action when there are more roles to load.
Browser checks cover 320px, 390px, 1315px and 1941px layouts and five returns
to the Role directory through navigation with its explanation collapsed.

Overview counts link to the authorized records behind the number. The card
and any secondary count with a different destination are separate native
links. Directory filters and relationship tabs are addressable, survive a
reload and can be cleared at the destination. Zero opens the same filtered
directory with an empty result. A snapshot with no corresponding detail
collection retains an informational value.

IAM counts apply the current directory window and distinguish enabled users,
pending password changes and absence of direct policy attachments. Group,
role and user relationships open the exact entity and tab. In the service
console, readiness filters lifecycle state, available quota opens positive
balances, and product links retain their product. Regional resource and log
links carry the selected region. Task, alert and pipeline counts open their
corresponding states. Unread totals open the unread inbox and leave read
status untouched until a message is opened. Security checks and readable
security reports retain their own evidence and retention criteria.
Live browser checks matched all four IAM counts with their user lists and
exercised empty service results and ready regions. Preview browser checks
covered relationship tabs, regional resources, unread messages, keyboard
activation, opening in a new tab and touch navigation at 390px.

The public Theme foundation covers tables, dialogs, buttons, native radio and
checkbox controls, input/select fields, search and password affordances,
alerts, empty states, tabs, selection menus, statistics and progress. All
existing resource tables use one native semantic Table; rich cells remain
owned by their product. Input and Select share one control stylesheet. Button
can style a real navigation link through Radix Slot without nesting interactive
elements. Select owns a themed combobox/listbox over the existing non-modal
Radix menu primitives, sharing its option surface with SelectionMenu. Its
theme-sized option rows, bounded viewport, selected check, hover/focus, disabled and invalid
states follow Theme. A hidden native field preserves form submission,
required validation, empty values and reset; validation focuses the visible
control. Pointer and arrow/Home/End/typeahead selection, Escape restoration
and outside-focus behavior have one owner. Dropdowns inside native Dialog
portal into that dialog's top layer and Escape closes only the dropdown.
This composition adds no dependency or CSP exception. Card,
Table, Dialog and FormField own repeated geometry; renderers own composition,
data and workflows. Feature-specific charts, global combobox search and
service-directory navigation remain composites, not alternate primitives.
Search and notification popups use the compact variant of the same EmptyState;
shell recovery/status messages use Alert and navigation-close actions use
Button. Compact variants consume Theme dimensions instead of private style forks.

Console navigation keeps the global Header and shell mounted. One shared route
transition owner connects console links and global-search results to the actual
App Router transition. After any required draft-leave consent, clicking a
destination immediately switches the route-known title, parent context and
service-local navigation, paints the destination frame and starts the content
Header progress track. Resource readiness never delays this destination frame. A
frame is a projection of the existing scene vocabulary, not an empty resource
snapshot, an authorization result or another client router. Pending requests
cannot expose the old page after the product directory closes. Next still owns
the actual cross-page route commit, prefetch, history and interrupted visits;
same-page entity queries retain the existing native-history boundary.
Accepted-navigation side effects such as closing Products and services, global
search, notifications, the account panel or the compact service drawer run only
after the destination frame is in the DOM. This applies to every registered
service and prevents a closing overlay from revealing the outgoing page.
Regional PageSkeleton and labelled TableSkeleton acknowledge loading and reserve
their final geometry immediately; there is no blank delay or minimum dwell.
An unchanged Card, toolbar or page parent remains mounted while its owned data
region loads. A table directory mounts its real table, column headers and
pagination once, marks it busy, and changes only its `tbody` from non-interactive
skeleton rows to authoritative rows. The content Header alone renders the
indeterminate two-pixel route/page-read progress track. The global Header reports
only work it owns, such as product-directory loading, and cannot duplicate the
content progress. The shell does not expose a universal manual refresh action:
mutation revalidation, retry and any product-owned refresh remain at the data
boundary they actually affect. The public
indeterminate Progress animates only a clipped, paint-contained child transform,
not background position or layout dimensions; it owns no animation timer or
React frame state. The active child alone receives the compositor hint, and
reduced-motion preference presents a stationary indicator. Determinate task
progress remains a native element driven by real values.
Dashboard, table, card, list and access layouts share semantic Theme
tokens and a single announced loading label. Product discovery itself performs
no product-resource read. Every accepted destination declares only the
server-owned resource slices required by that page: catalog reads offerings;
regions reads regions; quotas reads offerings and entitlements; installations
reads offerings, regions, entitlements and installations. The provider merges
only validated requested slices into a credential-owned cache and coalesces
overlapping in-flight slices. It never treats an unrequested slice as an
authoritative empty result or exposes its count in service navigation. Preview-
owned Applications, Logs, DevOps, Observability, resources, operations and
messages project directly from their authoritative ExperienceSnapshot and make
no managed-service request. IAM therefore remains independent of PaaS APIs,
and a denial or outage in an unrelated product collection cannot blank a page
that neither displays nor mutates that collection.

The projected content is visible but inert until Next commits the route,
consumes the pending destination query for detail/workflow identity, and keeps
the same content key across the commit so the target is not mounted twice. Any
read that the destination itself still needs, such as a live group directory or
entity detail, owns loading and retry feedback inside that data region. It does
not cause the shell to reload the cached IAM identity, policy or capability
scene. Prepared snapshots are scoped to the current session credential and are
never reused by a later login identity.

When no complete provider projection exists, the outgoing content becomes
inert immediately; its draft remains protected until the visit commits or is
cancelled. The destination renders its stable content structure,
including card or table identity and descriptive headings, while only the rows,
cards or other provider-owned data region receives immediate skeleton feedback.
The content viewport remains mounted across a committed visit rather than
replacing its background/scroll boundary. Only keyed route content is replaced,
with no full-canvas opacity transition. Initial resource loading and load
recovery keep the real Header, navigation and title mounted, changing only the
data area; they never substitute a second all-skeleton console frame or present
an empty count as a successful read. Mutation controls appear only with their
owned data/capabilities, not from the destination frame. A thin indeterminate progress
line communicates real route and scoped background activity without inventing a completion
percentage. Fast cached routes finish immediately; interrupted visits cannot overwrite a newer
destination. Reduced-motion preferences disable skeleton and progress motion.
Revalidating existing data retains the current page
and draft instead of pretending to navigate again.

### Recovered quota activation and list freshness

A matching `QUOTA_ACTIVATE/SUCCEEDED` result proves the original command,
not the current entitlement directory. When the current caller has a cached
or pending entitlement read, recovery invalidates that data field and starts
one independently authorized entitlement read with the current credential.
It never constructs an entitlement, available count or resource version from
the receipt. A recovery on a page that has not loaded that directory does not
eagerly acquire unrelated resource data; a later visit performs its ordinary
authoritative read.

The confirmed command remains completed while this read is pending or fails.
Pending inspection blocks a second command; read failure leaves the directory
unavailable with the existing read retry, not an old empty state or a fabricated
row. Retry reads resource data only and never repeats activation or turns a
known completion back into UNKNOWN. The original quota workspace closes once
on recovered completion without preventing an explicit later new workflow.

Only the latest in-flight owner may commit each resource field. The recovered
read additionally retains the original credential, session revision, actor and
intent fence, so a superseded page read, changed login or different command
cannot overwrite newer quota data. Role/User data and workspaces use their
existing verified identity boundary; no backend, API or storage model is added.

### Console asset-load failure recovery

An already-open client can reference a removed hash after a console upgrade.
The application provider and Next root/console route error boundaries share
one recovery owner. It recognizes only a named `ChunkLoadError` carrying the
pinned loader's failure shape and a same-origin `/_next/static/chunks/*.js`
path. API failures, arbitrary runtime exceptions, foreign URLs and string
lookalikes do not become document-reload instructions. Ordinary render errors
offer an explicit local boundary reset, not an automatic page refresh.

Recovery never reloads automatically. The user may dismiss the prompt to save
still-visible drafts and one-time materials; existing children and the Session
provider are not replaced by the recovery signal. Refresh requires explicit
acknowledgement of in-memory loss and is latched to one request per document,
including application remount and browser refusal. The latch uses only an
in-memory weak document reference, not browser storage. Duplicate errors do not
stack prompts or reopen a dismissed one. No raw exception, secret, token or
draft is copied to URL, storage or a diagnostic message. Reload is not proof
that a prior write failed and never replays a business command.

This does not resurrect material already lost to an independent fatal render,
provide new command-result APIs, or retrofit a previously loaded pre-fix
client. The first upgrade from such a client may still need the browser's
manual refresh. Bootstrap or root-layout failures that prevent the owner
itself from loading or installing its listeners are outside this React
recovery surface. The UI host retains its existing HTML `no-store`, immutable
hash assets and genuine unknown-asset 404; superseded bundles are not retained
as an in-tree compatibility implementation. Signed-install upgrade/browser
acceptance remains with its owning integration gate.

Header and the full-screen catalog's inert boundary subscribe to open/close
state independently of the service-page renderer. IAM navigation subscribes to
stable capabilities independently of form pending/error state. Message details and their destination
links mount only when expanded. Optimizations must preserve region and locale
updates, permission changes, focus restoration and modal isolation. Measure
interaction work in a production build, including style/layout and paint, not
only React render time or development-mode click warnings. Motion is feedback,
not a substitute for removing blocking work.

Tokens control colors, typography, dimensions, spacing, borders, radii and
interaction states. The light scheme uses a contrast-safe deep-cyan action
color; dark and mixed-shell surfaces use ice cyan. The account popup provides the same
theme and language preferences as login, using shared native RadioGroup
controls. Changes apply without remounting the current task. Style gates reject
raw feature palette values, unresolved tokens, private native-table forks,
unlayered public-control CSS and missing CSS-module bindings. Feature selectors
target their own label wrappers instead of recoloring descendant status badges
or other shared controls.

`ContentPage.Commands` owns the responsive actions in IAM and service page
headers. A single ordinary action and the declared primary action stay direct
at every width. A wide header can show one available ordinary secondary action
beside the primary. Unavailable peers keep their reasons in the menu.
Additional peers, sensitive secondary commands and explicit
menu actions such as command recovery share a More menu. A group of secondary
commands without a designated primary also uses one menu.

At a content-frame width of `32rem` or less, the primary button keeps its
label and focus target. Secondary and selection commands share one menu,
including the selection count, Clear selection and applicable disabled reasons.
The IAM permission check takes an icon beside direct actions and joins an
existing compact menu when present. As the only header action it has a visible
label. Empty action sets leave the heading clear. Wide selection controls
grow toward the title with Create anchored at the trailing edge. At `22rem`
and below, long titles and translated commands can use a second line when the
groups no longer fit side by side. If a breakpoint hides an open menu's trigger,
the menu closes and focus returns to a visible action. `ActionMenu` shares themed surfaces,
keyboard handling, disabled reasons and destructive separators with `TableActions`.
Feature callbacks and access checks do not change. CSS selects the presentation
before paint without viewport subscriptions or shell remounts; closing a context
workspace restores the currently visible command even after a viewport change.
Feature workflows can restore focus by command ID. A direct command receives
focus at either width. A grouped command focuses its visible menu trigger.
The removed universal Refresh button must not be recreated per
page; a future refresh control requires a scoped stale-data case, a visible
freshness contract and a repository operation that does not reload unrelated IAM
directories.

IAM tenant creation and lightweight user management use the shared native Dialog. It focuses its
title, contains keyboard navigation, suppresses global shortcuts and restores
the initiating control on close. Escape, Cancel and X close an idle form;
pending mutations disable dismissal. Clicking the backdrop does not dismiss.
An initial data read must not gate opening: `Dialog` renders its title and X
immediately, with its localized `loading` skeleton instead of unavailable
content/actions. Reading does not lock dismissal. Failed reads show recovery
inside the same shell; request cancellation and stale-response protection stay
with the feature's data owner. Closed dialogs do not mount their content.
Already available local data is shown directly, without fabricated waits.
This form contract is separate from the service directory's trigger-or-X
contract below. IAM uses a default overview and grouped service-local links;
detail workspaces use semantic tabs for memberships, policies, trust and
security. Detail surfaces stretch across the available content area at wide
viewports while prose keeps its own readable line length.

Object details put the task in the first column. An IAM group opens on members,
a policy on its statements, a managed-service instance on connection information
or installation progress, and an audit record on its outcome and request evidence.
Tabs select one set of records or evidence at a time. Actions for that selection
sit with it. A labelled information panel holds identity, dates, versions and
scope. This layout also applies to users, roles, service authorizations, tenants,
keys, product declarations, findings, reports and application details with
deployments or tags. A single read-only record can present its facts directly.
The information panel follows the task at narrow container widths and inside
another object's detail. Long identifiers in the panel expand in place.

A complete relationship list shows search from the second record and pagination
above ten records, using the unfiltered size. Active queries and filters remain
reachable when they return no rows. Cursor-backed lists keep their coverage and
continuation controls whenever another page is available, including empty windows.
Subuser creation replaces the dialog with a dedicated content-area route at
`/console/access/create-user/`. The public `Wizard` owns the form
frame, focused step heading and sticky action footer. The footer shares
`ContentPage`'s responsive scroll inset so its opaque surface reaches the
scrollport edge, not the padded content edge; it returns to document flow at
the end of the form. `Steps` owns completed, current and future states.
Compact containers show only the current title,
step count and segmented progress rather than wrapping five desktop labels.
The public `Transfer` uses one searchable selection table. Checked rows show
the current choices. A toolbar filter displays the total selected across pages
and source categories. Opening it shows those choices in the same table with
an independent search and pagination. Closing it restores the candidate query
and page. Reviewing choices also works when the candidate search is empty.
Both views render twenty rows per page by default. Candidate search indexes
names, IDs, descriptions and supplied keywords. Type-filter changes reset the
candidate page and retain the query and selections. The table header exposes
unchecked, mixed and checked states and changes eligible rows on the current
filtered page in one update. Only the selected view offers clearing the entire
selection. A page that exceeds the remaining capacity requires individual
selection or prior removal. Checked rows can always be removed. General limit
hints use the caller's actual capacity when relevant. The table header stays
within its bounded scroll region and narrow layouts wrap long names. User
permissions retain separate 30-item policy and group limits with their own
counts. Wildcard warnings identify broad statements without
claiming an effective-permission result. The same batch-selection contract is
used by group/role choices and policy-association target selection.
Live large collections will also need bounded repository reads; UI pagination
does not make an unbounded backend response acceptable.
Public Tabs roots can shrink
inside grids; only the tab strip scrolls horizontally, without widening nearby
alerts or the page. All geometry, colors and focus rules use semantic tokens.

The user page projects Account + RootIdentity above the directory as a compact
resource-owner summary. It comes from the account ownership relation, never
from administrator grants, and remains discoverable while ordinary-user search
and filters change. Its detail separates read-only identity, access and
ownership permissions. RootIdentity is not a User: it does not enter groups,
receive ordinary permission attachments, own AccessKeys through this workspace,
or participate in grant, disable, password-reset and delete commands. Protected
account recovery and settings require their own capabilities. Unknown owner
display names or statuses and absent user access profiles are not fabricated
from the current actor or interpreted as disabled.

In the user directory the monitor and code icons identify console and
programmatic access. Per-method check, prohibited and question symbols
distinguish enabled, disabled and unknown switches. When neither switch is
reported, one neutral summary covers both. Each summary opens by pointer,
touch or keyboard to read the full facts. The available width of the cell
determines whether method names fit beside the icons. User lifecycle badges
retain a text label alongside a distinct symbol, including the password-change
requirement. Long principal IDs use the table's identifier disclosure. On
compact cards, identity, status and access facts have their own space.
Browser checks cover the LIVE unreported state in Chinese and English at
320px through 1941px, plus mixed access switches and touch disclosure in the
isolated preview directory.

The live account-access projection and exact actor-relative capabilities are
specified in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). Rendering
availability is advisory interaction data, not a client-side permit; MOCK
extensions cannot grant live access.

The directory table contains only daily manageable Users, with independent
type, access-method, authorization-source and status columns. Status/source
filters and keyword search cover the loaded user page; the redundant type
filter is omitted until more than one supported User kind exists. The table has
no trailing operation column. Usernames open details; leading checkboxes and a
More actions menu beside Create user provide one command entry for single/bulk
selection.
Other detail-first IAM directories use the same hierarchy without pretending
to support User-style bulk selection: Role, identity provider, federated
identity and enterprise-account names open their exact detail, and their edit,
status, import and destructive commands live only in the stable detail title
bar. They do not duplicate mutations in a trailing row-operation column.
Compact layouts therefore preserve one clear navigation target per record and
collect secondary commands in the shared page-action menu. Access keys use a
different, contract-owned hierarchy: select the owning User first, then manage
that User's exact key directory; the console does not fabricate an account-wide
key resource or reuse login-session semantics.
The shared `TableSelectionCell` owns cell geometry and mixed-checkbox semantics;
`TableActions` owns the menu, selection count, clear action, disabled explanations
and keyboard behavior. IAM supplies eligibility. Header selection covers only
the current filtered page, up to thirty users; changing filters, pages or data
clears selection rather than retaining hidden mutation targets. RootIdentity
never enters selection; every batch command therefore targets only Users, while
domain and adapter guards still reject a forged root ID. Status
changes require compatible states and protect the current actor; unknown,
stale, unauthorized or ineligible targets reject the entire batch. Existing
memberships, grants and boundaries are preserved by additive group/policy
attachment. Review identifies every target; disable/delete require
explicit acknowledgement. Errors retain the dialog and selection for recovery,
and pending submission prevents duplicate writes and dismissal. The preview
adapter commits identities and workspace access atomically; shared single/bulk
deletion cleanup clones once and traverses each collection once. The live adapter
does not expose this batch capability or fan out into single-user APIs; existing
live management remains reachable through the username detail. The preview child detail always
opens on identity information, then exposes separate access, policies, groups,
security and credential tabs. Direct grants and named group inheritance remain
distinguishable; administrator authorization does not change a subuser into
the primary identity. Enterprise-WeChat, collaborator and message-recipient
type expansion is outside this slice; existing enterprise behavior is preserved.

The MOCK user flow has use-case, information/access methods, permissions, optional
tags and review steps. It supports direct policies, inherited group access and
explicit copying of another user's preview associations. Choices survive
step changes and searches; inline errors use locale-neutral codes. Creation
atomically adds the preview identity, policy associations, memberships and
profile tags without changing the live fixed-role contract. Team-member and
automation use cases both create ordinary subusers; they preset access methods,
not identity type or permissions. The owning account is visible during creation
and in the review. Console and programmatic access may coexist, independently
of policy grants, identity status and credential availability. Password and MFA
options are explicitly simulated; no real credentials or automatic API keys
are generated. Preview profiles reset with the session and can be inspected
in user details. The live user-creation flow retains only identity, access
setup and review, defaults to no grant and excludes
passwords from review and storage. Draft cancellation requires confirmation;
browser reload warns about unsaved edits. Submitted passwords are cleared on
success and failure. Reusable collection, selection, detail and dialog
compositions share public controls, responsive widths, keyword filtering,
pagination, empty states and confirmations. These controls, permissions,
settings, forms and safe feedback are localized. IAM retains role/state/error codes instead of Chinese strings in
application state; renderers translate them without fetching IAM again or
discarding a draft. Opening a password reset focuses its password field but
does not perform a mutation. Credentials and authorization remain owned by
IAM, not public controls.

Shell titles, navigation, tool labels, loading/recovery controls, workspace
actions, global search and notification chrome use keyed messages. Navigation
scenes carry stable service and message identifiers instead of display names.
Resource names, tenant names and user-entered display names are preserved as
data, not translated. Search includes translated resource types and stable IDs.
The Message Center contains firing-alert notices, terminal Operation results
and platform announcements. Its bell badge counts unread messages, separately
from the compact running-task link; an in-progress task is not an unread
completion notice. Task results use completion timestamps. Opening the center
does not mark messages read. Reading a detail or choosing Mark all read changes
only memory-local reading state, never an alert or Operation's actual state.
The popup and `/console/messages/` share MessageInbox: category tabs, details,
source navigation and reading state. The popup uses a light Only unread
checkbox; the full page adds keyword search and borderless All/Unread/Read
radio choices. An expanded message stays visible under the unread filter until
closed, so marking it read does not interrupt reading. MOCK reading state resets
on reload/sign-out and unavailable live message data stays explicitly unavailable.
Fixed timestamps have an explicit time zone, not perpetual relative ages.

Dashboard, resource, Operation, pipeline, monitoring, quota and installation
scenes retain numeric metrics, capacities, timestamps and lifecycle codes.
ConsoleMetrics is the shared feature-level metric composition over Statistic;
presentation formatters own locale-aware numbers, units and explicit UTC dates,
including distinct missing and invalid observations. Pipeline environment
summaries derive from the displayed runs instead of an unrelated static list.
The Dashboard attention list includes only running Operations. Fixed sample
metrics and event contents remain explicitly MOCK, not live observations.

Managed-service pages show their collection before a contextual order form.
The named quota/installation action opens the existing mounted workspace;
closing and reopening preserves the draft, while changing section closes the
panel. Closed content is inert and hidden from accessibility navigation.
Compact action headers wrap and retain the workflow label. Instance IDs expose
their bounded format through associated help, and quota quantity accepts only
integers from one through eight. Shared Alert, FormField, Input, Select and
Button retain the same theme and locale behavior throughout those workflows.

New passwords use a shared `NewPasswordField` backed by the public
`PasswordInput`. Enterprise and tenant provisioning, IAM user creation,
user reset, root recovery, self-service change, forced change and challenge
change read the applicable public constraints from IAM. The read is scoped
to the current session or challenge and the target account or user where
required. A change of scope invalidates the pending read. Typing evaluates
Unicode code points, byte length, printable characters and enabled character
categories locally. Enterprise provisioning also checks the two initial
passwords differ. No typed password is sent to the requirements endpoint.
If requirements cannot be read, the field shows the product bounds and a
notice that full checks run on submit. IAM retains the final decision,
including password history and prohibited values.

The focus-triggered rule list shares the local dialog or drawer boundary,
reserves the sticky action bar during placement and leaves the form geometry
unchanged. Escape dismisses it without moving focus. Blur restores the field
hint or its first unmet requirement. Ordinary sign-in, current-password and
confirmation inputs do not display new-password rules.

Authenticated Chromium checks against an isolated IAM copy covered enterprise
provisioning, user creation, user reset, root recovery and self-service rule
reads. Both provisioning fields shared one request. For widths 320, 360, 390,
568, 768, 1024, 1280 and 1440 CSS pixels, opening the list kept the action bar
in place, left the focused field and footer unobstructed and did not cause
horizontal page overflow. The existing installation without the new
provisioning endpoint exercised the fallback without a business write.

The login renderer composes the shared Brand and appearance controls with
account-login and mandatory-password-change forms. Public PasswordInput owns
reveal/conceal and Caps Lock feedback, FormField owns label/help association,
Alert owns error announcements, and Tabs/SelectionMenu own accessible
selection. Switching account type clears secrets, error state and reveal mode;
switching language or theme preserves the current draft. Submitting a failed
login clears its password, pending submissions disable conflicting actions,
and errors never expose upstream payloads. The MOCK entry remains explicit and
absent from production builds. There are no inert registration, password-reset,
or SSO controls for unsupported backend workflows. Normal primary-account,
IAM-user, and MOCK entry defaults to the Dashboard at `/console/`. An explicit
requested resource route is preserved through sign-in and mandatory password
change; IAM users are not unconditionally redirected to access management.
This navigation rule does not grant resource permissions or bypass the
mandatory password-change gate.

The interaction contract includes:

- one explicitly named product launcher and one `Ctrl/Cmd+K` search position
  on every page, including when compact layout hides the visible launcher text;
- product and region entries compose the public `Button` through one
  `HeaderPopoverTrigger`. It uses the shared theme control height, typography,
  icons, gaps and inset, with semantic tokens for geometry and state colors. Both chevrons turn on
  expansion. The brand/navigation and utility groups stretch across the same
  Header content height and center their controls; brand dimensions do not
  define a different group height. Compact products, account, notifications,
  region and search results leave the workspace undimmed and interactive.
  One press switches to an adjacent trigger. Responsive layouts reuse the
  same triggers and preserve selection.
- search uses an accessible combobox and active-descendant listbox with result
  counts, an explicit empty state, arrow-key selection, and direct navigation
  to the owning page. Clicking an already-focused input reopens the results
  after navigation or Escape; repeated clicks keep an open list open without
  navigating again. The compact search input opens below the header; Escape
  returns to the visible search trigger;
- the full-screen service directory paints its opaque surface and available
  content together, without a separate dimming backdrop or whole-panel
  opacity/translation entrance. The directory focuses keyword search on open. Its Header
  trigger toggles it open/closed, and its top-right X also dismisses it;
  either dismissal restores trigger focus. Selecting a service navigates to
  that workspace. Blank-space clicks, blur, Escape, and global
  search shortcuts do not dismiss it. Background workspace and other header
  controls are inert while it is open; Tab stays within the dialog. The Header
  trigger stays pointer-operable and names its current open/close action.
  The category pane is 240px wide, reduces to 200px at a directory width of
  1000px, and becomes a horizontal strip at 775px. The results pane uses
  the shared 15px panel inset. Its available inner width determines the
  number of columns, with two from 580px and three from 880px. A single
  matching category uses those columns for its products. Descriptions wrap
  on narrow screens, and touch controls have 55px targets. Categories and
  service results support arrow navigation.
  IME confirmation does not accidentally activate a result. Name, subgroup and
  bilingual capability aliases share normalized, case-insensitive keyword
  matching across categories. Clear and no-match reset have explicit controls;
- service favorites synchronize between directory, common-service cards and
  the narrow rail. Favorites and deduplicated recent visits are in-memory MOCK
  preferences, cleared at refresh or session exit, with that limitation stated
  in the directory. Empty favorites/history are honest empty states;
- message-center and account header popovers focus their first control on open
  and restore the triggering control when `Escape` dismisses them;
- persistent region scope immediately filters resource collections. One named
  header trigger uses the shared popup surface, selected-state checks, a
  keyboard-operable listbox, and focus restoration. Its resting surface is
  transparent and borderless, sharing hover, expanded and keyboard-focus
  treatment with the Products and services trigger. The same mounted picker
  works at every width; at `775px` and below its 120px trigger shows the localized
  region label without shrinking the font; at `525px` and below it becomes a
  theme-sized icon-only control. The current selection remains in the
  accessible name and tooltip, with a visible mobile filtered indicator.
  Resizing an open popup never swaps to a second implementation or leaves an
  invisible popup or backdrop. Its labels and filtering guidance use keyed
  Chinese/English messages;
- at most one global product, search, region, notification, or account popup is
  open at a time;
- one global message-center bell, with unread status, categories and message
  time; its running-task link opens the retained Operations and tasks page;
- one global principal entry in the header; its account panel owns tenant and
  principal identity plus a grouped account-action menu, while product-local
  navigation contains no duplicate account dock. Appearance preferences and
  account actions share the panel surface, section-label typography and
  horizontal inset. The public `PanelSections` composition uses 10px block
  and 15px inline padding with full-width subtle dividers for identity, tenant/type,
  theme/language, account access and logout; it inherits the enclosing surface
  instead of assigning a background to individual sections. Account access and
  logout are visually separate sections within the same keyboard menu.
  The identity header pairs the login name and principal ID with the avatar.
  A distinct tenant ID appears below its name. Theme and language labels
  sit beside their choices when at least 18rem of inner width is available
  and above them on smaller panels. Action links use the navigation row
  height and standard icon size, with descriptions in their accessible names
  and hover titles.
  Preferences remain labelled radio groups; actions remain menu items and
  logout retains its semantic danger treatment. The menu exposes `menu` and
  `menuitem` semantics, a separated dangerous logout action, roving arrow and
  `Home`/`End` focus, and `Escape` dismissal that restores trigger focus;
- access-management pages use bookmarkable links within one grouped service
  navigation. Detail tabs expose semantic `tablist` behavior; arrow keys and
  `Home`/`End` select and focus tabs. At compact widths the service menu is a
  focus-contained drawer, detail tabs remain horizontally browsable and
  card-header actions stack instead of compressing their labels;
- explicit loading, empty, unavailable, running, success, warning, and failed
  states; no spinner or success message substitutes for known progress;
- contextual workspaces are opened by business-task labels such as `激活配额`
  and `安装服务`, not generic panel terminology; their expanded labels state
  exactly which configuration or status surface will be collapsed;
- compact product-navigation and contextual-workspace drawers move focus into
  the active surface, keep `Tab` and `Shift+Tab` within it, and return focus to
  the invoking control when `Escape` dismisses it. The persistent desktop
  product navigation remains an ordinary navigation region rather than a
  modal focus context;
- operation history supports keyword and lifecycle-state filtering, announces
  the result count, and uses native summary disclosure for structured audit
  context and state-specific next-step guidance;
- `Escape` dismissal, visible focus, native selects, keyboard-resizable
  context panels, and reduced-motion handling;
- a product/context drawer below `1150px`, compact global controls below
  `900px`, and a rail-free mobile workspace below `775px`. Collections may
  scroll within their own table region, but the page shell must not scroll
  horizontally at `360px`.

The design decisions use primary product guidance, not visual copying:
[Cloudscape service navigation](https://cloudscape.design/patterns/general/service-navigation/)
separates global search and utilities from task-oriented product navigation;
[Google Cloud resource organization](https://docs.cloud.google.com/docs/get-started/organize-resources)
anchors resources below organizations and projects;
[Azure portal structure](https://learn.microsoft.com/en-us/azure/azure-portal/azure-portal-overview)
keeps the global header, scope, search, notifications, service menu, and
working pane stable; and
[Alibaba Cloud Resource Center](https://www.alibabacloud.com/help/en/resource-management/resource-center/product-overview/resource-center-overview)
provides a cross-product, cross-region resource view that returns users to the
owning product console for operations.

Only builds explicitly configured with `NEXT_PUBLIC_MATRIX_UX_PREVIEW=1`,
including local development, expose a visibly labelled `MOCK` journey.
Its in-memory IAM, control-plane, resource, pipeline, health, alert, and
Operation repositories exist only to validate information architecture,
components, dimensions, layout, and interaction before every backend exists.
They never ship as implicit production truth and do not satisfy Gate B or Gate
C real-authority and installed-release evidence.

## Public API and authority

The managed-service API provides only the bounded routes needed by the journey:

- list/get published service definitions and read/activate the current Account's service;
- list/get available offerings;
- list/get eligible regions;
- activate and list/get quota entitlements;
- create, list/get and terminate service installations;
- get the installation Operation;
- recover a supported command result and bind/unbind the exact released service-role template;
- inspect the non-secret local-machine region configuration as an organization
  administrator.

Every admitted mutation requires `Idempotency-Key`. Phase 2 has no mutable
region endpoint. Collection queries are bounded and deterministically ordered.
Organization, user, and role come only from IAM. Public resource IDs cannot
select another organization, and PostgreSQL row-level security is forced on
every organization-owned table.

IAM evaluates the released managed-service `AuthorizationProfile` with current
identity policies, permission boundaries and supported credential types. The
product derives resources and tenant ownership from authoritative facts; role
names, navigation visibility and product activation do not substitute for a
current decision. Policy and enforcement ownership remain in FEAT-IAM-008. An
expired, revoked, malformed, or unavailable credential fails closed on the next
request.

## Incremental acceptance

### Gate A: control-console foundation

1. The Phase 1 single-page configuration workspace is replaced, not retained
   as a parallel or compatibility route.
2. The locked Next.js static export is deterministic, copied into the Go embed
   boundary, and a drift gate proves generated assets match source without a
   network fetch or a production Next.js server. Static and dynamic route
   prefetch URLs return their non-empty segment payload through the Go handler,
   not a 404 or an HTML fallback.
3. Real IAM login and logout work through APISIX with credentials only in page
   memory. First-login password replacement is a real IAM workflow, reload
   requires login, and storage and DOM inspection find no bearer or password.
4. The app shell, catalog, quota configurator, region view, and installation
   review render through the semantic scene-to-public-component chain. No UI
   action reports a purchased quota or installed service before a real API
   result exists.
5. Next.js route/export, type, lint, architecture, component behavior,
   accessibility, responsive, security-header, offline-asset, Go embed, and
   visual acceptance gates pass.

### Gate B: managed-service authority

1. Strict Go/OpenAPI contracts validate all resources and reject unknown,
   duplicate, oversize, unsupported offering/shape, caller-selected tenant,
   native provider, price/payment, credential, artifact, and machine fields.
2. Domain tests prove catalog closure, checked quota arithmetic, concurrent
   reservation bounds, equal replay, changed conflict, and valid installation
   transitions.
3. A clean PostgreSQL database applies the managed-service schema twice and
   proves migration/runtime role separation, forced tenant isolation,
   transactionally coupled entitlement/reservation/Operation/Audit facts, and
   database-time behavior.
4. Real IAM permits only the closed role/action matrix and immediately observes
   session or role revocation. IAM or database uncertainty fails closed.
5. The browser completes login, catalog selection, quota activation, region
   selection, installation submit, and bounded Operation polling against the
   real services without a mock or privileged browser path.

### Gate C: local managed products and release consumption

1. From an empty owned local region, the worker installs each admitted product
   from its fixed artifact with no registry, pull, build, arbitrary command,
   plaintext manifest secret, host-path selector, or unrelated Docker mutation.
2. Readiness proves the exact engine/version, durable storage, quota identity,
   endpoint reference, credential reference, and Audit facts. Restart preserves
   data and reconciles an interrupted or uncertain create without duplication.
3. Unsupported offering, exhausted quota, stale region observation, wrong
   organization, revoked session, altered artifact, native failure, and worker
   restart all fail with normalized non-secret behavior.
4. The offline release packages the rebuilt UI and managed-service runtime,
   installs with external network disabled, and repeats the complete browser
   journey through APISIX and real IAM.
5. Upgrade, failed upgrade rollback, explicit platform rollback, backup,
   recovery, status, verify, and support evidence preserve or safely reconcile
   service installations without credential, machine, native-error, or path
   leakage.

Common generation-drift, unit, vet, race, repeated, schema, architecture,
real-PostgreSQL, real-local-runtime, cross-platform build, Markdown-link,
stale-term, donor-dependency, tenant-authority, secret/path-leakage, browser,
and `git diff --check` gates must pass on the same committed worktree.

## Implementation status

### 用户手册界面复核

2026-10-29，[用户手册](../user-guide/README.md)首批十二张真实截图更新为
`bafc3491f441281b24b2e0059d9e3bc5815dd0f5` 的生产嵌入界面。
私有签名候选 `matrix-v0.3.0-handbook.2-bafc3491f441` 实际安装在本机 Docker，
浏览器经 APISIX 连接安装内的 IAM/Audit/PaaS；没有使用 MOCK 或独立开发预览。
安装版本、主机及备份恢复边界归
[FEAT-005](FEAT-005-offline-platform-lifecycle.md#当前主线本机-docker-安装复核)。

页面实际完成 Account 开通、Root 首次登录、User 创建与策略关联、普通成员首次改密、
管理员重置后再次改密、安全通知地址验证、PostgreSQL 服务开通、配额激活及实例安装。
首次改密和会话后验归 [FEAT-IAM-010](iam/FEAT-IAM-010-console.md#首次改密修复与验证)。
只读成员可读取实例，配额激活返回精确操作无权限；页面出现按钮不能替代服务端授权。

`handbook-postgres` 使用 `postgresql-18 / pg-small / local-primary`，页面进入
`RUNNING`，端点 `127.0.0.1:22785`，操作
`operation-47f8be0e0aa197869e789ec18464d0a2`。独立客户端经发布端点、受保护业务凭据
连接，实际建表、写入、读取成功；服务返回 PostgreSQL `180004`。这证明本机协议连接，
不外推为远程网络交付或业务数据备份。用户流程不展示明文数据库密码。

审计页面正常返回当前账号记录；显式完整性校验通过序列 1–55。
旧基线的审计契约错误截图已移除，以成功读取和真实权限拒绝替代。
重新生成的嵌入 build ID 为 `matrix-8aa0fc578d85ccd1fc49`；
完整前端检查证明 322 个导出文件与生产源码一致。未把重建本身当作审计错误的根因证明。

截图覆盖登录、首次改密、开通账号、账号概览、创建成员、会话、开通服务、配额、
安装表单、运行实例、审计和权限拒绝。密码表单在秘密字段为空时取图，
没有保存密码、Bearer、验证码或认证器材料。本轮不将这些旅程扩张为整个 FEAT、
应用发布、所有服务产品或独立 CI 已接受。
后继 `.3` 候选只修复安装域的专用 IAM 工具镜像选择，`app/ui` 与上述截图版本无差异；
升级及恢复后的登录、配额读取和原实例核对由 FEAT-005 的同机演练拥有。

2026-10-30，同一 `.3` 安装继续完成 MySQL 页面旅程：服务开通 201、
`mysql-8.4 / mysql-small` 配额激活 201、`handbook-mysql` 安装 202，
最终 `RUNNING`，端点 `127.0.0.1:30043`，操作
`operation-afb46018da024e1d5fb663423d273c0b`。独立协议客户端从主机网络连接
发布端点，以受保护业务凭据在 `service` 数据库建表、写入并读取一条准确记录，
返回 MySQL `8.4.11`。新增安装表单与运行详情两张真实截图；密码不进入图片或文档。
本次未执行 MySQL 终止、备份或远程连接，不以 PostgreSQL 旅程代替这些验收。
Docker VM 重启后的主机参数前置条件归 FEAT-005，IAM 扩展旅程归 FEAT-IAM-010。
后继 `.4` 签名候选从 `cb08643262d93fd312e6f4abebcbc956c074bd05` 构建，修复
Role 读取实例时附带 IAM 管理请求造成的误失效，真实复验归
[IAM 手册复核](iam/FEAT-IAM-010-console.md#用户手册的团队授权与凭据复核)。
升级后 MySQL 原端点再次完成独立协议写入读取，原 PostgreSQL 与 MySQL 容器健康；
本轮不增加 DevOps 或其他产品旅程。

### Current release-consumer milestone

The current release consumes the frozen UX/UI source
`8fbf2fcc049244cb719ae902f26127c69b87fdf6` plus the deterministic-export fix
`3ec28ae6a7ed225423c8e89ef56827127adf76e2`. Its `app/ui/paas` tree is
`093b29dee4deefcb673117d1ed65afc718e3d123`, with static build ID
`matrix-a88a124cebcd3748a05e`; that tree is byte-identical in production source
`95a343ae2f4efb4c9845c9af25d0225e722f870c`. Consumer commits
`bf54ba789` and `e64ed025b` preserve the same owner rather than introducing a
second frontend. A 2026-10-24 owner recheck of the frozen tree passed all three
production-export Node tests, including the negative locale-collation case.

The exact production source passed Verification
[40085311144](https://github.com/xiak/matrix/actions/runs/40085311144) with all
nineteen jobs successful and the signed four-product cold/upgrade/rollback/
recovery lifecycle owned by FEAT-005. That release evidence accepts the frozen
build and runtime composition; it does not convert unexecuted LIVE browser
journeys into page acceptance. Those remaining paths stay owned by
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md), while the isolated 4317 MOCK
remains an independently inspectable UX surface.

The UI owner separately accepted the frozen foreground-Session consumer in a
real same-origin browser at fixed test source `6efc6c8febc8221e5cf2b9ecf737c8192643c26b`:
passive page work remained silent across the coalescing boundary, while trusted
pointer input advanced only the exact current Session once. The precise runtime
evidence and exclusions remain owned by FEAT-IAM-010; this does not broaden the
release milestone or replace any other unexecuted LIVE journey.

The same frozen UI and existing recovery owner were then exercised in two
fresh real-browser runs for direct USER/CREATE and ROLE/CREATE policy
attachments. Each run showed the UNKNOWN state after one lost successful
response, read the exact immutable receipt once, returned to the authoritative
detail and passed the independent permission, outbox and Audit-chain checks.
FEAT-IAM-010 owns the exact identities and runtime evidence; no alternate
relationship UI, retry contract or backend model was introduced.

The existing Account-lifecycle recovery owner was likewise exercised in a
fresh two-origin browser run for Root-credential recovery. One content-area
submission lost its successful response, the second origin imported only the
non-secret command summary, performed exactly one completion read, and then
re-read the authoritative Account detail. The same Root identity, version
advance, forced-password-change boundary, old-credential fencing and unique
Audit chain all matched. FEAT-IAM-010 owns the precise runtime evidence; this
does not add another recovery contract or accept another Account mutation.

The existing managed-service command-recovery owner then completed the same
two-origin page journey for termination of a real disposable PostgreSQL
installation. The first origin reviewed the exact destructive scope and
submitted once; after the accepted response was lost, the second origin
imported only the non-secret intent, read the matching completion and re-read
the installation as terminated. The precise command, runtime and Audit evidence
is owned by FEAT-IAM-010, while signed physical cleanup and quota-return evidence
remains with its existing managed-service gate.

### Current shared-navigation development evidence

The current independent-read slice revalidates existing public contracts at
fixed IAM `08e1dc4a6ce81386ea7223e62d03356f82aeee58`. An exact User detail is
read by stable ID, independently of the current directory page or its list
permission. Its advisory facts are scoped to the Session, repository and read
generation, never appended to the signed directory or used as authorization.
AccessKey reads retain target-ID, Root and Account checks without requiring a
User listing; a known ordinary current identity can open its own inventory.
Service authorization has an independent navigation entry and consumes its
own template and relation contracts rather than the ordinary Role list.
Existing public detail frames, forms, controls and local focus owners remain
in place. Deferred entries still expose no LIVE submission, and MOCK remains
separate.

LIVE direct-policy counts and filters describe only direct attachments; an
empty direct list is not an effective-access verdict and does not erase known
group policy sources. Independent console/programmatic switch state remains
unreported, not disabled or unimplemented login/key support. Optional User,
Account and each policy-source read now fail locally without replacing the
mandatory current identity. A failed region exposes a shared read-failure and
source-specific retry surface, clears old rows and advisory command snapshots,
and rejects retained callbacks or pre-failure exact reads that could restore
them. The known exact User/boundary read remains independent of an unavailable
optional policy picker. Retrying a collection does not replace the independent
Analyzer/report clients or replay a business command.

The original Account-lifecycle summary and strict completion GET remain
unchanged. Recovery does not store credentials, replay a write or project a
historical completion into current Account facts or capabilities. Its existing
cross-Session, actor, expiry, disabled-Root, storage and focus tests remain
required.

The latest complete dual-platform unit snapshot covers the test-only baseline at
`f9fa91691467f1a4be47754270cd14ce0f7e4fab`, whose frontend tree is
`1032f436286a7d2b2a89980a8582e69708b5af50`. Only existing test owners changed:
`AccessWorkspace`, `AccountAccessRenderer`, `ConsoleShellRenderer`,
`LoginRenderer`, `ServiceAuthorizationPreview` and the public `Transfer`.
Selection drives the visible listbox rather than every native option retained
for form submission; stable controls and workflow-local queries avoid repeated
whole-document work. Fixed-value setup uses paste or the owner's synchronous
change pattern where keyboard behavior is not the contract. Business inputs,
assertions, keyboard, Escape and focus checks remain, including the complete
2,500-option Transfer fixture and its Unicode search. Publishing, history,
cancel/retry, directory metadata, chooser focus, service observation, session
queries and lifecycle review have independently owned checks. The default
five-second deadline, existing per-case budgets, isolation, single worker,
default `forks` pool, dependencies and Vitest configuration are unchanged.

The same fixed source completed both full platform runs on Node 22.22.2,
npm 11.6.4 and Vitest 4.1.11. The native Debian fixture used a clean install,
task-owned runtime/cache, two-CPU affinity and a 1,536 MiB Node old-space cap.
The source archive SHA-256 is
`e9186341672704e2d081833dc5282926964bbfb32f171d88341fbc17db13b01e`;
the unchanged lockfile SHA-256 is
`e6734c8c8a24193bfe410ae22fd6d0ff46fbe1bb4508623628856175e5019404`.
Native Debian passed **73 files / 1,649 cases** in 328.25 seconds, followed by
all eight Node export-boundary cases. Its JSON result SHA-256 is
`fdfa2e2af9af3d0c1d84d588d145af8220a5c451887b0525d3e91229ca804eff`.
Reports and source archives were preserved and hashes matched before removing
the exact task-owned remote directory, runtime, dependencies, cache and scratch
space. No host service, port, Docker resource or global configuration changed.

The Windows full run reached its terminal result, without early interruption:
**70/73 files and 1,640/1,649 cases passed** in 1,223.21 seconds. The JSON
result SHA-256 is
`b40e60400fcd521694cada29b2fba2dde273114b07ac5460aac2af7472afd6d1`.
The nine failures are not all timeouts: the final CLI reports eight
`Error: Test timed out in 5000ms.` failures and one
`TestingLibraryElementError` for the expected `进入实例` link. The latter is
not reclassified as a timeout. JSON preserves the missing-link message and
DOM; its timeout `failureMessages` contain stack placeholders rather than the
CLI's original message. Current same-source results are:

| Existing test owner / case | Windows result and duration | Native Debian passed duration |
| --- | --- | ---: |
| `AccessWorkspace`: incompatible conditions and operation-specific resource choices | Timeout, 5,112 ms | 969 ms |
| `AccessWorkspace`: complete User policy and Group relationship pagination | Timeout, 5,735 ms | 578 ms |
| `AccessWorkspace`: draft identity and independent selections across navigation | Timeout, 6,531 ms | 1,105 ms |
| `AccessWorkspace`: reviewed full-page User with policy, Group, boundary and tags | Timeout, 5,066 ms | 961 ms |
| `AccessWorkspace`: nominated nondefault version replacement and retained failed review | Timeout, 6,038 ms | 988 ms |
| `AccountAccessRenderer`: LIVE child creation, password removal and exact identity reread | Timeout, 5,686 ms | 716 ms |
| `AccountAccessRenderer`: UNKNOWN creation and original frozen request after remount | Timeout, 6,154 ms | 756 ms |
| `ConsoleShellRenderer`: LIVE permission-only activation without browser MOCK consent | Missing expected instance link, 5,483 ms | 316 ms |
| `ConsoleShellRenderer`: exact application-tag deletion and invalid-key rejection | Timeout, 5,072 ms | 743 ms |

Windows file results are 206/211 for `AccessWorkspace`, 190/192 for
`AccountAccessRenderer`, 123/125 for `ConsoleShellRenderer`, 22/22 for
`LoginRenderer`, 7/7 for `ServiceAuthorizationPreview` and 7/7 for `Transfer`.
The refined policy-preview, multi-statement review, directory/chooser, service
consent/observation and Transfer cases passed, but this does not settle other
failed paths or make a previous focused/owner pass current complete evidence.
Native success does **not** replace Windows failure. Query range and repeated
queries are observed performance influences, not a proven unique cause. All
temporary profiling probes were removed; no GC, scheduling, async-leak or
production-root-cause claim is made from these results.

The `f9` typecheck, changed-owner zero-warning lint, full lint, architecture and
234 theme contrast pairs pass. All eight Windows Node export-boundary cases
also pass, independently of the failed Vitest gate. Three actual Windows
production builds exported 59 pages with one worker and 57 segment-path
normalizations each; unset/`0` outputs and the synchronized Go embed matched
all 324 files byte-for-byte. Fresh UI-host `go test -count=1 -p=2 ./...`
(web package 2.460 seconds) and `go vet -p=2 ./...` passed with process-local
resource limits.

This baseline remains an implementation/export candidate, not an accepted release.
No backend/API/SQL/profile, production frontend behavior, dependency, checkpoint,
shared DEV process or real account/resource changed. It does not inherit IAM
CI, signed-runtime or browser acceptance; warning-free browser/runtime
acceptance is not inferred from the unit runs. Mandatory login/MFA was not
enabled. Windows complete-frontend stability, independent fixed-source CI,
signed-browser and remaining release gates stay open; physical-phone
integration remains deferred by the explicit Phase 1 scope above.

#### LIVE management integration status

The current UI follows the requirement owners at fixed IAM
`02f4d65e01fe98646ebc4900cab11a70edd72f4f`, and consumes the published Policy
metadata/terminal-retirement wire contract at
`94cabe999378b7fdae9b5074546aab156e1d7553`. Remaining UI work is not an
unpublished-backend placeholder:

- Account security settings have a complete LIVE edit/review candidate for
  MFA, password, Session idle timeout and AccessKey source networks, based on
  the published full replacement contract at
  `94cabe999378b7fdae9b5074546aab156e1d7553`. The existing dedicated step-up and
  original-intent recovery owners now accept the complete frozen target,
  without requiring a network change. All values remain explicit; stale
  reads, changed owners, invalid inputs and unchanged targets cannot start a
  new proof. A pending operation uses regional progress, while actual UNKNOWN
  retains the original request and target. The editor distinguishes ending
  the original caller Session from inspecting its completion after a new
  login. This is a separate source candidate, not inherited browser/runtime
  acceptance or permission to enable mandatory preview login/MFA.
- Policy reads, creation, version publication, explicit default selection and
  nondefault-version retirement retain their LIVE paths. The separate Policy
  metadata/whole-retirement candidate now adds strict public-repository calls,
  an original-command workflow mounted by the Provider, metadata-only recovery
  storage and content-area detail forms. The existing shared commands, fields,
  leave/focus handling and localized messages are reused. Current detail reads
  are bound to their reader and generation before a new review can enable a
  write; an old repository's successful read cannot enable the new one. The
  isolated MOCK is unchanged. This implementation is not accepted browser,
  runtime or release evidence: real supported-browser cross-tab exclusion,
  closing a held tab, re-authentication and signed IAM flows remain independent
  gates. No backend/API/SQL contract or real resource was changed.

The protocol and authorization rules remain with
[IAM-009](iam/FEAT-IAM-009-security-governance.md) and
[IAM-005](iam/FEAT-IAM-005-policy-versions-and-boundaries.md). This is a
frontend implementation status, not inherited backend/runtime acceptance.

The Policy candidate is fixed at UI source
`a0ade1100d1a009d57bcdb519b796093efa7293c` (frontend tree
`91614a258dd04660ba79aa1f451cdaafaf212ac7`). Its complete Windows Vitest run
passed all 75 files and 1709 cases in 531.00 seconds, with zero failures or
skipped cases and no timeout/worker/configuration changes. The JSON report's
SHA-256 is
`e2605a8f033abd97c82a2a098fdf85b216259d2a2db46d15979f4c079e618de1`.
This includes the original-command storage, equal replay, rejection/UNKNOWN
distinction, new-bearer recovery, cross-owner/repository late-response fences,
two-client lock contention, stale-reader write exclusion, inline reviews,
exact-name retirement, no-write cancellation, stable retry region and existing
IAM/preview regressions. Browser coordination is modeled in jsdom for these
tests; it does not prove the real-browser gates above.

Typecheck, zero-warning changed-owner ESLint, architecture, 234 theme contrast
pairs and the eight Node export-boundary tests also pass. A typecheck attempt
with a process-local 1536 MiB heap ceiling exhausted that heap; the unchanged
typecheck passed with a 3072 MiB process-local ceiling. No repository compiler,
assertion, timeout, worker, dependency or application-memory setting was changed.
Three actual Windows production builds each exported 59 pages with one worker
and 57 segment-path normalizations; production preview unset/`0` outputs and
the synchronized Go embed matched all 324 files byte-for-byte. With the new
assets stable, fresh UI-host `go test -count=1 -p=2 ./...` passed (web package
1.647 seconds), followed by `go vet -p=2 ./...`.

These are local UI implementation/export gates, not release acceptance. The
current complete Windows pass neither rewrites the earlier fixed-source `f9`
failure report nor establishes a unique cause for those failures. Independent
fixed-source CI, supported-browser cross-tab/closed-tab recovery and signed IAM
runtime acceptance remain open. No backend, API, SQL, shared DEV process, real
Account/resource or mandatory authentication configuration changed. The full
Account security-settings editor is the separate candidate above; it does not
inherit the Policy candidate's validation results.

#### LIVE self-service password source candidate

The independent password slice is fixed at frontend tree
`9557d7cac746b446ddeeb193256a17a0be3ad511`, excluding the separate Account
security-settings editor work. It uses the existing Session, HTTP password,
shared form, public Card and leave/focus owners; no new backend wire or general
recovery framework is introduced. On Windows Node 22.22.2/npm 11.6.4, typecheck,
full lint, changed-owner zero-warning lint, architecture, 234 theme contrast
pairs and all eight Node export-boundary cases pass.

The independent complete Windows Vitest gate on this exact tree passes all
75 files and 1745 cases in 412.50 seconds, with zero failures, skipped or todo
cases and no timeout/worker/configuration changes. The JSON report SHA-256 is
`f22b4ef663bfebe71bbeded4bd619e0f977a6061c894612427f00932eecae51b`.
Existing Session, LoginRenderer/ConsoleNavigation and strict HTTP test owners
cover ordinary and required replacement, explicit session policy, owner changes,
UNKNOWN exclusion, invalid receipts, no-write validation/cancellation, shared
dirty/busy navigation, secret clearing and focus restoration. The interrupted
run without a terminal report is not counted as a passed gate.

This is a source-only integration candidate. Generated assets deliberately
remain unchanged for the consuming IAM branch to rebuild. Production export,
embed equality, fresh UI-host Go checks, independent CI, real-browser and
signed-IAM runtime acceptance are not claimed for this source. No shared DEV,
real resource, IAM/Audit/SQL/profile or mandatory authentication setting changed;
isolated MOCK and the email-only Phase 1 receiving scope remain intact.

#### LIVE complete Account security-settings source candidate

The independent complete editor is fixed at frontend tree
`b5264c6d8cf0048cc22982d3653ad1b9951f446c`, based on source parent
`3079bf6749f68857ad6fab048311fba0cf468a99`. It replaces the network-only
form and Provider input together, reusing the existing full-intent proof and
completion workflow. The summary, before/after review and frozen command
target share one semantic values view; existing public controls and the
dirty/busy leave owner remain in use. Current-read failure retains the
unsubmitted draft without permitting proof, while owner changes clear its
secrets. Predispatch review rejection does not claim a retained UNKNOWN
command, and in-flight work does not flash an unknown-outcome warning.

Windows Node 22.22.2/npm 11.6.4 typecheck, full lint, changed-owner zero-warning
lint, architecture, 234 theme contrast pairs and all eight Node export-boundary
cases pass on the isolated fixed source. The independent complete Windows
Vitest gate passes all 75 files and 1801 cases in 916.60 seconds, with zero
failures, skipped or todo cases and no timeout/worker/configuration changes.
The JSON report SHA-256 is
`fca471befc25fbc5cdca3a124d511f802d7ec07a599e3debcbf2e42a87e5acc8`.
The earlier four-file/288-case focused pass is additional, not a substitute.
The complete run emitted React `act` warnings from unchanged test owners;
it does not prove a warning-free browser. The nine changed frontend blobs
were checked against the isolated archive before publication.

This is a source-only integration candidate. Generated assets are unchanged
and must be rebuilt by the consuming branch. Production export/embed equality,
fresh UI-host Go checks, independent CI, supported-browser and signed-IAM
runtime acceptance are not claimed for this source. No backend/API/SQL/profile,
shared DEV, real Account/resource or mandatory authentication setting changed.
The isolated MOCK and email-only Phase 1 receiving scope remain unchanged.

#### LIVE Group Membership original-command candidate

LIVE Group Membership creation/removal freezes the original Account, actor,
Group, User, request ID and, for removal, exact Membership ID and revision
before dispatch. Only a user-invoked exact replay may retry an UNKNOWN; a
later rejection cannot prove that the original command failed. A complete
bound 200 is original-command evidence, separate from current relation reads.
Local recovery-storage failure blocks a new write, owner changes fence late
responses, and tab-scoped reminders contain no bearer or secret; they do not
claim cross-tab exclusion. A known Group locator
labels the pre-read detail heading without inventing a name or capability. It
does not require directory-list authority: exact reads and explicit original
replay independently reauthorize the current caller. No Membership completion
GET, derived ID, total, impact count or automatic replay is invented. The
isolated MOCK remains unchanged. Exact replay follows the inspected fixed
public source `ffb305f859338cd8954f1476374b0d7d61c774b9`. This Membership slice
does not implement or claim User display-name/status completion recovery.

The source-only candidate is fixed at frontend tree
`0e06eae7c72b5b777cc81193a2e0e33df396deab`, based on source parent
`7ebc8700a5e23651047222e8e7f5f414b854342a`. Membership and direct-Policy
relationship workflows now have distinct semantic owners because their
recovery protocols differ; both retain the public content form, selection,
facts, feedback and dirty/busy leave controls rather than adding a parallel UI.

Windows Node 22.22.2/npm 11.6.4 typecheck, full lint, changed-owner zero-warning
lint, architecture, 234 theme contrast pairs and all eight Node export-boundary
cases pass on the isolated fixed source. The independent complete Windows
Vitest gate passes all 76 files and 1857 cases in 1110.24 seconds, with zero
failures, skipped or todo cases and no timeout/worker/configuration changes.
The JSON report SHA-256 is
`31015c1507c0b3ac9c80e8c2ef83ac92c73489e69823cfa491ec72568725f120`.
The 53 dedicated command cases and integrated Group workspace tests cover
exact replay, owner changes, storage failure, mismatched receipts, missing
directory authority and an independent read failure after confirmed success.
The 11 changed frontend blobs match the tested archive. Existing tests emitted
React `act` warnings; this is not warning-free browser evidence.

Generated assets are unchanged and must be rebuilt by the consuming branch.
Production export/embed equality, fresh UI-host Go checks, independent CI,
supported-browser and signed-IAM runtime acceptance are not claimed for this
source. No backend/API/SQL/profile, shared DEV, real Account/resource, mandatory
authentication setting or email-only Phase 1 receiving scope changed.

#### LIVE User profile/status original-command source candidate

User display-name and enable/disable commands freeze the Account, original
actor, exact User, expected revision, intended value and request ID before
dispatch. A tab-scoped non-secret reminder is stored and verified before
the write; unreadable or unavailable storage gives an explicit read-only
explanation rather than silently enabling another command. It does not claim
cross-tab exclusion or cross-browser reminder recovery. UNKNOWN uses only the fixed same-actor completion GET;
no failed lookup, later current-state read or fresh login authorizes another
POST or replacement intent. A strict bound command result or immutable
completion confirms the original operation, not the User's current state,
Audit delivery or resource access. Current User data is read independently.

The existing User workspace owns the content-area review, feedback and
dirty/busy leave behavior. Recovery remains reachable by the known User
locator even if the current exact read is forbidden or unavailable. New writes
still require the exact current server capability; Root, self and other
protected identity rules are never inferred from names. Session/repository
changes fence late responses. The superseded generic rename contract and its
unused preview branch are removed atomically; MOCK still renames through its
existing workspace command. The remaining MOCK status command cannot dispatch
through LIVE. Normal cancellation restores the source control, disable review
retains its danger affordance, and an unknown request's return action names
the actual User directory. A confirmed receipt survives a failed independent
read without displaying an old directory status as current User state.

The source-only candidate is published at
`343622a11d0ce4c65c763de0e717505e0b8dae9a`, with frontend tree
`5076a5eeb472fc9de79501db9498c30b09233619`, based on source parent
`c8981dd160474710868bf84712f2b7792f283973`. It consumes only the fixed public
User-management contract at `1fc35c6c17b76b12d3352fdd46f1bd3bd76eafb2`.
The semantic User command editor and original-result notice reuse the public
content form, controls, facts, feedback and leave/focus owners; no second
account model, generic receipt engine or backend implementation is introduced.

Windows Node 22.22.2/npm 11.6.4 typecheck, full lint, all 13 changed TypeScript
owners with zero-warning lint, architecture, 234 theme contrast pairs and all
eight Node export-boundary cases pass on the isolated fixed source. The
independent complete Windows Vitest gate passes all 77 files and 1967 cases
in 640.90 seconds, with zero failures, skipped or todo cases and no
timeout/worker/configuration/dependency changes. The JSON report SHA-256 is
`d307ccc8de69c9fcbb79b6d15a4a1fac0c63a6a24e731da096ae6ac2f18bea6e`.
The 45 dedicated original-command cases, strict HTTP contract cases and 21
selected workspace cases additionally prove storage-before-write, exact
target/value/revision/result binding, query-only UNKNOWN recovery, denied
current reads, new-session restoration, late-owner fences, explicit fresh
review after conflict and retained completion after independent read failure.
All 15 changed frontend blobs match the tested archive. Existing React `act`
warnings remain test warnings, not warning-free browser evidence.

Generated assets are unchanged and must be rebuilt by the consuming branch.
Production export/embed equality, fresh UI-host Go checks, independent CI,
supported-browser and signed-IAM runtime acceptance are not claimed for this
source; backend IAM87 verification and older IAM86 page evidence are not
inherited. No backend/API/SQL/profile, shared DEV, real Account/resource,
mandatory authentication or email-only Phase 1 receiving scope changed. User
deletion recovery and PolicyAttachment reminder-storage hardening are separate
slices; this candidate does not claim either or add phone/email/MFA behavior.

#### LIVE recoverable-command outcome UX follow-up

The cumulative recoverable IAM command UX is fixed at source
`b99849623eb673dcfc6167e8a33978e70802a617`, based on source parent
`b9410b719d654791e6506bd1abf2cc93d451e0e9`. User and Group Membership
UNKNOWN states now render one warning
with the latest inspection failure as subordinate evidence; their secondary
action says that the operator may return later and never implies that leaving
cancels or rolls back the submitted command. Group member selection names
addition and removal separately instead of telling a removal operator to
continue adding.

Group and Role policy-attachment review now share one semantic owner over the
existing strict contract. It freezes the actual operation, target, policy or
attachment identity, expected version, Account, actor and request ID before
dispatch. A completion recovered through the original-result read remains in
the content area as an immutable request/result receipt until the operator
explicitly finishes; the independent current relationship read is not used as
proof of the original command and no second write is offered. The request ID
is renderable state rather than a ref read during render, so review and submit
use the same value without violating the React ownership model.

Direct User and Role policy-relationship commands are now also bound to the
concrete repository and Session owner, not only the Account and actor values.
A replacement repository receives a new Role-client identity and remounts the
owned workspace; a submitted User command restores its non-secret UNKNOWN
reminder under the replacement owner. A late result from the previous owner
cannot clear that reminder, render success, refresh the replacement detail or
expire its Session. An old repository's late `401` is rejected as stale, while
a `401` from the current owner's ordinary User submission still expires that
Session. Recovered User CREATE and REVOKE completions now use the same explicit
immutable receipt hierarchy as Group and Role: operation, original request ID,
completion time, target, Policy, attachment ID and resulting revision remain
visible until explicit acknowledgement. No completion lookup or owner change
can issue a second relationship write.

The verified-owner follow-up is fixed at source
`82954bcefe2abcad4d3f1d9c2189e0d5e6408a66`, based on parent
`4d52ca50486aef230ae33df264756d45967e489b`. A replacement repository can
finish an exact User or permission-boundary read before its independent
current-identity read; that early detail must not make a direct User policy
command actionable. One owner predicate now requires the current repository,
Session and successfully verified identity before attachment review,
revocation review, submission or original-completion inspection. The content
controls remain disabled across that gap. The original non-secret UNKNOWN
intent is retained and becomes inspectable, without replay, only after the
replacement owner verifies. Two regressions first reproduced the unfenced
controls and receipt read, then the complete Account access renderer file
passed all 245 cases. Typecheck, changed-file lint, architecture and diff
checks pass. No generated asset, backend contract, real IAM write or browser
acceptance is claimed by this source-only follow-up.

A confirmed complete Account security-settings replacement expires only the
submitting Session and carries its exact request ID to the next login view.
The explanation says why a new identity context is required without claiming
that every other Session was revoked. A rejected, unauthorized or still
unknown command does not receive that success notice. Reading an original
UNKNOWN command after a later login is different from submitting the change:
a confirmed historical completion updates only the retained intent and does
not expire that later Session or create a new sign-in notice. A real `401`
still expires the current Session. The current-settings description now
accurately states that the four rule groups are read and replaced together;
it no longer calls the surface read-only.

Windows Node 22.22.2/npm 11.6.4 typecheck, full lint, architecture and all 234
theme contrast pairs pass. The focused User/Role suites pass 269 cases. The
complete frontend gate passes all 77 files and 1,974 cases in 377.39 seconds,
followed by all eight export-boundary script cases. The production build emits
59 static pages and normalizes 57 segment files; unset/zero production exports
and the synchronized Go embed match all 324 generated files byte-for-byte.
Full repository `go test ./...` and `go vet ./...` pass. `git diff --check` and
both locale JSON parses pass.

The fixed product browser at backend source `741dceb6f` supplied independent
REVOKE evidence: the operator submitted one PaaSViewer revocation, observed
UNKNOWN request `37bc573c-d58d-470e-9f1c-d87f6615e853`, read that original
request exactly once and then observed zero current attachments. It also
showed why this follow-up is required: the old UI returned directly to current
detail without presenting the immutable completion receipt. After the browser
marker, IAM independently confirmed one revocation write, denial on the
member's next protected request, one completion record, one outbox/Audit event
and a valid Audit chain. Those backend assertions remain owned by IAM and are
cited here rather than inherited as this branch's release acceptance.
No current-source browser write was performed: attachment and deletion writes
require action-time human confirmation, so component, export and Go evidence
does not claim LIVE browser mutation acceptance.
No backend/API/SQL/profile, shared DEV, real Account/resource or mandatory
authentication setting changed. The isolated MOCK and Phase 1 email-only
contact-verification/security-notification receiving scope remain intact;
email login, email MFA, phone login, SMS, phone-number binding and physical
phone integration remain excluded.

#### LIVE deletion-confirmation follow-up

LIVE Group deletion validates and preserves the original command receipt
before any navigation. After the busy confirmation dialog and its draft guard
unmount, the detail is replaced by a semantic receipt page rather than
automatically jumping to a directory. It displays the returned stable Group
ID and name, original request ID, resulting revision, authoritative removed-
membership and revoked-attachment counts, and deletion time. The operator
must explicitly choose **Finish and return to groups**; only then does ordinary
guarded navigation run and a separately mounted directory perform an
independent authoritative read. That current list or a later `404` is never
used as proof of the original command result.

Failure, conflict, malformed replies and late old-owner replies neither
navigate nor invent success. The receipt is tied to the same LIVE client and
the exact command request ID; it contains no editable draft or second write.
No timeout, forced history, guard bypass, generic receipt framework or
parallel Group model is introduced.

Shared `WorkspaceDelete` copy remains mode-neutral in both locales. LIVE Group
deletion supplies its own explicit IAM warning: the Group leaves the active
list, Audit history remains, and no restore action is supported. Users, Policies
and business resources are not deleted. The UI does not invent soft-delete
recovery or replace authoritative impact counts with preview counts.

The replacement source is fixed and pushed at
`323d7417ae230cf20d83d3903429b2492c0efb7f`, based on
`bd730cb0835a7f0de2ff132f79140d2c85a28281`. The complete Account-access,
access-workspace and navigation owner suites pass 240, 216 and 20 cases. They
prove that the dialog unmounts before the receipt page, the entity URL and
directory read remain unchanged until explicit completion, returned counts
and original request ID stay visible, and the eventual transition performs
one fresh directory read. Existing typed-name confirmation, cancellation,
403/409/503/malformed-receipt and old Session/repository late-response fences
remain covered. Account-security recovery additionally proves one original
write, query-only completion and an authenticated later Session with no false
sign-in notice. Typecheck, full lint, architecture, all 234 theme contrast
pairs, locale JSON parsing and `git diff --check` pass. The complete frontend
gate passes all 77 Vitest files and 1,969 cases in 513.19 seconds, followed by
all eight export-boundary script cases with zero failures, cancellations,
skips or todos. Generated assets and the backend contract are unchanged.

A real pre-fix product browser gate deleted only the synthetic Group
`Browser deletion operators`, with one membership and one direct PaaSViewer
attachment. The old page returned directly to the empty directory and did not
show the immutable request or impact receipt, which reproduced the UX defect
this replacement closes. IAM independently recovered request
`603039ff-6bbb-439a-be3a-82bc607f6425`, confirmed one deletion write, one
removed Membership, one revoked attachment, the User and its Session still
active, the next protected PaaS request denied, one decision-bound
outbox/Audit record and a valid chain. That backend evidence remains owned by
IAM; it is not signed-browser acceptance of this new source. Remaining embed,
CI and combined runtime acceptance belongs to
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md). The isolated MOCK and Phase 1
email-only contact-verification/security-notification receiving scope remain
unchanged; phone login, SMS, phone-number binding and physical-phone
integration remain excluded.

LIVE Role deletion now follows the same explicit receipt boundary without
sharing Group-specific state or inventing a generic deletion engine. The
client accepts completion only when the returned Role ID, Account, name,
request ID and exact next resource version match the frozen command; revoked
attachment counts must be non-negative safe integers and the deletion time
must be parseable. UNKNOWN retains that original command for query-only retry.
A repository or Session replacement fences late replies. Confirmed completion
keeps the immutable server receipt in content until the operator explicitly
finishes, after which the Role directory performs its own read; neither a
later `404` nor absence from that directory proves the original write.

The isolated preview has a deliberately separate completion surface. It says
that the Role was removed only from the current browser preview session,
labels the result as **not** an IAM server receipt, and displays only the
preview Role name and stable ID. It does not fabricate a request ID, revision,
impact count or server timestamp. The detail remains mounted behind the
pending confirmation, and one explicit **Finish and return to roles** action
performs the eventual preview-directory transition.

The strict LIVE Role source and synchronized embedded assets are pushed at
`f0dbf742cb14bd5ff20d928c63798dd1b0e623f7`; the separate preview completion
is pushed at `31675da0d14ad95d0febc73c940bdbd9585a027b`. The final source passes
the complete frontend gate (**79 files / 2,075 cases**) plus all eight Node
export-boundary cases, typecheck, lint, architecture and all 234 theme
contrast pairs. The production export generates 59 pages and all 324 embedded
files match byte-for-byte; fresh PaaS UI-host Go test and vet pass. The
maintained in-app-browser preview exercised confirm -> retained completion ->
explicit finish and then observed the independently rendered empty Role
directory. This is MOCK browser evidence, not a real IAM deletion, Audit or
authorization postcondition. Those runtime gates remain with FEAT-IAM-010/011.

LIVE User deletion now owns a dedicated `UserDeletion` operation instead of
passing through the generic Account command. The browser sends exactly the
target resource version and one caller-owned request ID to the fixed User
deletion route, and accepts completion only when Account, User ID, login name,
next resource version and deletion time all match the frozen intent. Before
the POST, LIVE writes and reads back a bounded non-secret intent owned by the
current Account, actor and target. Storage failure, malformed same-owner state
or an existing target intent fails closed and sends no request.

Because the backend has no User-deletion completion lookup, an uncertain
result remains locked across IAM navigation, component remount, same-tab reload
and same-owner re-login without replaying the POST or minting a second request
ID. A current directory absence, `403`, `404` or another read is never upgraded
to completion. Account or actor switches neither expose nor clear another
owner's intent, and late replies from an obsolete Session/client cannot clear,
navigate or replace current evidence. A strict success remains a success
receipt even when local reminder cleanup fails; the remaining recovery error
still closes further deletion. A pre-UNKNOWN rejection may clear that exact
intent only when both the HTTP status and the stable IAM problem code match an
authoritative contract. Malformed error JSON, a missing/invalid problem code
and any unrecognized code remain UNKNOWN even at `400`, `401`, `403`, `409` or
`422`; their recovery evidence remains stored, and a damaged `401` cannot
expire the Session. If an authoritative rejection cannot clear its exact local
intent, deletion fails closed instead of reopening the confirmation.
An exact-client preflight rejection is a separate, earlier state: if the
retained User target, owner, capability, login name or resource version no
longer matches before persistence, the client returns a purpose-specific
conflict. It writes no recovery record, sends no DELETE request and leaves the
operator on the confirmation surface to reread and review the current target;
it cannot create a recordless UNKNOWN state.

The isolated MOCK applies the same disabled-before-delete prerequisite at every
owned boundary. The detail and batch menus consume the exact per-User delete
capability, the batch domain rejects a mixed or still-active selection atomically,
and the preview repository rejects a direct active-User delete even when the UI
is bypassed. Once eligible, MOCK still deletes only its browser-memory User and
simulated relations; it does not write recovery storage or manufacture an IAM
receipt. Current source and synchronized embedded assets are pushed at
`8b4cc05d16c4e51ed0dc92303a9d9a0e069cb7b3`. The complete frontend gate passed
**80 files / 2,106 cases**; the five-file deletion regression passed **831 cases**,
including strict LIVE client/storage/transport coverage and the isolated detail,
batch-domain and preview-adapter gates. All eight Node export-boundary cases,
typecheck, lint, architecture and all 234 theme contrast pairs passed. The
production build exported 59 pages, normalized 57 segment paths and
matched all 324 embedded files byte-for-byte; PaaS UI Go test/vet passed. The
in-app browser opened active User `lin` and observed both detail and batch delete
actions disabled with the exact prerequisite explanation; no confirmation dialog
opened and no delete was submitted. This proves the strict client, same-tab
recovery boundary and isolated UX only. Real-IAM
deletion, Audit, authorization postconditions, cross-tab/device idempotency
and signed-runtime acceptance stay with FEAT-IAM-010/011.

The production-export repair in fixed UI source
`8a14592223dbfa943ce9d653db34778f381d1790` addresses the failed embedded check
at fixed IAM source `89505567643ed1c8e71d80277d5a3527d7987605`, which consumed the exact
frontend from UI parent `859a82a4d88ca76a9a2b6e7f49fafb283554ff21`.
[Verification 38707342304](https://github.com/xiak/matrix/actions/runs/38707342304)
failed before Vitest. Windows supplied preview `0`, while the Linux runner
left it unset: the build ID already treated both as disabled, but the compiler
retained an environment read only in the unset case. One changed chunk then
propagated references into HTML and router payloads. Segment-path normalization
and the QR dependency were not the cause and remain unchanged.

On 2026-10-15, Windows and native Debian Linux independently passed all eight
Node boundary cases on Node 22.22.2/npm 11.6.4. Windows also passed typecheck,
lint, architecture and 234 theme contrast pairs. Actual production builds on
both systems exported 59 pages; each system's unset/`0` outputs matched, and
the Linux output matched the Windows-generated embed across all 324 files
byte-for-byte. Windows used 17 workers and normalized 57 segment filenames;
Linux used three workers and correctly normalized zero. Fresh UI-host
`go test -count=1 -p 2` and `go vet -p 2` passed on Go 1.26.3. These local
results do not turn the failed Ubuntu CI run into a pass; the receiving branch
still requires its own fixed-source CI. This build-only repair did not rerun
the complete Vitest suite or close its outstanding gate.

The unchanged authenticator source is fixed in UI parent `859a82a`; it remains
a UI candidate, not an accepted release. Node 22.22.2/npm 11.6.4 passed its
67-case focused login/setup/replacement run, typecheck, lint, architecture and 234 theme
contrast pairs. Ten new component cases independently decode the rendered
vector, preserve exact UTF-8 URI bytes, replace/discard old material, retain
manual setup for oversized input and reject unsupported/ambiguous QR payloads.
The original ceremonies still own first-response material, Session and intent
custody; these checks are not a physical-device or signed-browser acceptance.

That parent's complete run covered 72 files and 1,517 cases: 1,514 passed and
three exceeded the unchanged five-second test budget. The failures were the
existing full-page create-user wizard and UNKNOWN notification-address
replacement/navigation cases in `AccessWorkspace.test.tsx`, and explicit
catalog-Action custom-policy creation in `AccountAccessRenderer.test.tsx`.
Both files are unchanged from parent
`dc6410238f40d1a91bdb236fa030a584d4703b0f`. Serial same-budget single-case
replays passed policy creation but still timed out for the two workspace
cases. Those replays do not replace a green complete run or establish that
the remaining timeouts are harmless flakes; the complete frontend gate
remains open. No timeout, untouched page contract or failing scenario was
relaxed to accept this candidate.

The release-candidate dependency replacement moves Next and
`eslint-config-next` from 16.3.3 to 16.4.2, Vitest from 4.1.11 to 4.1.12 and
their compatible transitive runtime/tooling to Vite 8.3.5, Sharp 0.35.5,
`source-map-js` 1.2.2 and Undici 8.12.3. This closes the previously reported
Next runtime, Sharp and source-map advisories without a compatibility alias or
forced override. On supported Node 24.19.0/npm 11.6.4,
`npm audit --omit=dev` reports zero vulnerabilities. The complete development
tree still reports five high findings, all one unresolved
`eslint-config-next -> @next/eslint-plugin-next -> fast-glob -> micromatch ->
braces@3.0.3` chain under
[GHSA-vfj7-8cjw-p6xm](https://github.com/advisories/GHSA-vfj7-8cjw-p6xm).
Version 3.0.3 is the latest published `braces` release; npm's proposed fix
would replace the matching Next 16 configuration with 14.2.35. The candidate
therefore records this development-tool-only upstream risk instead of
downgrading, forking or pretending that an override supplies a patched
artifact.

The replacement passed typecheck, lint, architecture, all 234 theme contrast
pairs, the complete **80-file / 2,106-case** Vitest run and all eight Node
export-boundary cases. Three production builds exported 59 pages, normalized
57 segment paths and proved unset/`0` preview equivalence plus byte-identical
Go embedding across all 322 files. The embedded build is
`matrix-f54b1578f499abc8e086`; PaaS UI and full-repository Go test/vet passed.
The first exact-source run,
[Verification 39885755013](https://github.com/xiak/matrix/actions/runs/39885755013),
is not accepted: the console's 80 files, 2,106 Vitest cases and eight Node
cases passed, but the final clean-tree check found that Next 16.4.2 had changed
tracked `next-env.d.ts` from DEV type paths to production type paths. The final
authority summary then correctly failed because its authority matrix was
skipped after the console prerequisite failed. `next-env.d.ts` is a
Next-owned generated declaration whose contents vary by command; the corrected
candidate removes it from version control, ignores it, and makes `typecheck`
run `next typegen` before `tsc`. It does not hand-maintain generated imports or
weaken the clean-tree gate. The resulting deterministic export is
`matrix-382e368f7e95398e5502`; local typecheck, lint, architecture, 234 contrast
pairs, the same 80/2,106 plus eight tests, two-build preview equivalence and
322-file embed equality passed. Exact-source
[Verification 39887832592](https://github.com/xiak/matrix/actions/runs/39887832592)
then completed `success` at `0b3f95d94d74935217983ab3b19eab08427ed560`:
all 19 jobs passed, including the corrected console clean-tree check, Go,
Node-process, PostgreSQL HA installation, all authority shards and the final
authority-process aggregate. This closes the independent CI gate for that
source; real-IAM browser acceptance and signed installed-release replay remain
required and are not inferred from CI.

The Audit reader checks the published action, source, target and result
vocabularies against the [Audit v1 contract](../../api/audit/v1/openapi.json).
A well-scoped page renders its readable rows and reports the combined number
of server and client omissions. An all-omitted page retains its navigation
and warning. An invalid continuation disables forward navigation while the
current rows remain readable. A mismatched response tenant, invalid envelope
or conflicting sequence order prevents display. Integrity verification is
an independent authorized read. The installed v1 service's terminal empty
response (`records: null`, with no cursor or omission count) is accepted by
the HTTP reader while installations upgrade to the array-returning service.

Details preserve optional SHA-256 authority evidence independently of the
request digest. The result of a completed pipeline run and its published
reason are displayed separately from the result of recording the event.

The retained Role-exit and recovered-quota behavior is fixed in
[`a661779a5a00aa731544e86fc571ad5f4dcf8e68`](https://github.com/xiak/matrix/commit/a661779a5a00aa731544e86fc571ad5f4dcf8e68).
Its regression cases continue to cover source-validation blocking/failure/late
replies, same-route Audit re-entry with the USER Authorization header and
cleared Role-local filters, successful/unknown exit recovery, authoritative
quota reread, read failures, read-only retry and superseded/cross-session
responses. The original-window component cases simulate an activation
committed before response loss; both list-success and list-failure paths keep
the activation write count at one and retire the old confirmation workspace.
Their signed-runtime evidence remains owned by the IAM integration FEAT,
not inferred from this frontend run.

The application-load recovery source and matching embed are fixed in
[`7defb8fa5972540d56450c9cf776e99a61fd1d13`](https://github.com/xiak/matrix/commit/7defb8fa5972540d56450c9cf776e99a61fd1d13)
and were verified on 2026-10-15 with
Node 22.22.2/npm 11.6.4. The complete frontend run passed 71 files and 1,464
cases, including 25 recovery-owner cases, followed by all three
export-normalization cases. Typecheck, lint, architecture and 228 contrast
pairs passed. The production build generated 59 pages and 57 normalized
segment files; all 322 generated files match the Go embed byte-for-byte.
Fresh UI-host `go test -count=1 -p 2` and `go vet -p 2` passed on Go 1.26.3.
The owner tests include both Next route-error entries' shared component,
ordinary explicit reset, refused reload and the document latch surviving a
replacement application mount; a new document receives its own single attempt.

In the in-app browser, the final production bundle was served by a task-owned
UI host behind a memory-only localhost event fixture, with the original CSP
unchanged and no real login or business command. Ordinary, foreign-URL, string
and object-lookalike events remained unconsumed and opened no prompt. Named
same-origin window-error and unhandled-rejection events shared one prompt;
after dismissal, repeated events did not reopen it. The original synthetic
password input kept its DOM identity/value and browser storage was unchanged.
Acknowledgement enabled the reload button; one explicit click loaded the next
document with an empty password field and no repeated prompt. Desktop and
`390 x 844` inspection showed a readable shared Dialog; at the compact size,
document width remained 390px with a 374px Dialog and no horizontal overflow.
The browser warning/error log was empty. Both temporary listeners and tabs
were stopped and the browser viewport override was reset. This is a real
browser interaction check using synthetic failure events, not a two-build
upgrade or signed-install acceptance; those remain with the integration owner.

The current personal-factor and LIVE-entry closure is fixed in
[`11151a06aa920438ae9d9f55252ec203a1f491d8`](https://github.com/xiak/matrix/commit/11151a06aa920438ae9d9f55252ec203a1f491d8)
and keeps the shared Card,
form, focus, keyed-locale and theme owners; its business and wire boundaries
remain with [FEAT-IAM-010](iam/FEAT-IAM-010-console.md).
With Node 22.22.2/npm 11.6.4, the complete frontend run passed 70 files and
1,439 cases plus all three export-normalization cases. Typecheck, lint,
architecture and 228 contrast pairs passed. The final safe-counter read
boundary was additionally checked by the three REMOVED cases and a fresh
whole-project type/lint/architecture/style run; the 160 excluded cases in that
focused run are not extra full-suite evidence. The final production build
generated 59 pages and 57 normalized segment files; all 319 files match the
Go embed byte-for-byte. Fresh PaaS UI-host `go test -count=1 -p 2` and
`go vet -p 2` passed on Go 1.26.3 with bounded concurrency. These are client/source gates,
not a real IAM, SMTP, TOTP-device or signed-install browser acceptance. The
previous independent CI below belongs only to its named fixed object, not
this new candidate.

Verified through 2026-10-14 against the current all-service navigation, compact IAM
shell, responsive access-analysis hierarchy, primary directory actions and the
provider-owned product-permission onboarding boundary, service-enablement UX and
shared product-command recovery surface.

The bounded UNKNOWN-recovery slice reuses the existing product repository,
provider, non-secret intent storage and shared notice. The content canvas and
active workspace host one recovery entry, independent of unavailable resource
data or first-use admission; its expanded summary form uses the existing Card
Header/Body/Footer. Original-command inspection is read-only, and opened
instances still perform an independently authorized detail read. Its IAM wire
and recovery semantics are owned by FEAT-IAM-010, not by a second shared model.
The active-template-head correction stays in those existing product owners;
exact selection and reference semantics remain owned by FEAT-IAM-010. With
Node 22.22.2 and npm 11.6.4, the fixed `3876516a` baseline's six focused files
passed all 282 cases plus three normalization cases, typecheck, full lint, architecture and 228
theme-contrast pairs. Production generated 59 pages and 57 normalized segments;
all 319 embedded files match byte-for-byte. Fresh PaaS UI-host Go test and vet
passed with bounded concurrency. Local complete regression is not
accepted as green:

- First attempt: 69 files / 1,391 cases, 1,387 passed and four unchanged
  `AccessWorkspace` cases exceeded the original 5,000 ms test budget. Those
  four subsequently passed in isolation with unchanged source and timeout.
- Second attempt: 69 files / 1,391 cases, 1,385 passed and six failed. Four
  unchanged `AccessWorkspace` cases and one unchanged `AccountAccessRenderer`
  reset-reminder case exceeded 5,000 ms; the adjacent explicit-reset-conflict
  case failed because `openAccess` could not find the login button while the
  view already showed identity loading. This sixth error is not classified as
  a test-budget timeout. The two account cases passed separately; the
  incompatible-conditions case still timed out in isolation. The other three
  second-attempt cases were not retried. No timeout or unrelated source/test
  was changed, and no third complete local run was started.

The existing portable-summary component matrix now explicitly includes
`TERMINATE_INSTALLATION`: one mounted Provider exports the exact non-secret
intent, then a fresh Provider with cleared site storage imports it and reads
`INSTALLATION_TERMINATE` exactly once. Both Providers' quota, create, terminate,
bind and unbind writers remain uncalled; recovery does not issue an instance
detail read or expose login material. The runtime mapping, strict summary
parser, read-only command lookup and same-page lost-response handling already
exist in fixed UI source `8a145922`; no production behavior was added.
On 2026-10-15, the four focused notice, Provider, storage and HTTP files passed
167 cases on Node 22.22.2/npm 11.6.4, followed by the single original-key
termination/lost-response renderer case; the other 124 renderer cases were not
run. Typecheck, lint, architecture, 234 theme contrast pairs and all eight Node
export-boundary cases passed. Windows production export generated 59 pages
and 57 normalized segments; actual unset/`0` builds and all 324 embedded files
matched byte-for-byte, followed by fresh UI-host Go test/vet. This focused
follow-up did not rerun the complete frontend suite or Linux builds, operate a
real instance or prove two browser origins against signed APISIX. Those runtime
gates remain with FEAT-IAM-010; no IAM FEAT, backend, API, SQL, profile,
checkpoint or shared DEV process changed.

The fixed UI candidate `3876516a902fd020d1ab1cd4be8f339f9a9034b1` was selectively
adapted into IAM integration `355815f3d992edaf4f677374d7407554bd96ec7f` and is
unchanged in the current integration `91af2972fb16d6727845fc06c9485f8ea62ca80c`.
Read-only Git-object verification confirms the entire frontend source tree
and complete 319-file embedded tree are identical to the owner object. The
IAM owner and independent test reviewer verified attempt 1 of
[Verification 38511351736](https://github.com/xiak/matrix/actions/runs/38511351736)
at that exact integration SHA. Its supported Node 22
[`console` job 115680675175](https://github.com/xiak/matrix/actions/runs/38511351736/job/115680675175)
completed successfully: 69 files / 1,391 tests, architecture and 228 contrast
pairs all passed. This closes the fixed source's complete frontend gate, not
the earlier failed local runs; no old commit's green result is inherited.
The UX workflow has no frontend Node job; its automatic Go Verification is
not a substitute and no duplicate workflow was added.

The independent CI explicitly skips
`TestIAMManagedServiceCommandRecoveryConsoleBrowser` and does not run
`phase1e2e`; therefore its success cannot replace the separate real PG/Audit,
two-isolated-browser UNKNOWN or signed-install browser gates owned by
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md). This accepts complete frontend
regression and static delivery only, not all IAM UI paths, runtime or release
acceptance.

The current service-enablement and resource-admission slice passed the complete 66-file/1,239-case
frontend suite plus three export-normalization cases, typecheck, lint,
architecture and 228 theme-contrast pairs. The production build generated 59
pages and 57 normalized segment paths; its 319 generated files match the Go
embed byte-for-byte, and the PaaS UI host passed Go test/vet. DEV browser checks
at 1440 × 1000 and 390 × 844 exercised explicit consent, independent enablement
and resource-access scenarios, reset and retry, first-use subroutes and product
navigation. Focused integration/provider cases additionally prove zero resource
reads before admission or for enablement-only identities, immediate first-use
projection during a held route transition, no late failure feedback after reset,
and no late polling refresh after resource admission closes. The follow-up
desktop dark and compact light checks verified the first-use and opened layouts,
explicit acknowledgement reset and the enablement-only/no-resource state.
Light/dark compact pages matched document/body/viewport width with
no page overflow or application console error. A Next DEV unused-preload warning
was observed during hot updates; it is not production-build evidence. This
accepts the documented isolated MOCK experience only; enrollment authority and
real IAM/managed-service acceptance remain with their owning contracts.

The strict LIVE-client and visible-entry slice adapts the fixed service-definition
and Account-activation wire without replacing that MOCK. The complete frontend
run passed 67 files and 1,278 cases plus three export-normalization cases,
typecheck, lint, architecture and 228 theme-contrast pairs. The production build
generated 59 pages and 57 normalized segment paths; all 319 generated files match
the Go embed, and the PaaS UI host passed Go test and vet. The four focused
navigation/activation suites passed 161 cases, including actual catalog-card
and LIVE Header clicks into the product first-use gate, lazy backend membership,
unimplemented destinations, local failure/retry and credential-scoped late reads.
Activation cases cover
exact capability denial, activation-read `403` resource probing, readable `404`
first use, unknown-result reconciliation with equal idempotency replay, strict
wire rejection, product-scoped data projection and direct LIVE enablement without
browser MOCK consent. Credential changes immediately remove prior activation
evidence and optional catalog-read failure does not hide authorized installations.
No real activation POST, real IAM login, SMTP delivery or
TOTP browser acceptance was performed by this follow-up.

Current compact IAM shell evidence is fixed at `a43fd4e1e`; the current access-analysis
delegation follow-up is fixed at `a383d3930`, and the current strict Role-delegation UX
plus synchronized embedded export are fixed at `824ce8ae8`. Fixed
chrome, page title, back navigation and the consolidated page-action trigger paint
without waiting for directory data.
Access analysis keeps its four known primary sections on one row above a 520 px content
container; at or below 520 px the same controls form a stable 2×2 grid and may wrap their
own labels, without turning an arbitrary tab set into a second mobile implementation.
At `390 × 844`, all four sections remain visible, the boundary-controlled identity table
fits its 304 px container without page overflow, and the browser warning/error log stays
empty. The current complete gate passed 63 frontend files/1,158 cases plus three export-normalization
cases, typecheck, lint, architecture, 228 theme contrast pairs, 47 generated pages, 45
normalized route files, 259 embedded files and PaaS UI Go test/vet. This is isolated MOCK
layout and interaction evidence. The same DEV pass rechecked the Role detail at desktop and
`390 × 844`; document/body/viewport widths stayed at 390 px, no horizontal overflow occurred,
and the browser warning/error log stayed empty. Delegated-authority semantics and exclusions remain owned
by FEAT-IAM-010.

The 2026-10-08 source/embed follow-up `3d34f04d5` projects implemented LIVE IAM
workspaces from repository capabilities instead of the preview workspace flag. AccessKey,
access analysis and security report routes are therefore visible when their strict LIVE
clients are bound; Role SSO, User SSO, cross-account previews and authorization-Profile
publishing remain absent from LIVE navigation. This changes only route discoverability:
the destination still owns authorization and exact failure closure, and Root names or
menu visibility never synthesize a capability. The same slice keeps the secure delegated
User workflow inside the existing content route: MOCK can review an explicit permission
boundary while LIVE renders a stable non-submittable state until IAM publishes a fixed
atomic contract. It does not introduce another shell, page loader or navigation path.

The tenant Policy > permission-capability catalog remains the read-only consumer of
published `AuthorizationProfile` declarations and never exposes internal onboarding,
including in the isolated preview. A distinct Platform management > product-permission
onboarding route reuses that same catalog for Product/IAM declaration, PEP-evidence and
release-gate review. It is present only in the isolated MOCK workspace, is absent from
LIVE navigation, fails closed on direct LIVE access, and cannot create, validate,
approve or publish a Profile. This preserves one catalog projection without presenting
an unimplemented backend lifecycle as a tenant capability. The rendered directory
result, selected product, internal onboarding step and return-focus target are owned by
the exact `AuthorizationProfileClient`, not merely by Account ID or preview mode. A
replacement authenticated client for the same Account therefore removes the previous
product detail and digest in the same render, retains only the stable catalog frame and
local loading feedback, and cannot recover the prior rows when the replacement is
forbidden. Search and page preferences remain local operator state rather than being
misclassified as server authorization data.

The 2026-10-11 follow-up is fixed at `25384bb08`. The strict Policy reader no longer
duplicates a finite product-resource-kind catalog in the frontend: it validates the
public uppercase identifier grammar, while the exact current AuthorizationProfile
directory remains the only authoring source for Action/resource compatibility. An
unfamiliar `ml@7` / `MODEL_JOB` fixture is therefore editable only when that declaration
is present and fails closed when it is absent. The platform-only onboarding preview now
ends with a read-only `ProductAuthorizationReleaseCatalog` handoff instead of a disabled
Publish button. It distinguishes the current page sample from the historical Profiles,
service-role permission ceilings and templates required by the signed platform release,
and exposes no browser assemble, sign or submit action. The complete gate passed 63
frontend files/1,163 cases plus three export-normalization cases, typecheck, lint,
architecture, 228 theme contrast pairs, 47 generated pages, 45 normalized route files,
259 embedded files and PaaS UI Go test/vet. The maintained 4317 preview returned HTTP
200 for the Profile, Policy and service-authorization routes. This is strict-client,
isolated-MOCK and build evidence, not real-browser, installation or signed-release
acceptance; exact IAM semantics remain owned by FEAT-IAM-010.

The public `Table.PrimaryAction` now owns the primary object entry throughout IAM
directories and relationship tables: User, Group, Policy, Role, security report,
Tenant, authorization Profile, policy/trust versions, policy usage and configuration,
service authorization/template/session, AccessKey and access-analysis Finding. It
preserves native button/link semantics, focus visibility and disabled behavior,
guarantees a 32 px minimum target, and leaves metadata and secondary relationships as
ordinary table content instead of making the full row clickable or restoring a generic
operation column. Rich owner selectors and compact principal tags retain their distinct
composition rather than being flattened into text links.

A real `320 × 720` DEV pass measured the migrated entries at 32 px or taller across
User policy/group relations, Group member/policy relations, Policy version/usage and
service summary, authorization Profiles, service authorization and AccessKey tables.
Every checked view kept document and viewport width equal and opened the selected
object directly in the existing content area with no Dialog. The broader 16-route IAM
audit found no page overflow, duplicate IDs, extra `h1`, unnamed actions or unlabelled
tables. The current onboarding slice additionally exercised both the platform route
and tenant catalog at desktop and `390 × 844`: the internal action appeared only on the
platform surface, the tenant surface retained zero such actions and no Dialog, and a
clean DEV session emitted no browser warning/error. The complete 63-file/1,129-case
frontend suite plus three normalization cases, type/lint/architecture/228-pair style
gates, 47-page export, 45 normalized paths, 259-file synchronized embed, and
repository-wide Go test/vet passed. This is shared shell and interaction evidence;
exact IAM semantics, LIVE authorization and remaining real-runtime/browser acceptance
stay with
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md).

The shared delayed-feedback regression matrix is fixed at `ba7e57a9a`. It now
exercises every loading-region branch used by Overview, Catalog, Quotas, Regions,
Applications, Resources, Installations, Operations, Messages, DevOps pipelines and
environments, Observability health and alerts, Log overview/search/topics/collection,
Audit and IAM overview/policy routes. Each destination must expose its stable named
region immediately, announce loading without placeholder DOM for the first 200 ms and
then mount placeholders only inside that region. The focused shell suite passes 82
cases; the complete frontend gate passes 62 files/1,082 cases, three normalization
cases, type/lint/architecture/228-pair style gates, 45-route export, 43 normalized
paths and 249-file embed equality. The synchronized Go UI host passes test and vet.
Repository-wide `go test -p 2 ./...` and `go vet -p 2 ./...` also pass against the
same synchronized assets. The maintained `127.0.0.1:4317` preview returned HTTP 200
for 25 canonical root, shared-service, service-subroute and IAM routes after the
asset sync, so the inspectable MOCK entry remains intact.
The same current DEV session used the compact product directory to enter all eight
published services at `390 × 844`: every route exposed its expected `h1`, document and
body client/scroll widths stayed at 390 px, no Dialog survived navigation and the
browser warning/error log remained empty. The viewport was reset after the audit.

| Gate | Evidence |
| --- | --- |
| IAM Account lifecycle shell and original-operation recovery | The LIVE Account directory, detail and create journeys retain their shared content frame, compact tables and independently read target capabilities. The Account-owned recovery block is visible outside directory-read gates in USER mode and reuses the public Card Header/Body/Footer. Before dispatch, only the non-sensitive original actor/operation/target/request/version summary is saved; unknown outcomes no longer retain or replay a credential-bearing command. A same-actor fresh Session may import the summary and consume the strict immutable completion contract at fixed IAM `23e389c735caad2ba52f4a955fa715562273c5d6`. Denial, absence and unavailable or mismatched results keep the original intent locked. Completion status is historical; Root recovery preserves DISABLED, and neither lookup nor acknowledgement supplies current Account facts or capabilities. Existing isolated MOCK tenants remain separately inspectable. Current UI gates are owned by the shared-navigation evidence above; exact authority and remaining real-IAM/signed-browser acceptance remain with [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM customer policy versions | LIVE detail retains lazy exact-version inspection and inline default/retirement review. Its CUSTOMER/TENANT version author offers JSON plus a catalog-driven visual path for one to 128 compatible exact Actions per statement, with paged choices and a selected-only filter; unrepresentable JSON remains untouched, and catalog denial is local to the visual path. Publication remains separate from default selection and authorization. The explicit MOCK editor and usage view remain separate. The current UX source passed real IAM browser publication → explicit default selection → old-version retirement in an isolated synthetic fixture; switching and retirement also cleared the obsolete publication notice. The compact follow-up removes the generic operation column from both LIVE and isolated MOCK version directories: the version identifier remains the semantic inspection entry, the default marker stays adjacent to it, and only a mutable non-default version receives the overflow menu for default selection and retirement/deletion. The shared row-action cell also owns the Role-session lifecycle/menu pairing, avoiding a second near-identical layout helper. Source/embed `2072b3639` passed 284 focused cases and the complete 57-file/933-case suite plus three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equivalence and full repository Go test/vet. At `390 × 844`, the version table exposed only Version and Created facts, kept its menu beside the non-default version, matched document/body to the viewport, and produced no Dialog or browser warning/error. This does not establish cross-session unknown-result recovery, authorization effect at a subsequent business request, installation or release acceptance. Exact semantics and evidence belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM customer policy creation | The LIVE content-area author reuses the JSON and catalog-driven visual editor, requires an explicit Action and exact instance target by default, supports compatible multi-Action statements, then separates review, creation and attachment. The strict response parser accepts only the current Account's matching CUSTOMER/TENANT Policy and default document; uncertain transport/protocol outcomes retain the original request across IAM navigation, with byte-equivalent retry and explicit acknowledgement. The four-method MOCK author remains isolated; the same editor has a separate zero-write preview route. The current UX source passed a real IAM browser visual creation with an exact product Action and resource in an isolated synthetic fixture; cross-login unknown-outcome recovery and real attachment to a principal remain unaccepted. Contract and UX evidence belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Compact user-permission methods | The isolated MOCK user-creation flow keeps its three fixed authorization methods in one visible three-column choice at widths up to 560px, while dynamic tab sets elsewhere retain the shared scrollable Tabs behavior. Labels may wrap inside their own column instead of clipping the final method behind horizontal scrolling. At a `360 × 800` real DEV viewport all three Chinese labels were visible, the tab list measured `292px` for both client and scroll width, the document and body remained exactly `360px`, and no Dialog or browser warning/error appeared. No user was submitted. Source and synchronized embed are fixed at `f7e5edf8f`; the focused 198-case workspace run and complete 58-file/1010-case frontend suite passed with three normalization cases, typecheck/lint/architecture/228-pair style gates, 45 generated pages, 43 normalized segment files, 249 embedded files and full repository Go test/vet. This is compact MOCK UX evidence, not acceptance of live user creation or backend authorization. |
| Compact policy editor modes | At a 360px viewport the four MOCK document modes now form two visible rows instead of clipping the final mode behind horizontal scrolling. The Product features mode was opened through its visible tab; the tab list and document both measured 360px without horizontal overflow. The existing statement picker and sticky footer did not overlap during top/mid/end scrolling. Desktop tabs and JSON draft ownership are unchanged. This is DEV visual evidence, not LIVE policy or IAM-process acceptance. |
| IAM policy diagnostic hierarchy | The isolated four-method MOCK policy author now separates security warnings, blocking errors, general warnings and optional suggestions instead of presenting every broad-permission pattern as one generic warning. Parse/contract errors retain first priority and block review; permission-management Actions, Action wildcards and unrestricted write or permission scope require explicit security review without claiming a final verdict about real resource exposure. Every group explains its effect and retains exact JSON-path focus. At `390 × 844`, the four diagnostic destinations form a visible 2 × 2 grid instead of hiding the final tab behind horizontal scroll; viewport, document and body were all 390px, with no Dialog or browser warning/error. The focused 74-case run and complete 54-file/884-case frontend suite passed with three normalization tests, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed equality and repository Go test/vet. Source and synchronized embed are pushed at `a8f6dbbb`; this is local authoring guidance, not IAM validation, PDP execution or product-PEP exposure evidence. Exact IAM boundary ownership remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM current-access diagnosis preview | The bookmarkable `access-diagnosis` route remains separate from zero-evaluation `policy-configuration` and accepts only six predefined synthetic requests. Source/embed `59bb57843` aligns its domain projection and semantic request/result/source components to fixed S4b source `ef4483e25`: the stable pre-action binding shows USER subject, Action, resource kind/id, INSTANCE mode, exact synthetic Profile revision/digest and context summary; the result carries `apiVersion`/`kind`, scope, request/correlation references, closed sorted reasons, matched source associations with immutable `PolicyVersionReference`, exact restriction references and `resourceExistence`/`businessOutcome = NOT_EVALUATED`. Synthetic digest/attachment/membership references are labelled as fixtures rather than receipts, integrity proof, Decision, permit or replay authority. Incomplete evidence remains `UNAVAILABLE`. LIVE keeps `LIVE · NOT_CONNECTED` and now explains the required product-resource entry and product-control-plane/same-boundary-BFF credential handoff; it exposes no arbitrary-principal form, mounts no evaluator, calls no internal `/v1/authorize:diagnose` route and adds no repository wire. Three projection cases, the current 198-case workspace suite and the complete 60-file/1026-case frontend suite passed with three normalization cases, type/lint/architecture/228-pair style gates, 45 static pages, 43 normalized paths, 249 embedded files and full repository Go test/vet. Desktop and `390 × 844` DEV verified focus, compact restrictions, long-reference wrapping and an exact 354px table/viewport with no document overflow, Dialog or warning/error. This is isolated UX evidence only; real diagnosis remains product-service mediated through the single IAM PDP and requires separate LIVE acceptance. |
| IAM trusted-context authoring | The shared LIVE/isolated-MOCK visual policy author derives condition choices from the exact intersection of the selected Actions' Profile capabilities instead of a hard-coded condition list. It accepts the fixed PaaS revision-5 declarations for `request.source-ip` (`CALLING_SERVICE_NETWORK`, `IP`), `request.tag/environment` on `paas.application.create` (`CALLING_SERVICE_REQUEST_TAG`, `STRING`) and `resource.tag/environment` on `paas.application.read` (`CALLING_SERVICE_RESOURCE_TAG`, `STRING`). CIDR, operator, unique-value and cardinality checks fail closed; tag values are limited to 1–128 UTF-8 bytes, reject leading/trailing Unicode whitespace and control characters, and arbitrary tag keys never appear. One compact trusted-context region separates the producers: source IP comes from the calling service's trusted network boundary, request tags come from its business request, and resource tags come from the target resource's persisted state. Browser input and forwarded headers prove none of those facts and the author submits only policy syntax, never an internal authorization request or trusted fact. The resource-tag copy additionally states that a missing tag does not match, each real target must be checked again, and collection access does not imply access to every instance; the author therefore requires the selected Action's exact instance resource and never presents tag mutation as policy authoring. Review shows the exact key/operator/values. Resource-tag update/delete/CAS, arbitrary caller attributes and raw decision/debug surfaces remain unavailable. The revision-5 resource-tag candidate is isolated to MOCK until its IAM storage/authority gates are green; LIVE continues to expose only declarations returned by the strict Profile endpoint. IAM sources `e9b4989871e45a0fcd39a82327da4b124ee08ee5` and `355b12c4b67f3f88f464b055241eabf414e151b0` own the candidate semantics and fixture correction. The initial source and synchronized embed are pushed at `ccdb94c9`; wording-alignment source/embed are pushed at `d42b3b06`. The four-method preview now scopes its request-tag omission to that isolated experience and directs catalog behavior to the selected Profile instead of claiming a platform-wide limitation. The 57-file/920-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 42-page export, 233-file embed equality and repository Go test/vet passed. The wording follow-up independently passed the 174-case access-workspace suite, typecheck/lint, export/embed equality and UI host Go test/vet. Desktop and `430 × 900` DEV flows selected the exact Action, displayed the resource-fact boundary and completed review without a Dialog or horizontal overflow; a fresh `430 × 900` check of the aligned four-method copy kept viewport, document and body width at 430px with no Dialog. Exact backend semantics and LIVE acceptance remain owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM policy catalog provenance | The shared LIVE/isolated-MOCK visual author now keeps the exact authorization-profile directory used for the current edit and shows only the product and revision that supply selected Actions. The final review labels these declarations as pending IAM validation and explains that the server revalidates its own directory, freezes the exact Action set and does not retroactively expand published versions when a Profile later grows. Product Profiles remain read-only authoring metadata: the browser cannot select or submit a Profile, digest, compilation, trusted request/resource facts or resolved Action expansion, and create/publish commands remain the authored document plus their existing concurrency/idempotency fields. After publication, the policy-version detail treats only the returned `PolicyVersion.compilation` as authoritative: a dedicated read-only provenance region shows the compilation contract and each exact product, revision and content digest, while the statement view shows the returned actions once and original JSON preserves the authored syntax. Versions predating that contract show an explicit legacy state and are never reconstructed from the current catalog. The copy states that provenance is neither current catalog state nor an allow decision for the signed-in identity. The author exposes request- or resource-tag conditions only when the exact returned Profile declares the corresponding key, source and value type; it never infers a generic tag namespace. The 57-file/920-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 42-route static export, 233-file synchronized embed, and repository Go test/vet passed; focused behavior coverage verifies both fixed provenance and strict condition parsing. Desktop and compact DEV flows verified the authoring provenance block in edit and review without replacing the declaration content or introducing a Dialog. Exact publication semantics remain owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM selected-Action declaration inspection | The shared LIVE/isolated-MOCK visual author now reuses the catalog's `AuthorizationActionTable` in both editing and final review. A default-collapsed content-area disclosure explains each selected Action's declared scope, resource and target shape, admitted subject and USER credential carriers, and trusted condition sources without opening a Dialog. It mounts only after an explicit request, renders at most the current ten-row page, and uses the shared `Table.Footer`; the author therefore does not mount all 128 possible selections or move stable actions while loading. The copy states that this current catalog declaration is neither the signed-in user's authorization result nor a policy compilation result, and no Profile, digest, compilation, trusted context or expanded Action set enters create/publish commands. This separation matches the capability-reference boundary documented by the [AWS Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) and [Azure role definitions](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions), rather than copying either console's visual design. Resource-tag conditions appear only on Actions whose exact Profile declares a trusted resource-tag source; tag mutation remains outside policy authoring. Source and synchronized embed are pushed at `d141f6e2`; the focused 97-case IAM run and complete 57-file/920-case frontend suite passed with three normalization tests, type/lint/architecture/228-pair style gates, 42-route static export, 233-file embed equality and repository Go test/vet. Desktop edit/review and compact review verified the lazy disclosure, stacked table and no Dialog. Exact catalog and publication ownership remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Visual policy review | The shared LIVE/isolated-MOCK policy author presents one current statement's effect, exact Actions, resource selectors and conditions before optional full JSON; multiple statements switch through a labelled selector rather than mounting the full declaration. LIVE visual version publishing reuses that summary and keeps current/proposed JSON comparison collapsible. Free-form JSON still displays the full source/comparison because a partial summary could omit unknown fields. A `390px` real IAM catalog detail had no document overflow or warning/error; visual creation review and JSON version comparison completed in the isolated real browser fixture. Broader release acceptance remains open in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Cross-service compact data tables | The shared native `Table` now offers a two-column labelled mobile grid in addition to the existing single-column stack and desktop table. Application resources, database instances and DevOps pipeline runs use one full-width identity row, paired facts and full-width long endpoint/timestamp fields; IAM table layout is unchanged. DEV inspection at `390px` showed all three records without horizontal dragging, and DevOps at `320px` measured table/document widths of 284/320px with no page overflow. At `1280px`, DevOps retained all six desktop columns. The focused shell suite passed 32 cases, the full 44-file run passed 780/784 with four unrelated policy-author interaction cases hitting their existing five-second limits, and an isolated rerun of that entire 154-case file passed with a fifteen-second limit. Type/lint/architecture/228-pair style checks, 41-page export, 228-file embed equality and all Go test/vet passed. This is DEV visual evidence, not real-IAM or installed-release acceptance. |
| Product directory visibility boundaries | The PostgreSQL instance directory labels its count as records currently loaded rather than an Account-wide total. The product-specification directory now applies the same truthful boundary at the first product PEP surface: isolated MOCK fixtures are explicitly not IAM-filtered; non-preview copy requires trusted server-side candidate filtering and never exposes denied rows or their count. A successful empty directory is distinct from service unavailability and does not leak hidden product names or denial reasons. Neither surface invents a tenant-facing batch-grant action, pagination, result coverage or an `/authorize:batch` integration. Focused renderer coverage locks MOCK/LIVE copy, empty-success semantics and absence of the misleading action. The complete 55-file/893-case frontend run, three normalization cases, type/lint/architecture/228-pair styles, 41-page export, 228-file embedded equality and repository Go test/vet passed. Desktop and `390 × 844` DEV inspection showed the notices before their data regions, document/body/viewport width 390px, no dialog and no browser warning/error. Source and synchronized embed are fixed at `28552769`; this is product-side UX and MOCK evidence only, pending a fixed IAM contract and product PEP integration. |
| IAM policy default-detail read | The LIVE policy directory opens an exact TENANT policy in the content area and reads only its current default immutable version on demand. Stable heading and metadata render first; only the document region loads or reports a local denial. Platform policy metadata never triggers a tenant detail request, and v2 authored Action families stay visually distinct from their frozen exact expansion. The explicit MOCK policy authoring/version/usage experience remains separate. Source and synchronized embed were pushed at `2c3dc421`; this earlier read-only gate is subsumed by the current policy-version row above. IAM contract and exclusions belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Development verification host | Node 23.11.1 (outside the package engine range, not a supported release-runtime claim); source `46b72b04` passed type, lint, architecture and 228 light/mixed/dark contrast checks. Vitest passed 896/896 cases across 55 files with the original five-second per-case limit, followed by three static-normalization cases. The production build exported 41 pages and matched all 228 synchronized embedded assets; focused Go UI host test/vet passed. Full jsdom interaction files run serially because two large suites previously contended for CPU and produced false five-second timeouts; this changes test scheduling, not product behavior or timeout thresholds. Installed-release gates remain separate. Account-rule, activity-observation, authenticator-replacement, user-SSO, Passkey and session-expiry previews remain isolated MOCK, with exact IAM scope and exclusions in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM group loading and relationship refresh | The shared collection surface now owns explicit loading and unavailable data regions. The LIVE Group directory keeps its heading, search and create command mounted through initial loading, failure and retry; it neither replaces the page with a coarse skeleton nor flashes an empty directory before a fast result. A direct Group detail keeps a stable heading and back path while only remote facts load or fail. Request generations reject late directory results. After a relationship change, the detail still retains its last verified member rows during authoritative refresh, disables relation commands, closes stale detail after a failed group read, and localizes a failed member read with retry. Focused tests cover delayed directory/detail, failure→retry and relation transitions. The current 50-file/839-case frontend run, three normalization checks, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed and repository Go test/vet passed. A `390 × 844` DEV directory had exact viewport/document/body width and no browser warning/error. Source and synchronized embed are pushed at `255b9bf7`; exact IAM behavior and remaining real-process browser acceptance belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM user-detail loading | A LIVE User selection now replaces the directory with a stable detail frame built only from its already verified directory identity. The exact `UserAccess` read owns a localized data skeleton; write actions remain absent until exact capabilities arrive. Failure retains the read-only identity context and retries in place without reloading the IAM scene or falling back to MOCK. Focused delayed and failure→retry tests passed within the 50-file/840-case frontend suite; type/lint/architecture/228-pair style gates, three normalization cases, 41-page export, synchronized embed and repository Go test/vet also passed. A `390 × 844` DEV MOCK detail had no document overflow or browser warning/error; it verifies the shared responsive surface, not a LIVE network failure. Source and embed are pushed at `74dfa01b`; exact semantics and remaining real-IAM browser acceptance belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM group relationship content flow | MOCK and LIVE Group member/direct-policy add and remove reuse the shared content-area form instead of a wide dialog. The isolated MOCK member selector now accepts at most 30 loaded regular Users, reviews the exact set and applies one browser-memory workspace change; its visible boundary calls this a future batch-command concept and states that the current LIVE contract still changes one relationship at a time. A failed MOCK command retains the complete selection and changes no member, while cancel creates no write. Direct-policy selection and every LIVE member/policy change remain one item; no LIVE adapter, endpoint or Action was added, and the existing requestId, unknown-result, retry/readback and authoritative-refresh semantics are unchanged. The copy requires any future batch contract to accept or reject the whole set and forbids split retry after an unknown result or version conflict. Destructive deletion remains a focused confirmation. Desktop and `390 × 844` DEV checks found no Dialog, page overflow or browser warning/error. Source and synchronized embed are fixed at `01aeff499`; the focused three-case regression and complete 63-file/1,158-case frontend suite plus three normalization cases, type/lint/architecture/228-pair style gates, 47-page export, 45 normalized paths, 259-file embed equality and PaaS UI Go test/vet passed. Exact semantics and remaining real-IAM browser acceptance are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM User batch-association content flow | The capability-gated User directory keeps its stable title while Add to groups and Attach policies replace the directory body with one shared select → review → submit workflow instead of a wide dialog. Targets remain explicit, associations are additive, and the existing 30-target atomic MOCK command is unchanged. Cancel preserves selection and restores the stable More actions trigger; confirmed completion waits for the authoritative directory refresh before clearing selection and restoring Create user focus. Enable/disable/delete remain focused confirmation dialogs. Source and synchronized embed are pushed at `d8232a1a8`; the complete 58-file/974-case frontend suite plus three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed. Desktop and `390 × 844` DEV checks found no association dialog or horizontal overflow, and a clean tab produced no browser warning/error. The current `7c76e6a72` candidate was rechecked on 2026-10-20 with a real browser-side MOCK mutation: one ordinary User was selected from the compact directory, Attach policies opened through the shared page-action menu, `MatrixReadOnlyAccess` was selected, reviewed and committed, and the directory returned with the direct-policy count advanced from one to two plus an explicit completion notice. The viewport, document and body remained exactly 390px wide, one visible `H1` remained, no Dialog mounted and browser warning/error logs stayed empty. This is isolated-MOCK UX evidence only: it adds no LIVE repository, wire contract or authorization claim. Exact semantics and exclusions are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM metadata editing consistency | The isolated MOCK User display-name, Group name/description and custom-Policy description editors now reuse one content-area form instead of separate dialogs. Entering the workflow keeps the stable page title/back path and removes competing page actions; closing it restores focus to the originating desktop action or the compact shared page-action trigger. Destructive delete and high-risk batch confirmations remain focused dialogs. Source and synchronized embed are pushed at `67ed0429a`; the complete 58-file/956-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed. At `390 × 844`, all three workflows rendered with zero Dialog, viewport/document/body widths at 390px and no browser warning/error. This is shared isolated-MOCK UX evidence and introduces no LIVE write wire; exact IAM exclusions are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM non-destructive entry workflows | The existing LIVE Group metadata editor now uses the same content-area form while preserving its fixed request/revision/conflict/readback contract; Group deletion remains a focused confirmation. The four isolated-MOCK custom-Policy creation methods are a navigational content-area entry rather than a modal: the chooser owns the stable page heading, returns focus to the desktop create command or compact page-action trigger, and projects the selected method directly into the existing unified draft workspace without briefly remounting the directory. Source and synchronized embed are pushed at `0a317163a`; the complete 58-file/957-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed. At `390 × 844`, all four choices rendered with zero Dialog, returning focused the compact page-action trigger, the JSON choice immediately opened `/console/access/create-policy/?method=json`, viewport/document/body widths stayed at 390px and browser warning/error logs were empty. This introduces no new LIVE Group or Policy wire; exact IAM boundaries belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM account content workflows | Platform tenant creation and isolated-MOCK User security management now replace their large navigational dialogs with the same content-area workflow. Tenant creation preserves the existing request payload, initial-password clearing, busy state and in-place error focus; closing restores the desktop create command or compact page-action trigger. Returning from User security management keeps the Security tab selected and restores focus to its Manage action; destructive User deletion remains a focused confirmation dialog. Source and synchronized embed are pushed at `4296e6f20`; the complete 58-file/959-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed. At `390 × 844`, both workflows rendered with zero Dialog and no document overflow; the User return restored the exact Manage button, and browser warning/error logs were empty. This adds no new IAM wire and keeps User security management explicitly MOCK; exact exclusions belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM deferred collaboration boundaries | Replacement-first source/embed `f5eee566b` removes the superseded browser-only enterprise directory instead of hiding it: `EnterpriseAccount`／`EnterpriseMember`, three enterprise write commands, preview fixtures, `wecom.*` User injection, connection/import/delete UI and their success tests no longer exist. The renamed Cross-account collaboration destination now reuses the existing IAM-EXT-06/09 trust-path and IAM-EXT-08 organization-governance projections as two read-only tabs. It creates no invitation, external trust, organization node, guardrail, resource share, anonymous-access switch, request ID or success state; WeCom stays absent until IAM-EXT-04 gains an approved environment and fixed contract. Focused 268-case behavior tests and the complete 63-file/1110-case frontend suite passed with three normalization cases, type/lint/architecture/228-pair style gates, 46-route export, 44 normalized segment files, 254-file embedded equivalence and repository Go test/vet. Desktop and `390 × 844` DEV showed no page-owned input, Dialog, write command, horizontal overflow or browser warning/error. Exact boundaries are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Theme and static-export boundary | 228 semantic contrast pairs passed across light, mixed and dark workspace/shell surfaces. Production preview was disabled; all 228 embedded files matched the normalized immutable export. |
| UI host and architecture | `go test ./...` and `go vet ./...` passed against the regenerated embedded console. |
| Static query boundary | Supported client detail/creation queries retained identical HTML and CSP; ambiguous, malformed and authority-bearing selectors were rejected. |
| Destination/frame boundary | Tests compare route-known metadata with loaded scenes for all seven directory services without constructing an empty business result or mutation workspace. Opening the static product directory performs no provider read and does not rerender the business-content boundary. An accepted destination requests only its missing declared slices; overlapping reads are coalesced per resource and cached only for the current credential. Applications, Logs, DevOps and Observability project immediately from ExperienceSnapshot with zero managed-service calls. Catalog reads only offerings, Regions only regions, Quotas offerings plus entitlements, and PostgreSQL installations all four required slices. A catalog read therefore remains usable even when an unrequested installation collection would be forbidden. Suspended IAM-to-Logs and IAM-to-PostgreSQL transitions expose the target frame immediately, hide the outgoing IAM page and never wait for unrelated collections. A navigation-order regression proves launchers and compact navigation receive their accepted callback only after the destination section is in the DOM. |
| Cross-service navigation focus | The shared navigation boundary announces an accepted destination through the stable page `H1` during the pending frame and focuses the same heading again after the Next route commit. This prevents product-launcher, sidebar and browser-history navigation from dropping focus onto the document after the destination is already visible; it does not remount the page, refetch unrelated data or replace feature-owned workflow focus. Regression holds the route bundle for Region, Application hosting, PostgreSQL, Logs, DevOps and Observability in turn: outgoing Resource content is either disconnected immediately or retained only as hidden/inert draft state while target data resolves; the destination title and service frame are visible at once; Header/navigation/H1 nodes remain stable; preview-owned targets perform zero managed-service reads; Region and PostgreSQL use only their declared read set. The test-only gate at `19f8c2ec` separately alternates IAM Group and Role navigation 200 times while both destinations are suspended, proves the latest click remains authoritative, then releases the stale request and proves navigation is still interactive with no residual pending marker. Current source/embed `46b72b04` passed the 55-file/896-case frontend suite, three normalization cases, type/lint/architecture and 228-pair style gates. Browser evidence is owned once by the Real DEV browser row below. This is shared DEV navigation evidence, not installed-release or real-IAM acceptance. |
| Loading/render isolation | The stable shell, destination `H1` and route-specific content region now render synchronously for every service and IAM. The shared loading adapter no longer substitutes a generic whole-page skeleton for Overview, Catalog, Quotas, Regions, delivery environments, Log search or IAM bundle suspension: known card and table boundaries mount immediately, their accessible loading status is announced at once, and only provider-owned rows/cards paint after the existing 200ms threshold. Fast results therefore cancel before placeholder DOM exists, while sustained waits remain local to the destination data region. The new card-grid skeleton is a shared regional primitive rather than another page layer. Skeleton shimmer now animates a paint-contained transform instead of `background-position`; reduced-motion remains static. Control-plane resource readiness is still independent from array contents, request generations reject old-credential results, and page-owned refresh does not propagate to unrelated services. Parameterized coverage locks seven representative destination structures plus delay/cancellation behavior; existing suspended-shell cases continue to prove stable Header/navigation nodes, immediate cached projections and page-scoped reads. Source and synchronized embed `6857313d7` passed the complete 58-file/967-case frontend suite plus three normalization cases, typecheck/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet. A `390 × 844` DEV path from Catalog → IAM → Logs → Log search showed the destination frame immediately, retained the thin Header progress boundary during commit, matched document/body width to the viewport and produced no browser warning/error. The cloud-overview follow-up at `d4d36fecf` closes the remaining cross-service mismatch: preview `/console/` no longer inherits the managed-database Overview placeholder or flashes “最近服务实例”. Its destination identity renders immediately, while metric, common-product, recent-resource, attention and readiness placeholders remain delayed and structurally aligned with the final dashboard. Tests hold both region data and the route commit to prove outgoing content is hidden, only the declared Region slice is read, and the correct cloud identity stays stable throughout. The complete 58-file/972-case frontend suite, three normalization cases, typecheck/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed. Desktop and `390 × 844` DEV rendered “控制台总览 / 欢迎使用 Matrix Cloud” with no Dialog, horizontal overflow or browser warning/error. Exact IAM semantics and browser-evidence limits belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Managed-service activation response loss | Source and synchronized embed `5fc00122c` replace the LIVE gate's ambiguous failed/unavailable handling with one explicit original-request UNKNOWN state. A lost POST response freezes its credential owner, Account/service, service-definition commitment, body and idempotency key; the automatic reconciliation and the visible “检查原请求结果” action issue exact GETs only. A temporary/forbidden read or mismatched commitment keeps the workspace closed and cannot become the ordinary pre-command `unobservable` resource probe. Exact GET `404` still does not claim failure; it exposes only a user-invoked same-key/same-body replay, while a matching `200` is the sole admission fact. Credential/repository replacement and late responses cannot affect the new owner. The complete frontend gate passed 80 files/2,112 cases; the focused activation/gate/shared-shell run passed 150 cases, followed by typecheck, lint, architecture, 234 contrast pairs, 59 static pages, 57 normalized paths, 322 byte-identical embedded files and PaaS Go test/vet. A DEV path through IAM → PostgreSQL → Application hosting → Logs showed each destination frame and title without browser warning/error. This is client and isolated-MOCK evidence, not real activation acceptance; IAM source `e00f17726f` owns the dedicated PostgreSQL 18 response-loss authority-process gate and must still adopt this fixed UI SHA and report its successful terminal run. |
| Audit-filter render isolation | Audit query drafts now live inside the filter panel instead of the page root. Typing actor, RoleSession and source lineage therefore rerenders only that local form; the existing result table, date formatting, loading state and page chrome update only when a valid query is submitted. Closing the panel discards unsubmitted edits and reopening begins from the last applied filter set, while validation remains local and successful submit still restores focus to the stable filter trigger. A fresh DEV audit session showed the operator-ID edit as the only accessibility-tree change, kept the result table mounted and emitted no browser warning/error. The complete 62-file/1056-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 45-route export, 249-file embed equality and repository Go test/vet passed. This changes render ownership only; the Audit wire, authority scope, cursor and validation semantics remain unchanged. |
| Contextual-workspace render boundary | The shared shell keeps the empty workspace frame available for stable geometry and accessibility relationships, but does not mount quota, installation or platform-status bodies until their named page action is first accepted. Hidden forms therefore do not subscribe to the control-plane context or participate in initial page/navigation commits. Collapsing an activated workspace keeps its local draft mounted and inert so reopening does not discard operator input; a different current workspace key cannot render the previous body. The behavior case proves zero initial forms, first-open mounting and draft retention after collapse/reopen. Source/embed `1509b0f0` passed the 55-file/896-case frontend run, three normalization checks, type/lint/architecture/228-pair style gates, 41-page export, 228-file embedded equality and focused Go UI host test/vet. A `1280px` DEV installation check measured zero closed-state forms before first use, retained the edited display-name draft after collapse/reopen, kept body width equal to the viewport and produced no browser warning/error. This is a shared rendering/performance boundary; it does not change product commands or IAM authority. |
| Responsive data hierarchy | The public native `Table` keeps horizontal scrolling as its default for dense comparison and selection surfaces and exposes an explicit stacked mobile layout for relationship, detail and compact workspace directories. The opt-in stack activates at a `560px` table-container boundary, retains table/header semantics in the accessibility tree and supplies each visible value with its column label. The tenant directory now uses that native contract: desktop retains Tenant/stable ID, root login, alias and lifecycle status columns; small screens render those four facts as labelled rows without clipping or inventing an operation column, while the tenant name remains the content-area detail entry. Component coverage proves the contract. Real DEV browser checks rendered the Role directory at `360px`, the IAM permission-capability directory at `539px` and the tenant directory at `390px` in both light and mixed themes without document overflow, dialog or warning/error. User, Group, Policy and Role detail relationships use the same opt-in contract. |
| Compact tab discoverability | The shared single-row `Tabs` keeps its existing semantic tablist, keyboard `Home`/`End` and horizontal-scroll behavior, but now renders a thin theme-aware scrollbar only when content overflows. This exposes additional destinations without adding React state, observers or parent rerenders. A `390 × 844` DEV User detail measured `306px` client width against `470px` scroll width, showed the overflow cue at the initial tab, and still reached the final Access keys tab by keyboard without document overflow. The 52-file/855-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 41-page export, synchronized embedded assets and repository Go test/vet passed. Source and embed are pushed at `7cda7000`; this is shared responsive UX evidence, not LIVE IAM integration acceptance. |
| IAM policy directories on compact canvases | The MOCK selection directory and LIVE metadata directory explicitly opt into the existing stacked `Table` contract at `560px` table width; the generic dense-table default remains scroll. The MOCK row keeps selection beside the name and omits only empty product/category values on compact layouts. Local CSS removes the directory's 900px/820px desktop minimum width inside the table container, so description and metadata wrap within the available width. A `390px` DEV check measured the MOCK table at 354px and document/body at 390px; at `1280px`, the original six-column table remained intact. Exact policy UX evidence and LIVE browser limitation belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). Source and embed are pushed at `f6312fef`. |
| IAM compact-route and policy-summary audit | The 13 main IAM destinations were navigated through the compact product menu at both `390px` and `320px`; each showed its destination heading with document/body width equal to the viewport and no browser warning/error. At `320px`, the MOCK custom-policy detail exposed a separate information-density defect: a fixed badge/description flex row reduced long description text to a narrow column. The policy-overview container now uses inline flow below `380px`, keeping the badge beside the start of the description while later lines use the full content width; the measured description width is about 221px, with no page overflow. At `1280px`, the original flex layout is unchanged. The 156-case workspace suite, 228-pair style check, 41-page static export and 228-file embed comparison passed. This is DEV MOCK visual evidence, not a real-IAM or installed-release acceptance. |
| Compact table page selection | The shared native `Table` keeps current-page selection visible when a directory opts into the stacked `560px` layout. Only a header with a selection checkbox becomes a labelled compact control; other column headers retain accessible semantics without visual duplication, and tables without selection do not gain an empty bar. In `390px` DEV MOCK, the User and Policy directory controls selected 4/4 and 9/9 current-page rows respectively without document overflow or console warning/error. At `1280px`, the Policy table remained six columns with the compact label hidden. Shared keyboard and IAM directory tests passed within the 44-file/753-case frontend run; static export matched 228 embedded files and Go test/vet passed. Source/embed are pushed at `bdaa9835`; this does not claim LIVE bulk-action or backend browser acceptance. |
| Inline workflow focus | The live User permission-boundary editor focuses its newly mounted selector, restores that focus when returning from review, and returns focus to the stable Modify boundary trigger after cancellation or confirmed closure. A keyboard behavior test enters and cancels the workflow with `Enter` and proves that cancellation sends no mutation. Real-browser keyboard acceptance against the fixed IAM backend remains separate evidence. |
| Security workflow focus | Stage transitions in the MOCK authenticator binding/replacement wizard, account MFA-rule editor and login challenge focus the newly visible heading or rule input; cancellation returns to the triggering control or a stable section heading if that control became disabled. The stage key prevents ordinary code-input rerenders from taking focus. Component regression tests and mixed/light DEV browser keyboard checks passed; the `390px` checks had no document overflow. Source and embed are pushed at `8c3eff62`; this is isolated-preview UX evidence, not LIVE IAM browser acceptance. |
| IAM user relationship workflow | The MOCK User detail now manages direct policy associations and group membership through one content-area workflow instead of separate large dialogs. Selection, explicit added/removed/retained review, failure retention, retry and completion share the existing wizard grammar; direct grants, inherited group grants and the permission boundary remain visibly distinct. The 126-case IAM workspace suite and 605-case full frontend suite passed. A `539px` DEV review check reported no dialog, `clientWidth === scrollWidth === 539` for document/body and focus on the review heading. Source and synchronized embedded UI are pushed at `0ea49e06987453e5a09b3a5f0cba47cf51b24e31`; the workflow remains explicitly MOCK and introduces no LIVE API. |
| IAM user grant provenance | The isolated MOCK User permission page summarizes direct associations, unique inherited policies, policies whose current default document contains an explicit `Deny`, and permission-boundary configuration before the relationship table. Each policy row labels its default-version effect while retaining direct and inherited origins together. The explanation explicitly stops short of an effective-access verdict: request facts, applicability, explicit denies and the boundary still require evaluation. A focused behavior case locks those distinctions; the current 50-file/834-case frontend run, three normalization tests, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed and repository Go test/vet passed. At `390 × 844`, document/body stayed within the viewport and a clean reload resolved the new locale messages without fallback keys or new warning/error. Source and synchronized embed are pushed at `29b93aac`; no LIVE PolicyVersion document or new backend contract is inferred. Exact IAM boundary ownership is in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM role authorization hierarchy | The isolated MOCK Role detail now puts trust admission, permission-policy count, current-default documents containing explicit `Deny`, and permission-boundary state in one shared authorization overview before its tabs. The policy table labels each current default document as allow-only or containing an explicit deny. The explanation keeps trust, grants and the maximum-permission boundary distinct and refuses to present the summary as a request-level verdict. The component owns its responsive container instead of depending on the overview-page wrapper, so its four facts become a stable 2 × 2 grid at `390 × 844`; document/body matched the viewport and browser warning/error logs were empty. The current 50-file/836-case frontend run, three normalization tests, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed and repository Go test/vet passed. Source and synchronized embed are pushed at `5a1f3013`; this remains a MOCK projection and does not invent LIVE Role-effect or target-User grant-source APIs. Exact boundary ownership is in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM role directory hierarchy | The isolated MOCK Role directory now exposes the facts needed for first-pass administration without an operation column or repeated detail navigation. Each row groups exact trust subject/principal, attached-policy count and permission-boundary state, maximum new-session duration and console-entry state, then creation time. These remain configuration facts rather than an effective-access, assumability or runtime-authorization verdict. At `390 × 844` the existing stacked-table contract keeps every group labelled with viewport/document/body all at 390px; a fresh browser session emitted no warning/error. Source and synchronized embed are pushed at `68f059c45`; the complete 58-file/955-case frontend run, three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed. No Role update/status/delete, trust, attachment or boundary LIVE wire is inferred; exact ownership remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM group authorization hierarchy | The isolated MOCK Group detail now puts member inheritance, direct policy count, current-default documents containing explicit `Deny`, and the absence of a group permission boundary in the same authorization-overview grammar used by User and Role. Its policy table labels each current default document's effect. The overview and effect column render only when the caller marks current-document coverage complete; the LIVE Group adapter supplies no such projection and performs no policy-detail fan-out or denial-to-empty fallback. Focused behavior cases lock both sides. Desktop and `390 × 844` DEV checks kept the hierarchy readable, turned the four facts into a 2 × 2 grid and stacked policy fields without horizontal overflow. The current 50-file/837-case frontend run, three normalization tests, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed and repository Go test/vet passed. Source and synchronized embed are pushed at `5476b3ad`; the exact LIVE-contract boundary remains owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM policy security-review projection | One pure local projection now supplies the policy author's four-level diagnostics, the Account overview review list, policy detail, policy-to-identity association, Role creation and User group/direct-policy association. Read and mutation surfaces show the same policy names and individual security findings, while the author no longer repeats a second binary high-privilege alert. The overview labels these as policies requiring review instead of implying an effective-access verdict. Every surface states that explicit denies, boundaries, grant sources and the actual request context still require evaluation; the projection is not IAM publication validation, PDP execution or product-PEP evidence. Source and synchronized embed are pushed at `058ca1d3`. The focused 243-case run and complete 55-file/885-case frontend run passed with three normalization tests, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed equivalence and repository Go test/vet. DEV browser inspection covered the JSON author, a system-policy detail and its inline association workflow. At `390 × 844`, detail and association document/body widths equalled the 390px viewport with no Dialog, overflow or warning/error; the findings render as a scan-friendly nested list. This remains isolated MOCK guidance and introduces no LIVE validation code or backend risk contract; exact IAM ownership is in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM permission-capability directory | The policy workspace now lazily mounts a shared read-only capability directory after explicit tab selection, leaving initial IAM scene and policy loading unchanged. The LIVE adapter strictly consumes the fixed CAT-06 response and localizes 403, route mismatch, transport and protocol failures without MOCK fallback; the DEV repository supplies a visibly marked same-shape preview. Product actions open inline, not in a dialog, and entering/returning restores both focus and useful scroll context. The explicit preview now continues from one exact product declaration into a three-stage product engineering → IAM validation → trusted release review, while final publishing remains disabled because no draft, approval, publish API or Action exists. The entry is absent from LIVE, performs no repository write and does not model tenant registration or catalog visibility as a grant. The initial full 42-file/658-case frontend run, three normalization checks, type/lint/architecture/228-pair style gates, 40-page export, 222-file embed equivalence and Go test/vet passed. `539px` and `360 × 800` DEV checks produced no page overflow, dialog or console warning/error. Initial source and synchronized embed are pushed at `5114dda3`. The follow-up at `8fef3f20` makes the policy workspace's current semantic section own its page commands: tenant policy selection and “create custom policy” appear only on the policy tab, while the capability directory, product declaration and internal onboarding review render no unrelated tenant mutation action. Returning to the policy tab restores both commands in their stable heading position. The current 53-file/883-case frontend run, three normalization tests, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed equivalence and repository Go test/vet passed. At `390 × 844`, the capability directory had viewport/document/body all at 390px, zero policy-create action, no Dialog and no warning/error. The onboarding follow-up at `b79e4b1c` stops the internal checklist from visually implying a successful validation: every IAM review item is explicitly pending, and the final stage separates MOCK declaration input, unexecuted contract validation, unverified product-PEP evidence and unavailable trusted-registry publication into four independent gates. Source/embed `fcd31da82` replaces the former tenant-to-internal two-card diagram with the actual ownership flow: product engineering defines capabilities and enforces the PEP, IAM validates and publishes an immutable trusted declaration, and tenant administrators only consume that directory to author and assign policies. The three owners render horizontally on desktop and as one directed column at `390 × 844`; the complete 58-file/969-case frontend suite, three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet passed, with no Dialog, horizontal overflow or browser warning/error. Full contract and acceptance ownership remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM capability catalog display paging | The shared LIVE/MOCK product directory displays only the current 10-row local page from the complete bounded snapshot, while product search resets to page 1 and detail return retains its prior page/focus. The Action pager remains independent and the footer explicitly avoids claiming backend paging. Its toolbar now keeps one persistent search and discloses exact authority-scope, admitted-subject and USER-credential filters only on request; active conditions remain visible as removable chips. One domain projection owns the sealed legacy credential ceiling for catalog search/filtering, declaration rows and AccessKey carrier inspection, so an omitted method set remains login-session-only and a non-USER Action has no USER credential. Filtering resets only the Action page and changes neither the declaration nor digest. Source and synchronized embed are pushed at `e79cb85d1`; the complete 57-file/931-case frontend suite and three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embedded equivalence and repository Go test/vet passed. Desktop and `390 × 844` DEV checks selected the AccessKey carrier, returned only the five exact USER-admitted declarations, kept document/body at the 390px viewport, and showed no Dialog, overflow or browser warning/error. Follow-up source/embed `4d7ea249c` gives the platform workspace the same continuous card hierarchy as the User directory: section identity and boundary, the shared toolbar, rows and the shared footer no longer sit in separately indented blocks. The product collection now discloses calling-service and authority-scope conditions from that toolbar; a four-profile behavior case proves `PAAS` plus platform-installation scope returns only `paas`, while clearing restores all four declarations and focus to the stable trigger. Shared-toolbar follow-up `66e86549e` establishes a full-width progressive filter workspace for every consumer: search, disclosure and result count remain on the stable first row; the disclosed workspace owns labelled controls, the clear action and individually removable applied conditions. Density correction `d34aa3ebd` keeps that structure but returns each condition to the standard input height and a bounded `220–260px` width, wrapping on wider layouts and becoming full-width only in the small-container layout. The complete 80-file/2,107-case frontend suite, eight export tests, type/lint/architecture/234-pair style gates, 59-page export with 57 normalized segment files, 322-file embed equality and PaaS Go test/vet passed. Built-in-browser checks covered both the User directory and permission catalog, exercised filtering and clearing, and emitted no warning/error. This remains DEV MOCK evidence, not real-IAM browser acceptance; exact IAM contract and UX acceptance are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM Action declaration review | The capability directory, selected policy-editor declarations and MOCK product-onboarding review share a read-only list of Actions. Each summary identifies the Action and its resource and scope. Wider containers also show admitted subjects and a condition count. Opening an Action lists targets, admitted subjects, user credentials and any declared result resource or bounded batch checks as labelled properties. A legacy value is marked beside the field that inherited it. Trusted conditions align each exact key with its declared source and value type. Actions without conditions show a single empty value. Narrow layouts put rules before conditions. The editor opens a single explicitly requested declaration directly. Onboarding mounts only the current local page. Its validation stage presents one diagnostics snapshot containing the immutable `product@revision` plus digest, unique condition fact sources, the calling service's PEP responsibility and an explicit “runtime evidence not verified” state. It does not invent an online validation result, PEP attestation, publish command or permit. Source/embed `ef480a5e4` makes the same-route workflow own its scroll transition: opening it from a scrolled product detail explicitly reveals the workflow title, every stage reveals its focused heading below the sticky page header, and leaving restores the original focused trigger in view instead of inheriting the previous content `scrollTop`. A `360 × 800` DEV check kept viewport/document/body at 360px, rendered no Dialog and emitted no browser warning/error; the unreleased publish control remained disabled and no repository write occurred. A 1,202-Action behavior case still proves only the current page mounts. The focused 198-case workspace suite, full 58-file/1,010-case frontend suite, three export-normalization tests, type/lint/architecture/228-pair theme gates, 45-page export with 43 normalized route files and 249-file embed equality, plus repository Go test/vet passed. This is isolated MOCK evidence, not trusted registry publishing or LIVE IAM/PEP browser acceptance; contract interpretation remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM service authorization | LIVE service authorization is tenant-first in IAM and resource-first in the owning product. The role workspace reads the current Account's `ServiceLinkedRoleAccess` relations and keeps platform templates on a separate lazy tab. A selected managed-service installation keeps its stable product facts mounted while a local card reads the released `managedservice.installation-reader@v1` template, the matching current-Account relation and the exact `SERVICE_INSTALLATION` binding from cumulative fixed IAM source `a464299b6656becc73054cd53b4a31b44104540b`; Verification `36779942782` completed with all 14 tasks successful. The browser uses only the three customer read routes with the current `LOGIN_SESSION`, sends no Account selector, and requires the full `{id,version,contentDigest}`, purpose and workload identity to match. Template release, Account relation, exact resource binding and a future issued service session remain independent facts, so an Account may be shown as authorized while the current instance remains unbound. Account is only a response assertion, opaque cursors stay within one Account/Role, malformed or duplicate facts fail closed, and only the remote card loads or fails locally with no Dialog or MOCK fallback. `SERVICE_LINKED` Roles never enter ordinary role-edit, trust, attachment or boundary UI. The isolated product-resource preview completes the same three-step authorization review with a visibly labelled browser-memory-only success state that resets on refresh and never calls IAM, writes a role/binding or issues credentials. A bound instance also owns an inline exact-unbind review: it fixes the Account, resource and binding, states that only the current resource binding is removed, preserves the Account relation, and refuses to promise immediate invalidation of existing short-lived sessions. It displays the number of other bindings known to the current browser-only MOCK as operation-impact context without presenting it as an authoritative backend total. A multi-resource behavior case binds two exact resources under one Account, unbinds one, and proves the Account relation and the other binding remain active. Cancellation and completion restore focus to a surviving action and no Dialog is used. An unmounted strict product client now adapts fixed IAM source `92ea765b`: bind sends only the exact template reference, unbind sends only resource version on the exact installation/binding path, both retain a caller-owned idempotency key for unknown-result replay, and successful-looking receipts fail closed unless their complete fields, route identities, template digest, lifecycle version and UTC-microsecond times agree. The methods deliberately remain outside the mounted provider and LIVE UI because independent Verification `36701340805` has not passed. Account-relation revoke/delete and service-session actions remain absent from the service-authorization LIVE surface, and `/v1/internal/*` is never called. The existing browser-memory bind and exact-unbind reviews include an explicit result-recovery rehearsal without mounting LIVE writes. A network loss or `500`/`503`/`504` freezes the same path, body and request ID and offers only equal replay or return without claiming success. `SERVICE_ROLE_CONFLICT` and `404` return to an authoritative reread before any new user intent, while `IDEMPOTENCY_CONFLICT` stops as a client-state mismatch instead of retrying. `401` preserves the original command across future reauthentication, `403` stops, and `400`/`415` require a corrected contract plus a fresh review. The receipt still does not grant later business permission. The observation surface now also explains one service request as four independent outcomes: trusted-service authentication, `sourceType=SERVICE_ACCOUNT` short-lived-session issuance, product-PEP re-authorization and product-owned business execution. Every stage remains explicitly not verified/issued/evaluated/executed; the runtime chain exposes no credential, internal endpoint or permit. A separate isolated sample may show a non-secret session ID, lifecycle and revoke capability with a disabled review, but it cannot turn configuration state into a request permit. Desktop renders a compact 2 × 2 trace while `390 × 844` uses one column with viewport/document/body all 390px, no Dialog and no warning/error. A shared ownership region appears before either the account-relation or platform-template tab in both the isolated MOCK and strict read directory. It presents product-team definition and PEP enforcement, IAM validation/trusted publication, and tenant directory consumption/product-resource consent as a non-actionable three-stage boundary; it exposes no upload, publish, consent or revocation control and does not turn a tenant into a product registrar. Because the responsibility model is stable page context, it remains visible while either remote directory region loads or fails locally. The current-account observation now leads with a tenant-readable four-stage status summary: exact platform template, current-Account relation, exact resource binding and runtime observation are independent; the first three may be valid while runtime remains unobserved. It concludes only that the configuration relation is valid, never that a service session was issued or a business request succeeded. In alignment with the IAM owner, the MOCK states that a `REVOKED` exact binding forbids new issuance while refusing to promise immediate termination of an existing session; the session sample exposes only public non-secret identity/lifecycle/capability fields and no temporary credential, private issuance/result route or internal decision evidence. That four-stage summary stays mounted while technical evidence uses three content-area tabs for authorization configuration, exact resource bindings and runtime boundary. Only the selected technical region is visible, so mobile keeps the essential status stable without rendering one long undifferentiated evidence stream; the tabs introduce no refetch or contract change. Current source and synchronized embed are pushed at `0835f3b1c`. The focused MOCK/LIVE service-authorization run passed 9 cases, followed by the complete 62-file/1061-case frontend suite and three normalization cases, type/lint/architecture/228-pair style gates, 45-route export, 43 normalized paths, 249-file embed equality and repository Go test/vet. Desktop and `390 × 844` DEV showed the shared responsibility model before the directory tabs; the compact view measured viewport/document/body at 390px with no overflow or Dialog and an empty browser warning/error log. The shared chain used by LIVE Account/template views, product-resource cards and the isolated MOCK now also requires the fourth runtime stage explicitly; medium content widths render 2 × 2 and small containers render one column. Source/embed milestone `fc7c3b54` passed the current 55-file/889-case and complete export/embed/Go gates. This stage itself adds no service-authorization-page session request/revoke or product-PEP result; the exact session sample alignment is recorded in the next row. Cumulative IAM source `a464299b6656becc73054cd53b4a31b44104540b` keeps the production read wire/API unchanged, adds immutable-history, concurrent-count and exact-filter evidence, and has terminal-success Verification `36779942782`; this accepts only the three customer read routes, so LIVE bind/unbind stays closed pending its own fixed source and terminal evidence. This is strict read-client and accepted read-source evidence plus unmounted strict write-client preparation and isolated-MOCK UX evidence; it is not real-IAM browser, accepted backend bind/unbind or release acceptance. Exact semantics and exclusions are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM service-session preview alignment | The fixed administrator RoleSession source `5435ea97faecc965b5010d0b7129b0bd26e45898` defines the public `USER` or `SERVICE_ACCOUNT` source union, `UNREVOKED`, `EXPIRED` or `REVOKED` lifecycle and per-session revoke capability. The isolated service-authorization preview now reuses that exact non-secret vocabulary for its local samples: service lineage is limited to installation/principal/purpose, terminal records expose no revoke review, and `UNREVOKED` is explicitly not current usability because source, binding or Policy state may have changed. It still sends no query or revoke request, creates no request ID, shows no credential/private lineage/product-PEP result and keeps final submission disabled; real LIVE query/revoke remains owned by Role detail. Source and synchronized embed are fixed at `a7c22679`; the current 55-file/889-case frontend, normalization, type/lint/architecture/228-pair style, 41-page export, 228-file embed and repository Go test/vet gates passed. Exact semantics and release exclusions belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM settings responsibility navigation | The long settings stream now starts with three stable local anchors for sign-in identity, personal security and account security. Each control focuses and scrolls to an already-mounted heading without changing route, introducing local state or refetching the current identity; LIVE and explicit MOCK map to their existing sections. A focused behavior case proves all three transitions with an unchanged identity-read count. At `390 × 844` in the light theme, the labels stay on one compact row and focus reaches the account alias, security notification and account MFA rule. Source is pushed at `87b0b4b4`; the same complete 861-case/export/embed/Go gate above passed. This changes information flow only and does not add a settings API. |
| IAM policy-version preview | Policy versions now use the same content-area interaction grammar as policy association and permission-boundary workflows. A version number opens read-only content inline; each non-default custom version exposes one overflow menu instead of three adjacent row buttons. Default-version review, full JSON comparison, affected identities, deletion and localized retry errors stay inside the policy detail with deterministic focus restoration and no dialog. The behavior case passed, and the full 121-case workspace run completed every case except one unrelated pre-existing tag-authoring test that reached 5033ms at the unchanged five-second boundary; its isolated rerun passed in 2.51s. Production export/equivalence and the Go host passed. Real DEV browser inspection at the default compact viewport and `360 × 800` reported no dialog, warning/error or page overflow. The data and mutations remain explicitly MOCK; IAM contract ownership remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM role/trust/session preview | Role metadata, policy attachment, boundary, trust and session settings remain content-area workflows; destructive deletion alone retains focused confirmation. The administrator session tab remains a non-secret directory, separate from member assumption. The isolated role model is now explicitly customer-managed: creation, trust editing and assumption accept only same-account `USER` identities and use the fixed IAM-006 `TrustPolicyDocument` shape. The former generic service-role fixture and free-form service-principal success path are removed rather than hidden. Service-linked access remains in the dedicated trusted-template, Account-consent and exact-resource-binding workflow. `iam.role.assume` stays a separate caller grant, not a result of trust. Access analysis no longer turns a synthetic Role into a configured external entry; it exposes evidence-source readiness and routes service access back to the separate authorization model. The focused four-file IAM run passed 329 cases; the complete frontend gate passed 63 files/1,101 cases plus three export-normalization cases, typecheck, lint, architecture, 228-pair theme styles, 46 generated routes, 44 normalized segment files and 254-file embedded-export equality. Full repository Go test/vet also passed. A fresh DEV browser exercised the Role directory/detail/create entry, service authorization and access analysis at desktop and `390 × 844`; fixed headings appeared before data regions, document/body widths matched the 390px viewport, no Dialog remained and the fresh warning/error log stayed empty. This is isolated-MOCK UX and strict-client evidence, not LIVE trust mutation, service consent or installed-release acceptance. Feature semantics remain in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM external-federation readiness | Replacement-first removes the superseded browser-only `IdentityProvider`, `ExternalIdentityPreview`, `RoleSsoMappingPreview`, fake provider Role and assertion-mapping access-analysis entry. Role SSO and User SSO remain bookmarkable information-architecture pages, but now show only their distinct target journey, security gates, enablement prerequisites and an explicit `planned · backend not connected` state. They expose no fake directory, identifier, issuer, subject, claim rule, configuration form, test connection, enablement, login, success state or write command. Generic customer-Role create/edit admits only current-account `USER` trust; it cannot manufacture a provider or service principal that the backend wire does not support. Access analysis likewise reports evidence-source readiness without generating a configured external entry from a synthetic Role. This follows IAM's deferred boundary for `IdentityProvider` / `ExternalIdentity` and preserves the backend-owned path for a future fixed contract instead of turning uncertainty into a product surface. Exact external-integration ownership remains in [FEAT-IAM-012](iam/FEAT-IAM-012-external-integrations.md). |
| IAM member role self-service preview | The preview-only account menu opens a dedicated member route, separate from the administrator Role/session directory. Its exact Assume-only actor discovers eligible roles and reviews the source User, Account, Role version and duration without management reads. Denial, a known-fresh conflict and uncertain issuance have different recovery paths; an unknown original request is queried, and a credential-lost committed session is revoked before a new request ID is offered. No real credential is shown or stored, and the Header login stays unchanged. MOCK issuance now starts at the actual action time; the selected lifetime and a background-tab wake-up transition the identity to an expired, non-actionable state. The complete 756-case frontend run, 41-page export, 228-file embed match and Go/static gates passed. A `390px` DEV check found no document overflow or new warning/error. Source and embed are pushed at `e6ec141b`; preview semantics remain owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md), while the separate LIVE client is recorded in the row below. |
| IAM Role and administrator-session management | The non-preview account repository strictly consumes Role list/read/create plus administrator RoleSession list/read/revoke from the fixed IAM-006 sources. Stable page chrome, heading, guidance, search and status controls render immediately; the session endpoint is not requested until its detail tab is selected, and only the session data region owns initial skeleton feedback. Role creation is a content-area, three-step workflow over exact same-account USER principals. It creates only Role metadata and the first immutable USER trust version: no policy attachment, permission boundary, password, long-lived key or temporary credential is implied. The adapter sends no Account selector and validates exact ownership, submitted metadata, ACTIVE state and initial trust; an unknown create result freezes the original payload and requestId and permits only an equivalent retry. Desktop commands share the title region and compact layouts expose the same actions through the common overflow menu. The administrator session directory now consumes fixed IAM source `5435ea97faecc965b5010d0b7129b0bd26e45898`: exact session, source-user or service-principal search composes with the closed `USER` or `SERVICE_ACCOUNT` source type and server lifecycle filters, while opaque continuation supports empty windows without inventing totals or completion. The strict source projection displays minimum User identity or immutable service installation/principal/purpose lineage; it rejects ambiguous mixed sources, private lineage and invented fields. Before either isolated MOCK or strict LIVE data, one shared stable guide explains that a source identifies who requested the temporary identity rather than where Role permissions originate: USER still requires Role trust plus separate `iam.role.assume`, while SERVICE_ACCOUNT uses exact installation/principal/purpose service authorization and is neither a tenant User nor a long-lived credential. The guide issues no request or command and invents no session row; it collapses from two columns to one in a narrow container. Member self-service remains USER-only. The adapter validates exact ownership, ordering, bounds, versions, timestamps, canonical trust digest, Role capability shapes, observed session lifecycle, source/session agreement and per-session revoke capability and never falls back to MOCK. Revocation stays inline and changes only the exact RoleSession, not the source identity or service authorization relationship. An uncertain revoke result is owned above keyed list/detail navigation and retains its original requestId across cancellation, tab remounts, returning to the Role directory and re-entering the same Role/Session; compare-and-set updates reject late callbacks, and Account/credential changes invalidate the intent. A later `REVOKED` read is not presented as proof that the uncertain command caused it, while authoritative `EXPIRED` is terminal and never offers revoke retry. Query and continuation requests use separate generations so a late old page cannot overwrite a newer filter. Source and synchronized embed are fixed at `aecdaac1c493929724813430e39c24bb9aad7a0e`; the complete 62-file/1,061-case frontend suite plus three normalization cases, typecheck, lint, architecture, 228-pair theme styles, 45-route export, 249-file embed equality and full repository Go test/vet passed. Desktop and `390 × 844` DEV verified the shared guide, responsive two-column/one-column hierarchy, zero horizontal overflow or Dialog and an empty warning/error log. This remains strict-client and isolated-MOCK UX evidence, not real-IAM process or release acceptance. Exact semantics and exclusions are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM member Role self-service | The non-preview console consumes the fixed IAM-006 USER self-service contract for assumable-role discovery, AssumeRole, by-request lookup/revoke, CurrentRoleIdentity and Role logout. Source identity, discovery heading and the temporary-access boundary now remain mounted before directory data; only role cards own delayed skeleton feedback. An initial directory failure keeps the current USER identity, states that no RoleSession was created and retries in place, while an already verified directory survives later errors. The one-time Role credential becomes effective for product requests only after exact identity verification, is never persisted, and cannot be reconstructed from equal replay or by-request results. While ROLE or exit recovery is active, the shell hides USER IAM administration and blocks manual USER/session routes from reusing source authority. Logout stops product use immediately, preserves the same request IDs under uncertainty, and restores USER mode only after exact source `/auth/me` revalidation; the explicit fallback revalidates the source before revoking the original issuance. The original DEV MOCK remains independently checkable. Source and synchronized embed are pushed at `c0ad4901`; the 50-file/842-case frontend gate, three normalization cases, type/lint/architecture/228-pair styles, 41-page export, synchronized embed and repository Go test/vet passed. A `390 × 844` MOCK check measured viewport/document/body at 390px with no dialog or browser warning/error; LIVE delay/failure browser acceptance remains open. Exact contract and failure semantics belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM AccessKey lifecycle, network governance and authorization observation | The former account-wide key table remains replaced by a User selector and exact per-User directory. Stable title, boundary and rotation guidance render before data; only the user/key/account-security regions load, and a failure in the account layer leaves known key evidence visible instead of flashing or replacing the whole page. The strict LIVE adapter consumes fixed IAM source `91649497a0c53be1174d8835326a2df51fe74a55`: per-User list/read/create/set-status/delete, mandatory key `networkRestrictions`, required `usage.observedAt`, optional historical `lastAuthorization`, complete account password/session/key-network settings and dedicated `iam.access-key.set-network-restrictions`. Creation freezes the exact User version, requestId and canonical key networks, so no unrestricted key is created before a follow-up patch; uncertain replay keeps the same intent and never reissues the Secret. Account and key CIDR layers remain separate and are explained as cross-layer AND/layer-local OR. Key network editing uses the exact key version in the content area and never reuses the status action or a Dialog. The account-level editor now uses the fixed full-`AccountSecuritySettings` replacement contract in the same content area: stable account facts stay mounted, only dynamic regions load, and review plus password/TOTP step-up never opens a Dialog. It freezes the complete MFA/password/session/network target and factor revision, persists no password or TOTP, ends the calling login Session on success, and recovers an uncertain PUT only by the original request after a fresh login; a 404 keeps the command locked and never authorizes a new write. Historical Allow/Deny is not a current permit, business result, health or safe-delete signal; absent evidence stays unknown, and the browser never discovers or submits its own IP. The original explicit MOCK workspace remains available with the same information architecture and no LIVE fallback. Source/embed `63b4643bc` established the initial fixed read/key-mutation slice; IAM [Verification 37106511260](https://github.com/xiak/matrix/actions/runs/37106511260) completed all 15 jobs successfully for that fixed source. Exact-client ownership follow-up `41b9d9b54` binds directory, detail, workflow, errors, one-time Secret and lazy authorization-Profile results to the concrete client and User. Recovery-lineage follow-ups `e820ed0fa` and `89a8ea754` then consume fixed IAM source `147586689a9f0bcad3254f743b11c51dba35c1b5`: `credentialState` is separate from management `status`; `RECOVERY_FENCED` cannot be repaired by enable or network editing and instead leads to disable/delete plus creation of a new key. Strict LIVE and explicit MOCK share this hierarchy without fallback. The complete frontend gate now passes 63 files/1,162 cases plus three export-normalization cases, type/lint/architecture/228-pair style checks, 47 generated pages, 45 normalized segment files, 259-file embed equality and PaaS UI Go test/vet. Desktop and `390 × 844` DEV checks verified the dual-state directory/detail, compact action menu, zero document overflow and empty browser warning/error logs. Test-only follow-up `f25977b6f` leaves the production wire and signed A/B bytes unchanged; [Verification 38055454202](https://github.com/xiak/matrix/actions/runs/38055454202) verified its exact SHA with all 17 jobs successful. Real-IAM UI mutation, product PEP enforcement and this branch's own combined acceptance remain open; the console does not inherit the IAM branch's signed installation evidence. Exact semantics and exclusions belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| AccessKey product boundary preview | The AccessKey workspace separates credential lifecycle, product credential-carrier admission and effective authorization. Its default-collapsed programmatic-access region reads the current authorization Profile directory only when opened and lists only exact Actions whose declaration admits `USER` plus `ACCESS_KEY`; an omitted authentication-method set retains the sealed login-session ceiling and cannot be treated as broad support. The shared Table and Footer paginate the bounded result instead of mounting an eventual product-wide list. Copy states that product acceptance is not a grant: every request still revalidates the key, User, current policies, target resource, conditions and explicit denies. Only after that exact carrier set is non-empty, the surface offers one next-task link for the same User: MOCK and LIVE both open that exact User's detail, while MOCK deep-links directly to its permission-source tab so direct attachments, group inheritance, explicit Deny and the permission boundary are inspected together instead of seeding an unrelated generic Action. The link explicitly remains a policy/group source inspection and never claims a request-time permit. The browser neither retains the Secret, creates a signature nor sends a test business request. A denied, unavailable, expired or absent catalog remains unknown and never falls back to a fixture. Fixed IAM implementation `b6d15c89a` and status owner `018f34ec5` advance PaaS to revision 9 with digest `sha256:14aa8bee8819bde9b1a5434774b26308866ea1a17d9ccfd3cc3ccf252cb297c6`. The isolated MOCK copies only the six exact `USER + ACCESS_KEY` declarations: the five TENANT collection-create Actions `paas.application.create`, `paas.configuration.create`, `paas.configuration-revision.create`, `paas.application-revision.create` and `paas.deployment.create`, plus instance `paas.application.read`. The read retains its exact `APPLICATION` resource, prefix-capable instance shape and product-owned `resource.tag/environment` condition; Configuration, Revision, Deployment, Operation and Audit reads, lists and label writes remain outside the carrier set. No Action is inferred from method, namespace, collection shape or sibling support. One default-collapsed MOCK-only disclosure groups public outcomes by operation type instead of repeating a table per Action or turning the browser into a client. The create group retains `202 Operation`; the exact no-query/no-body GET group adds `200 Application` and post-authorization `404 NOT_FOUND`; both show `400 INVALID_ARGUMENT`, `401 UNAUTHENTICATED`, `403 PERMISSION_DENIED`, `409 CONFLICT` and `503 IDENTITY_UNAVAILABLE` with only verified nonce semantics. The UI does not expose internal subject resolution, signatures, nonces, request digests or Account selectors, and the LIVE surface still receives only the lazy read-only catalog client with no product call, Secret or fallback path. Independent CI `36853816880`, APISIX edge coverage and signed installation acceptance remain unfinished, therefore this is not LIVE product integration or release acceptance. Source and synchronized embed are pushed at `28c4202e2`; the two focused revision-9 cases and complete 57-file/931-case frontend suite passed with three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and full repository Go test/vet. Desktop and `390 × 844` DEV verified all six exact Actions, distinct create/read outcome groups, the exact `principal-lin` permission-source destination, labelled stacked rows, zero Dialog or overflow and a clean browser warning/error log. The owner-directory follow-up removes the repeated per-row management column and makes the User identity the single semantic detail entry while retaining search, complete-versus-cursor paging, disabled loading state and accessible names. Source/embed `818750989` passed the current 57-file/933-case suite plus three normalization cases and all existing type/lint/architecture/228-pair style, 42-route, 233-file embed and repository Go test/vet gates. Desktop and `390 × 844` DEV showed only the two informative User/status columns, exact navigation to the selected User's key directory, no Dialog or horizontal overflow, and no new browser warning/error after a clean reload. Revision 10 implementation `35e15da224e68bf0aa39d311254e123734b832f1`, evidence `452d021e17347feabbd6204c8d703c25fa45d38e` and digest `sha256:759bd751d03fc8ddceb69f6a5e827328401dcbd47d73a1e568a0b76c5a517256` are pushed but remain outside the accepted Action set until independent Verification `36858924218` reaches a successful terminal state. Revision 11 implementation `05336ad368996a500c0769fe62767204bd9333d0`, evidence `dcddcebd7f7a109f034a9d365bd85562e69a839e` and digest `sha256:ba8b808cc72c4ff1eb34d9eb933b5cde4ee95dde0f1a5c361058c2dab6937b48` are fixed, but independent CI `36864073811` remains pending; its Deployment writes therefore appear only in the isolated MOCK below and are not LIVE acceptance. The Audit follow-up at `1ecd350f6` copies only the fixed r3 carrier from implementation `620960989`: `audit.record.read` and `audit.integrity.verify`, both TENANT Collection-List, USER/ROLE and ACCESS_KEY/LOGIN_SESSION, with no condition. The same MOCK-only result disclosure explains `AuditRecordPage`, `ChainVerification` and public 401/403/409/422/503 semantics while marking every Audit Nonce result as unknown; it does not sign, send a request or expose an Account selector. Independent Verification `36876149921` remains pending, and the not-yet-fixed r4 source-IP condition remains absent. The current 57-file/940-case frontend suite, normalization, type/lint/architecture/228-pair style, 42-route export, 233-file embed and repository Go test/vet gates passed. Desktop and `390 × 844` DEV showed all four operation groups with no Dialog, page overflow or browser warning/error. The information-density follow-up at `f5364f6a7` replaces the four simultaneously mounted outcome tables with one labelled operation selector and one result table; changing among PaaS create/read and Audit query/integrity replaces the result in place and sends no request. Focused cases prove inactive results leave the DOM, while the complete 57-file/940-case frontend, export/embed and Go gates remain green. Desktop and `390 × 844` DEV mounted exactly one table with no scroll jump, Dialog, page overflow or browser warning/error. |
| Application Deployment lifecycle preview | Application Hosting now separates Application identity from mutable Deployment desired state, immutable generations and asynchronous Operations on the application detail. Stable summary facts include resource version, desired/observed generation and revision, placement policy/decision, phase, desired state, component readiness and current Operation. One primary update action plus an overflow rollback/stop cluster remains stable while all three workflows run in the content area without Dialog. Update and stop review the same closed `PUT /v1/deployments/{id}` boundary; stop preserves the full current spec and changes only `desiredState`. Rollback uses `POST /v1/deployments/{id}/rollback` and admits only earlier accepted `RUNNING` generations. Every review exposes the strong `If-Match`, product-owned IAM Action and one caller-owned request identity without Secret material. A first success is presented only as `202 / ACCEPTED`; equal replay after an unknown response may return `200` plus the original terminal Operation, so HTTP success is never presented as workload completion without `Operation.state` and a re-read Deployment. `412` reloads the Deployment and requires a new review/intent, `409` intent mismatch/no-change/active-operation and `403` never offer blind retry, while `503` or transport uncertainty retain exactly the original intent. The MOCK attribution uses only the fixed USER plus AccessKey ID vocabulary and remains labelled `MOCK · pending integration`. Source and synchronized embed are pushed at `1566e22c4`; the focused 76-case renderer/scene run and complete 57-file/937-case frontend suite passed with three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equivalence and full repository Go test/vet. Desktop and `390 × 844` DEV checks found no Dialog, horizontal overflow or browser warning/error. Product lifecycle invariants remain owned by [FEAT-004](FEAT-004-compose-application-execution.md); authorization release remains blocked on IAM revision 11 independent CI `36864073811`. |
| IAM policy-usage association directory | The explicit MOCK policy detail no longer renders every directly attached User, Group and Role or every permission-boundary owner in one unbounded table. Each semantic relationship keeps its own section, total and explanatory copy, but now reuses the shared table toolbar and footer for normalized search, local pagination and responsive labelled rows. Filtering is deferred and temporarily disables stale identity links; the two derived association snapshots are memoized, and exact entity navigation is preserved. Empty policy usage remains a concise relationship-specific explanation rather than a decorative empty table. The UI explicitly labels the data as a complete current MOCK snapshot and does not imply a LIVE server total or cursor contract. A generated 13-owner fixture proves the 10-row first page, search/result count, second-page navigation and exact Role link. The complete 57-file/915-case frontend run, three normalization cases, type/lint/architecture/228-pair style gates, 42-route static export, 233-file embed equivalence and full Go test/vet passed. Desktop DEV verified the stable search, empty-result recovery and zero browser warning/error; the shared stacked-table contract remains the compact presentation boundary. Source and synchronized embed are pushed at `7269ce6a`. This is scalable isolated-MOCK UX, not a LIVE policy-usage directory contract or effective-access result. |
| IAM Group relationship directories | Group detail member and direct-policy tabs now share one searchable, locally paginated and responsive relationship directory instead of growing unbounded tables. A complete direct-policy snapshot displays its exact total; a cursor-backed LIVE member prefix says only how many records are loaded, limits search and pagination to that prefix and offers the opaque next page from the shared footer. A temporarily hidden continuation action during refresh no longer turns that prefix into a false complete snapshot, and an empty cursor page does not claim that the Group has no members. Deferred filtering blocks stale row navigation while preserving exact User and Policy links. Focused fixtures prove an 11-member first page plus a two-member continuation, local second-page/search behavior, a complete 12-policy snapshot and compact stacked-table semantics. The complete 57-file/917-case frontend run, three normalization cases, type/lint/architecture/228-pair style gates, 42-route static export, 233-file embed equivalence and full Go test/vet passed. Desktop DEV verified both relationship tabs and their complete-snapshot footer; the compact contract is covered by the shared stacked-table behavior case. Source and synchronized embed are pushed at `ce444fad`. This is scalable MOCK/LIVE presentation over the fixed Group and opaque membership-cursor contracts; it does not introduce a Group total-count API or a new backend relationship contract. |
| Shared IAM relationship directory | The Group-specific relationship table implementation has been replaced by one feature-owned directory component now used by Group members, Group direct policies, User policy provenance, User group membership and MOCK Role policy attachments. Every surface retains its own domain columns and actions while sharing normalized deferred search, ten-row local pagination, responsive labelled rows, result recovery, footer grammar and stale-link blocking. Complete MOCK snapshots name their exact total; the existing cursor-backed Group member surface alone retains loaded-prefix semantics and opaque continuation. Generated fixtures prove 12-item User policy, User group and Role policy snapshots, first/second-page behavior, search and exact entity navigation without changing association commands, grant provenance or permission-boundary semantics. The complete 57-file/919-case frontend run, three normalization cases, type/lint/architecture/228-pair style gates, 42-route static export, 233-file embed equivalence and full Go test/vet passed. Desktop DEV verified User policy, User group and Role policy directories with their existing overview and command hierarchy. Source and synchronized embed are pushed at `88bcf2d7`. This is a shared presentation boundary over existing MOCK/fixed relationship facts; it adds no LIVE User/Role relationship directory or server total contract. |
| LIVE Role relationship navigation | The strict LIVE Role detail now treats its exact current policy attachments, permission boundary and USER trust principals as navigable relationships instead of dead identifiers. Policy relationships open the existing Policy detail and current USER trust principals open the existing User detail; the target page owns its own authorization and 403/404 handling. The Role surface performs no per-row metadata requests, never promotes immutable historical trust principals into current links and does not translate trust, an attachment or a boundary into an effective-access verdict. Native buttons preserve keyboard activation and no Dialog or operation column is introduced. The focused 19-case Role suite and complete 62-file/1,048-case frontend run passed with three normalization cases, type/lint/architecture/228-pair style gates, 45-route static export, 249-file embed equality and PaaS UI Go test/vet. Exact semantics remain owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Personal security notification | Non-preview settings consume the fixed IAM contact, first-verification and replacement routes through one current-User Provider; the isolated MOCK remains a separate, explicitly labelled experience. Stable headings and both security cards paint immediately while only owned data regions load. A verified old address plus a bound TOTP gates replacement; the content area separates target review, current password/current TOTP proof, new-address delivery and eight-digit confirmation without a Dialog. Final code confirmation is the sole atomic commit: there is no invented review/save or cancel command. `VERIFIED + pendingVerificationId` keeps the old address authoritative, explains that the original intent must continue elsewhere and blocks a second replacement. Passwords and codes remain only in input memory; non-secret references survive route remounts only inside the current Session-scoped Provider. An unknown proof clears secrets and permits only original-StepUp inspection; a failed or unknown delivery start never repeats proof and only retries the frozen delivery request. A `401` proof is called credential rejection only after a successful same-bearer contact probe; an unavailable probe stays unknown. Unknown confirmation removes its write control and only rereads the original verification. A successful commit followed by failed contact refresh remains `COMPLETED`, exposes only authoritative reread and clears progress only after the N+1 address is observed. `ACCEPTED/250` remains SMTP channel acceptance, never receipt/read. Fixed IAM source [`2487b658`](https://github.com/xiak/matrix/commit/2487b6586697d10089c31adaee37c4a4603055d4) has completed 15-job [Verification 37161461635](https://github.com/xiak/matrix/actions/runs/37161461635); dual-mailbox evidence is fixed at `20632441`, while its [Verification 37170446801](https://github.com/xiak/matrix/actions/runs/37170446801) still reports queued. Source/embed [`228c06eb2`](https://github.com/xiak/matrix/commit/228c06eb2) pass the focused 118-case renderer and 107-case strict HTTP suites, complete 62-file/1,069-case frontend run, three normalization cases, type/lint/architecture/228-pair style gates, 45-route export, 43 normalized paths, 249-file embed equality and repository Go test/vet. Backend invariants are owned by IAM-012 at `336fe1b26`; exact console evidence and remaining LIVE browser + real IAM/SMTP gate belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Personal security notification delivery and code recovery | Against fixed IAM source `823a665e8d24b21c180134ab7893dc189d55599d`, the LIVE verification step can reread the original delivery observation without issuing another verification command, extending expiry or implying receipt/read. The status timestamp remains visible beside the fixed delivery state and attempt count; refresh failure stays inside this data region while the entered code and original intent remain available. Because the start route intentionally returns the same `401 iam.authentication.failed` for a wrong current password and an invalid bearer, the Provider performs a bearer-only contact read before expiring the console Session. A successful same-owner read proves the Session is still valid and converts only that start failure into a client-owned password rejection: the password field is cleared, focused and marked invalid while the email and login remain. A non-`401` observation failure preserves the Session but keeps the operation error generic because it cannot prove the password was wrong; only a second `401` expires the Session. IAM follow-up `c53abadc98b28a192ec676bf279a0b6c52343ce2` adds the corresponding direct HTTP regression without changing production wire. Code confirmation distinguishes the fixed failure classes instead of collapsing them into one alert: `422` clears and focuses the invalid eight-digit field for correction, while `429` fails closed by disabling further code submission and retaining only the original intent's read-only status refresh. Neither path creates another request ID or sends another code. No resend, replacement, removal, administrator-change or subscription control is rendered because no such LIVE contract exists. Current source and synchronized embed are pushed at `4e78947a9`; the focused 105-case account-access run and complete 58-file/979-case frontend suite passed with type/lint/architecture/228-pair style gates, three export-normalization cases, 42-route static export and repository Go test/vet. This is contract-aligned UI and provider evidence, not real SMTP delivery or LIVE browser acceptance; the explicit MOCK settings flow remains separate and unchanged. |
| Personal MFA lifecycle | The stable settings surface separates LIVE personal-factor/contact data from the isolated MOCK account rule. One-time recovery material is limited to the original Session and request; late results cannot cross a new Session or intent, while a fresh same-User Session may still read the original non-secret outcome. Only data-bearing regions load, and a Session change remounts private content without showing the prior User's facts. The 42-file/685-case frontend run, three normalization checks, type/lint/architecture/228-pair style gates, 40-page export, 223-file embed equivalence and Go test/vet passed. Source and synchronized embed are pushed at `3b954402`; exact contract, security tests and remaining real-IAM acceptance are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Isolated authenticator replacement preview | The DEV-only personal-security flow preserves the active authenticator until confirmation, freezes the original proof deadline and keeps LIVE replacement closed. Shared gates above passed; a `390 × 844` DEV flow had no document overflow or new warning/error. Source and synchronized embed are pushed at `49bc9722`; exact behavior and limitations belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Fixed IAM login challenge client | Login consumes the strict IAM-009 `AUTHENTICATED` / `CHALLENGE_REQUIRED` union. `LOGIN/TOTP` remains sessionless until verification; exact `LOGIN/RECOVER` opens only the restricted recovery path, while a `RECOVERY` challenge is rejected from LoginResponse. Challenge-bound password replacement and recovery confirmation both clear restricted material and require a fresh login. Authentication generations discard late results after expiry, cancellation or a newer login. Unresolved recovery is scoped to the original loginName, so another identity's challenge is never routed into its result flow. The DEV MFA entry runs the same state machine for direct success, password replacement and irreversible recovery, with visibly labelled inputs and no browser persistence. The latest recovery source and synchronized embed are pushed at `d7d6333d`; full evidence and backend-candidate limitations are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Account security settings | The explicit MOCK page now separates personal security, account policy and session security behind one stable security-configuration frame. Only the personal section mounts initially; account/session sections mount on first entry and then retain drafts while their inactive panels leave layout. The account MFA editor still requires bound personal TOTP and normal re-login, and its UNKNOWN recovery remains in content. Passkey and session-idle remain labelled previews and do not become live contracts. The LIVE page keeps its existing personal-security and read-only current-account surfaces; 403 remains local and unavailable data never falls back to MOCK. A fresh desktop and `390 × 844` DEV check found one, then two, then three mounted panels; inactive panels computed to `display:none`, no Dialog or document overflow appeared, and a clean tab emitted no warning/error. The 55-file/886-case frontend run, three normalization cases, type/lint/architecture/228-pair style gates, 41-page export, 228-file embed match and full Go test/vet passed at pushed source `937b9bbd`; this is not real-IAM browser or release acceptance. Exact contract and exclusions are owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM security-evidence preview | The identity-security overview now separates recommendation state from evidence coverage. Each check distinguishes observed, incomplete, unobserved and not-applicable evidence; a partial User directory yields incomplete or unknown results instead of being extrapolated to the whole Account. Even a non-empty partial directory with zero visible direct grants or pending password changes stays unknown; positive visible findings are only a lower bound. Missing authenticator inventory remains unobserved rather than becoming evidence of no enrollment or safety. The allowlisted MOCK export preserves the same coverage vocabulary and contains no password, Secret, raw entity descriptor, risk score, online/source fact or invented key last-used timestamp. The 123-case access workspace, complete 602-case frontend run, 40-page export, 222-file embed equivalence, Go host and architecture/style gates passed. Compact real DEV kept two readable 2×2 summaries and produced no new warning/error. Contract ownership remains in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM access-analysis LIVE and isolated preview | The bookmarkable `access-analysis` route keeps one stable heading, boundary and tab frame for both modes; only Analyzer, coverage and Finding data regions load, so fast responses do not flash a whole-page skeleton. Explicit preview mode retains the 123 deterministic MOCK findings, bounded ten-row local pages, failed-scan evidence retention and content-area review journeys. Non-preview mode never imports or falls back to those fixtures: it uses the optional IAM repository capability bound to the current credential and Account, while only a credential-scoped `401` expires that Session. The strict client consumes the fixed S4c-b Analyzer/Finding contract at IAM `91649497a0c53be1174d8835326a2df51fe74a55` and the fixed S4c-c disposition source at `694e0b314d2e78a31380b0a19709bc2f6508e82b`. It rejects unknown or foreign projections, reordered coverage, mismatched Finding targets, invalid lifecycle/recovery facts, missing or invented resolution reasons and illegal disposition combinations. Analyzer create/update and `:set-disposition` use server authority, stable request IDs and resource-version CAS. Finding filtering and pagination remain server-owned (`ALL / ACTIVE / ARCHIVED / RESOLVED` plus opaque cursor); the UI never invents a total or client sort. Archive/unarchive uses the exact Finding version in the content area and never disables the target; resolved findings accept only `CONDITION_CLEARED` or `AUTOMATIC_DISPOSITION`. Denial, unavailable routes, conflicts, invalid responses and authoritative empty results are distinct local states, and none substitutes MOCK data. Report-only is the mandatory default. Explicit opt-in admits only `UNUSED_ACCESS_KEY -> DISABLE_ACCESS_KEY`, requires a 1–30 day delay with fixed default 7 and names the separate `iam.access-analyzer.set-disposition` permission. It is non-retroactive: only a later scan under the new Analyzer revision can form a candidate. Root has no disposable AccessKey entry and platform-operator owners stay protected; User, console password and Role remain report-only. Analyzer and disposition rules use separate content-area edit/review flows. LIVE saves the exact fixed command and reloads authoritative state after a conflict; isolated MOCK changes only the current preview resource version and never calls a repository or changes a real object. The complete 59-file/1,023-case frontend suite plus three normalization cases, typecheck, lint, architecture, 228-pair theme styles, 45 generated pages, 43 normalized segment files, 249-file embed equality and full repository Go test/vet passed. The in-app browser exercised disposition summary/configuration at desktop and `390 × 844`; document/body/client/scroll width all remained 390px, no Dialog appeared, and browser warning/error logs were empty. The 4317 isolated preview remains HTTP 200 and browser-checkable. IAM [Verification 37106511260](https://github.com/xiak/matrix/actions/runs/37106511260) independently verified the exact S4c-b backend SHA with all 15 jobs `completed/success` and no failure, cancellation, timeout or skip. S4c-c [Verification 37121620003](https://github.com/xiak/matrix/actions/runs/37121620003) now reports an `authority-runtime` failure; its fixed source can still bound the fail-closed client, but no backend runtime or release acceptance is inherited. A real-IAM browser flow remains open; this row proves the reusable client/UX boundary, isolated preview and fixed source contracts, not installed-runtime or release acceptance. Exact semantics and exclusions belong to [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| IAM immutable account-security-report preview | The content-area confirmation still produces one synchronous, all-or-nothing MOCK result while the credential inventory stays separate. It mirrors the fixed IAM-only shape: Root counts toward the User limit; metadata includes the Account security-settings version; four exact sources are `COMPLETE` and five are `NOT_INCLUDED`; User and AccessKey evidence tables retain identity, state, resource version and bounded observations without Secret material. `NOT_OBSERVED_IN_RETAINED_IAM_STATE` is never translated into “never used,” and Allow/Deny is never presented as business success. Shared preflight enforces the 1000-User, 2000-AccessKey and 3001-row boundaries; the canonical 4 MiB body limit remains server-owned and CSV remains unavailable in MOCK. The former direct overview entry is replaced by a bookmarkable `security-reports` content page under Identity security. Because IAM currently exposes create, read and download only by `reportId` and has no list API, its three-row directory, search/filter states, coverage, readable/expiring/expired counts and relative expiry times are explicitly local fixtures. An expired row opens only synthetic metadata: no evidence body, CSV action, deletion or overwrite. A readable fixture opens the existing immutable detail; Generate opens the same scope review in the content area. The directory is not a server collection, background job queue, cross-product posture, risk score or auto-remediation surface. Existing capacity regression `fccd0847f` continues to prove paged 1000-User/2000-AccessKey evidence. Follow-up `89a8ea754` makes all new LIVE and MOCK report requests format 2, appends the AccessKey credential-lineage state without merging it into management status, and preserves byte-compatible format 1 reading/downloading. Retained v1 evidence with no lineage field displays “旧版报告未记录” rather than `CURRENT`; v2 rejects a missing or invalid field. The complete gate is 63 files/1,162 cases plus three normalization cases, typecheck/lint/architecture/228-pair style checks, 47 static routes, 45 normalized paths, 259 embedded files and PaaS UI Go test/vet. Desktop browser checks verified both v2 and retained v1 details with empty warning/error logs. This adapts fixed source `147586689a9f0bcad3254f743b11c51dba35c1b5`; test-only follow-up `f25977b6f` did not change the wire and [Verification 38055454202](https://github.com/xiak/matrix/actions/runs/38055454202) verified its exact SHA with all 17 jobs successful. Signed installation evidence remains owned by IAM, while this branch's real LIVE UI combination is still separate. Exact report limits and service semantics remain in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Real DEV browser | Using the real Products & services directory on the normal DEV server, IAM-to-Regions, Applications, PostgreSQL installations, Logs, DevOps, Observability and back-to-IAM navigation exposed the destination H1, product context and stable frame immediately; slow commits kept the outgoing IAM content absent while only destination-owned data feedback remained. The current 16 IAM destinations were then reached through the real compact product navigation at `360 × 800`, first in Chinese/light and again in English/dark. Every accepted client transition produced the exact localized H1; document and body width remained exactly 360px on every route, no Dialog survived navigation, and the clean browser session emitted no warning/error. Earlier desktop and compact interaction checks continue to cover shared page actions, content-area association, Escape focus return and service-to-service loading isolation. The audit restored Chinese/light and the default viewport before handoff. This is DEV shell/interaction evidence, not installed-release or real-IAM acceptance. |
| Own login sessions | The strict browser adapter consumes the fixed IAM contract at `3080922f6ae1871f1c351d5ee30f03551fc3c605`: owner-bound active sessions, opaque cursor and exact-target idempotent revoke only. Tests reject unknown fields, foreign account/user projections, invalid time windows, noncanonical ordering/cursors and mismatched revocation targets. Provider tests prove exact request-ID reuse after an unknown outcome, no replay across a new login and credential-scoped 401 expiry. Preview and renderer tests distinguish sessions from devices/online activity and keep the current logout separate from confirmed other-session revocation. The real DEV deep link rendered the fixed content and three MOCK sessions at desktop and `390 × 844px`; the page width remained 390px while only the 820px native table scrolled internally. Refresh, compact page actions and inline revoke confirmation remained reachable. A fresh reload/login emitted no new warning or error. No real session was revoked. This is frontend integration against the named contract, not inheritance of its backend acceptance. |
| Session-expiry rule preview | Below the own-session directory, DEV/explicit preview mode compares a server-recorded explicit action, background polling/ordinary bearer request, and the absolute session deadline. No fictional threshold, countdown, active setting, timer or API write is presented. The LIVE directory stays primary; production without preview hides this rule card. A direct component test covers scenario switching and absence of action/timer. In real DEV at `390 × 844px`, the card remained one column with document/body width 390px and no browser warning/error. This is an isolated MOCK explanation pending IAM's fixed idle contract, not a live expiration implementation; boundary ownership is [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| User reset review and password entry | The existing User reset action now reviews exact target identity and session impact inline before issuing its unchanged command; the temporary password never appears in review and is cleared before dispatch. New-password entry across User creation/reset, root recovery, first change and restricted challenge change now uses the fixed product bound of 15–128 Unicode code points/512 UTF-8 bytes without trimming or character-class guesses. Existing-password login remains unaffected; account-specific requirements and history are final IAM checks, not a client permit. This follows IAM-009 fixed candidate `3178b649` and its exact-SHA successful independent verification, but does not consume its unfinished settings/requirements API or inherit backend acceptance. The 45-file/786-case frontend run, type/lint/architecture/228-pair styles, 41-page export, 228-file embedded equivalence, three normalization cases and Go UI host test/vet passed. The 4317 isolated MOCK preview remains available. |
| User reset result feedback | An uncertain administrator reset retains its non-secret original request across IAM navigation and live same-identity reload. The user can explicitly query that request; 404, denial and unavailable responses keep the reset locked, while a strictly bound committed response permits finishing review. No unknown outcome offers a one-click unlock or a second password POST. The 45-file/806-case frontend run, three normalization cases, type/lint/architecture/228-pair theme gates, 41-page export, 228-file embedded comparison and Go UI test/vet passed. The 4317 MOCK entry remains reachable; this is client and isolated-MOCK evidence, not real-IAM browser or backend CI acceptance. Contract limits and runtime gates remain in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| User reset unknown outcome | Online reset currently has resource-version CAS but no result lookup or equal replay. The UI sends one stable request ID, treats explicit 400/401/403/409/422 responses as rejected, and treats transport/protocol/server uncertainty as **unconfirmed**, never as a safe retry. It clears the temporary password before dispatch and retains only account, actor, target, resource version and request ID in the current IAM view session. A warning remains visible across IAM navigation; while present it blocks another reset until the operator explicitly acknowledges overwrite risk. In LIVE only, the six non-secret fields are also saved as a best-effort tab-scoped reminder. A reload restores it only after the server confirms the same Account and actor; malformed or foreign records are ignored. MOCK uses no browser storage. Reminder loss or dismissal is not evidence of backend success, failure or permission to retry; the operator must investigate the original request ID. No automatic retry occurs. The 45-file/792-case frontend run, type/lint/architecture/228-pair styles, 41-page static export, 228-file embed equivalence, three normalization cases and full Go test/vet passed. This is not real backend reset acceptance. |
| Password-age and expiry-response preview | The isolated Account settings card keeps four distinct age-evidence scenarios and now previews both restricted change and administrator reset handling. `AGE_UNKNOWN` is never presented as confirmed expiry; the `ADMIN_RESET_REQUIRED` path offers contact/re-login guidance only, with no password form, identity recovery, resend or automatic session. Neither path reads live settings or issues a challenge, credential, reset request or session. At `390px`, the administrator-reset path rendered without document/body overflow and the expected guidance was visible. The 45-file/806-case frontend run, three normalization cases, type/lint/architecture/228-pair theme gates, 41-page export, 228-file embed match and Go UI test/vet passed. Source/embed are pushed at `0e537ec5`; this is MOCK UX evidence only, not acceptance of the unfinished IAM-009 S3c wire/runtime. Exact boundaries remain in [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |
| Draft-leave browser behavior | A temporary, unsubmitted JSON draft remained intact after Continue editing. Discard and leave then immediately displayed the Regions frame; the old editor and loading feedback were absent after the actual route commit. No policy or association was created or changed. |
| Cross-product Operation subject attribution | The MOCK operation center replaces its ambiguous actor string with the public PaaS `SubjectRef` shape from fixed source `b6d15c89a`: `type`, `id`, optional `accessKeyId` and optional Role-session lineage remain separate facts. A collapsed row shows only product, typed initiating identity and time; its content-area disclosure shows the exact identity, non-secret AccessKey ID or Role-session ID, and the Role session's source User or service account. Search includes those public attribution identifiers without exposing or accepting a Secret, signature, nonce, request digest, internal evidence or Account selector. A missing `accessKeyId` is not inferred to be another credential, and a Role is not collapsed into its source identity. This is a reusable MOCK projection over the existing public Operation response, not a new audit model, LIVE operation client or proof that a business request was authorized. The unpushed revision-10 Profile candidate is deliberately absent. Source and synchronized embed are pushed at `1fd55d773`; the focused renderer file passed 7 cases and the complete frontend suite passed 57 files/933 cases plus three normalization cases, type/lint/architecture/228-pair style gates, 42-route export, 233-file embed equality and repository Go test/vet. Desktop and `390 × 844` DEV verified the collapsed hierarchy and expanded AccessKey attribution with viewport/document/body all 390px, no Dialog, horizontal overflow or browser warning/error. |
| Audit query progressive disclosure | The Audit directory keeps its stable title, tenant boundary and current records visible while structured query controls stay collapsed by default. One persistent query trigger reports the number of applied semantic conditions, while refresh remains fixed at the opposite edge and never shifts when the filter form opens. Applying or resetting a valid query closes the form and restores focus to the trigger; invalid Role-session lineage remains local and keeps the fields available for correction. A later query preserves the last successful table with `aria-busy` and localized refresh status instead of replacing the whole content area with a short-lived skeleton. The UI consumes only the fixed Audit query contract: time, Action, typed actor lineage and page size; it does not invent an `operationId`, source, result or target filter merely because public Audit records contain those fields. The current directory follows public-cloud audit scanning hierarchy: the exact Action is the single semantic record entry, source/time/sequence form its secondary event line, and the former separate time column is removed. Non-secret AccessKey attribution and complete Role-session lineage remain visible beside the actor without exposing a Secret, signature or internal decision material. Record detail keeps Action in its event heading and now names the producer source as the primary source fact rather than repeating Action as both value and label. The result guide and record-specific evidence card distinguish `ACCEPTED`, `SUCCEEDED`, `ALLOWED` and `DENIED` from Operation completion, product execution, resource existence and business success; the browser therefore does not upgrade one immutable event into a current permission or final outcome. Source and synchronized embed are pushed at `3ba107f82`. The complete frontend suite passed 58 files/1010 cases plus three normalization cases, type/lint/architecture/228-pair style gates, 45-page export, 249-file embed equality and repository Go test/vet. A fresh `1280px` DEV session verified the directory guide and `ALLOWED` detail with no Dialog, horizontal overflow or browser warning/error; prior desktop and `390 × 844` checks covered the remaining result examples and compact hierarchy. This remains MOCK evidence over the fixed Audit projection, not a new filter, entity reverse lookup, LIVE mutation or authorization conclusion. |

Shared table-query density is fixed at source/embed `c7727f24b`. The persistent
desktop search control now stops at `320px`, matching the existing table-loading
skeleton instead of allowing every collection query to grow to `440px`; the
existing small-container rule still consumes the available row width. The
complete frontend gate passed 80 files/2,112 cases plus eight export tests,
typecheck, lint, architecture, 234 theme-contrast pairs, 59 generated pages,
57 normalized segment files, unset/`0` production equality across 322 files,
synchronized embed and PaaS Go test/vet. Built-in-browser checks measured both
the User directory and permission-capability search at exactly `320px`, with no
document overflow or warning/error. This changes the shared visual density only;
query, filtering, paging and authorization semantics are unchanged.

The Access Analyzer and account-security-report LIVE renderers now bind every
data projection and in-flight result to the exact concrete client rather than
only Account and session revision. Source and synchronized embed are fixed at
`667327125d33b4a42ff62d200e9285bbdea12b72`. Replacing a client clears the old
Analyzer directory, Finding detail, report identifier, creation result and
report body in the same committed render; late list, detail, mutation and CSV
download completions cannot restore or save data into the replacement view.
Analyzer create/update/disposition and Finding archive/unarchive freeze the
exact target, expected resource version, complete input and request ID. A
transport/`503` unknown result blocks other writes and offers only an explicit
equal replay through the original client. A `409` performs the exact Analyzer
or Finding reread while preserving the user's draft, but never substitutes the
new version into the old command or resubmits automatically; a later confirmed
choice creates a new request ID. Security-report generation applies the same
original-client/original-request rule, while retaining the fixed create,
read-by-ID and download-only surface with no LIVE directory. A credential
`401` clears sensitive projections, `403` never falls back to MOCK and `404`
does not expand object existence. The two focused files pass 26 cases; the
complete frontend gate passes 63 files/1,145 cases plus three normalization
cases, typecheck, lint, architecture, 228-pair theme styles, 47 generated
pages, 45 normalized segment files and 259-file embedded equality. Full
repository Go test/vet also pass. Real DEV at desktop, `390 × 844` and
`320 × 720` keeps one H1, zero Dialogs and exact viewport/document/body widths;
the 320px Analyzer tablist remains 236px wide with no overflow, and the browser
warning/error log is empty. The isolated MOCK routes remain available on 4317.
This accepts client ownership, idempotent UX and responsive presentation only;
real-IAM mutation/browser and installed-release acceptance remain open, and
backend receipt authority stays with IAM.

The LIVE Role detail now reads the fixed IAM-006 immutable trust-version
directory from source `c53abadc98b28a192ec676bf279a0b6c52343ce2`. The tab is
lazy: stable Role facts and controls render first, and only its own table uses
loading feedback. Each response is rejected unless Account, Role, opaque
continuation, order and every canonical SHA-256 document digest agree. A
version opens read-only in the content area rather than a Dialog; historical
documents cannot be selected as current because no such mutation was added.
The Role workspace is keyed by Account and session revision, so an old session
cannot leave trust data mounted for a replacement credential. No trust update,
cross-Account principal, service-trust inference or MOCK fallback is introduced.
Source and synchronized embed are pushed at `9acdda9e5`; the complete
58-file/981-case frontend suite plus three normalization cases,
type/lint/architecture/228-pair style gates, 42-route export and full repository
Go test/vet passed. Real-IAM browser and release acceptance remain separate;
exact semantics are owned by
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md).

The same LIVE Role detail owns the fixed mandatory permission-boundary read and
mutation lifecycle from IAM source
`c53abadc98b28a192ec676bf279a0b6c52343ce2`. Stable Role facts remain mounted
while only the boundary value loads or retries; strict parsing rejects a
mismatched Account or Role, unknown fields, invalid resource version,
noncanonical policy reference, non-lowercase SHA-256 digest and non-concurrent
write outcome. A null Role boundary is rendered as “no permission ceiling; role
assumption closed,” never as an unlimited ceiling or a generic missing setting;
a read failure stays unknown and cannot be converted into that null state. The
inline editor is controlled by the exact server-returned set/remove
capabilities, loads a fresh tenant policy directory only after opening, and
freezes policy version, boundary revision and request ID across review. A `503`
keeps the exact original command for byte-for-byte retry; a `409` rereads the
Role, boundary and eligible policy directory before requiring a new review; an
acknowledged write followed by failed readback is labelled applied and retries
only the authoritative read. No Dialog, optimistic success, inferred grant or
new backend error is introduced. The isolated MOCK remains available and keeps
the same fail-closed invariant: a Role may be created without a boundary, but it
cannot issue a new preview session, and removing the boundary cannot turn an
existing preview session into an unbounded one. Distinct User-boundary null
semantics are unchanged. Read-only source/embed began at `2febfb268`; the
complete GET/PUT/DELETE content-area workflow and synchronized embed are pushed
at `f366cdcd7`. The focused 221-case run and complete 58-file/995-case frontend
suite plus three normalization cases, type/lint/architecture/228-pair style
gates, 42-route export, 233-file embedded equality and full repository Go
test/vet passed. The DEV MOCK Role detail retained its inline editor with no
Dialog or browser warning/error. Real-IAM browser and release acceptance remain
separate; exact Role-boundary semantics remain owned by
[FEAT-IAM-010](iam/FEAT-IAM-010-console.md).

The Profile-driven Action selector now keeps its existing fail-closed statement
compatibility boundary visible instead of communicating it only through disabled
controls. It reports how many Actions can share the current resources and
conditions, and each incompatible row names whether resource shape, prefix
support, exact-instance targeting or an existing condition requires changing
the statement or creating another. These reasons are derived only from the
already-read Profile and are memoized across search, selected-only filtering
and pagination; no Action family, product resource, IAM wire or authorization
result is invented. Source and synchronized embed are pushed at `3ffca742`.
The 99-case LIVE account-access renderer file, typecheck/lint, architecture and
228-pair style gates, 42-route export, 233-file embed equality and UI-host Go
test/vet passed. Desktop and `430 × 900` DEV showed the count and row reason
without a Dialog; viewport, document and body width remained 430px.

Application hosting owns a query-addressable resource-detail surface rather
than sending its resource row back to an undifferentiated directory. The
same-path transition retains the shared console frame and immediately renders a
stable application locator, title region and return action; only the
product-data region changes, so it does not open a Dialog or replace fixed
content with a page-wide skeleton. The scene carries the Application directory
source explicitly instead of forcing the renderer to infer it from
`resources: []`. Preview and LIVE now share the same directory information
architecture, compact table and content-area detail transition. Preview remains
visibly labelled as an isolated local fixture and states that its rows and one
disabled review window are neither a server-side collection, secure cursor nor
authorization result. LIVE never falls back to those rows. The separate
exact-read snapshot mirrors only the fixed
`GET /v1/applications/{applicationId}` response: `apiVersion`, `kind`, public
metadata, tenant scope and the strong response ETag. The current Account comes
from the authenticated identity; the browser never offers an Account or tenant
selector. A `200` state renders that returned Application, while `403` removes
the name, tenant metadata, Deployment and tag actions and explicitly refuses to
confirm whether the requested identifier exists. A `503` state likewise keeps
the stable locator but discards stale product data and offers only an equal
re-read of the same identifier. Neither state performs local policy evaluation
or upgrades directory visibility into authorization. Product-owned Deployment
and tag workspaces mount only after a readable Application. The isolated preview
then adds the product-owned tag snapshot, its ETag and an explicit mapping for
the one `resource.tag/environment` condition declared by the current MOCK
Profile. Other resource tags remain visibly outside that Profile. Its new
content-area workflow deliberately does not reuse the batch metadata editor:
one set/update or delete command owns one tag key, one review and one simulated
ETag advance. Review shows the exact resource, current version and old-to-new
value, warns when `environment` can change later IAM decisions, and states that
tags are searchable plain text rather than a place for secrets or personal
data. Invalid public PaaS label keys/values remain in the editor with focused
field feedback; draft-leave protection remains shared. The component identity
is the resource ID plus authoritative input ETag, so a server version change
replaces only this local workflow without an effect-driven synchronization
render. Unknown query identifiers and absent snapshots still fail closed.
Policy authoring never mutates persisted resource tags, and the MOCK apply never
calls a backend, changes a real resource or invents Audit proof. The workflow
now adopts the exact fixed candidate `e9ea19e65` as UI contract evidence without
claiming LIVE integration: review names `paas.application-label.set` or
`paas.application-label.delete` and the strong current ETag used by `If-Match`;
the simulated terminal result exposes only the returned Operation's safe
identity, Action, state, target, requester, completion time and replacement
ETag. It does not surface idempotency fingerprints, request digests or an
invented Audit event ID. LIVE will distinguish no-change and idempotency
conflicts, reload before retry after a 412 version conflict, and never invent a
422 branch. A collapsed MOCK-only response selector now proves those recovery
rules without cluttering the default success path: no-change, idempotency
conflict and denial offer no blind retry; a 412 replaces the reviewed snapshot
and ETag and requires a newly confirmed request identity; IAM unavailability
and response loss retain the original intent for an equal safe replay. The
backend SHA remains a fixed candidate until its independent CI is registered,
so no LIVE adapter consumes it yet. Source and synchronized embed are pushed at
`2ea35d477`. The complete
57-file/927-case frontend suite and three export-normalization cases,
typecheck/lint, architecture and 228-pair style gates, 42-route static export,
233-file embed equality and UI-host Go test/vet passed. Fresh desktop and
`430 × 900` DEV walked view → edit → stale-version response → refreshed review
→ newly confirmed terminal result with focus restoration, no operational Dialog
and viewport/document/body width all 430px; a fresh validation tab emitted no
warning or error. The original long-lived DEV tab still retains historical HMR
translation errors from before the message catalog landed; they are not
current-runtime evidence. This is application-side MOCK UX evidence, not real
resource-tag mutation, backend CI or authorization acceptance.

The Application client now consumes two fixed product boundaries. Exact read
continues to use `0f06607398f643311c5a284cf0867e931ed33d9b` at
`/api/paas/v1/applications/{applicationId}`. The directory follows the bounded,
authorization-filtered contract introduced at `53dc915ef` and hardened at
`71c7882b4`: `GET /api/paas/v1/applications` accepts only an optional opaque
`after` cursor, returns at most 50 strictly ID-ordered Applications from one
tenant and may return an empty `items` window with `nextAfter`. It has no client
Account selector, total, page number, page-size selector, search, filter or sort
contract. Every previous/next navigation performs another product-side read and
authorization pass; the browser never treats a cursor as a permit or raw
resource ID.

The strict adapter rejects invalid cursors before I/O and parses both directory
and exact-read responses fail closed. Application constants, public metadata,
TENANT scope, positive safe resource version, ordered contract timestamps,
bounded safe labels, per-window tenant consistency, strict ID order and
canonical continuation shape are required. Exact read additionally requires the
route/body identity and a strong ETag equal to the resource version. Unknown
fields, raw sensitive label material, a malformed or looping continuation,
cross-tenant page, duplicate/unordered resource, or weak/missing/mismatched ETag
becomes unavailable data rather than a partial success.

The directory frame, title, boundary explanation, fixed columns and cursor
footer render independently of the asynchronous page. A polite status and the
row-region skeleton reserve the final table geometry immediately, so the page
never passes through an empty card or page-wide placeholder. The request
identity is
the repository reader, cursor and explicit retry revision; current loading is
derived from that identity rather than synchronously reset by an effect. Cursor
history and the cross-window tenant guard are owned by that reader identity: a
new authenticated reader immediately restarts at the first authorization window
and cannot send a predecessor's opaque cursor or inherit its tenant guard. A
completed window is retained while opening and returning from a same-path
Application detail under the same reader, but previous-window navigation re-reads
it and therefore re-authorizes it. A cross-window tenant change fails closed.
Exact detail is independently keyed by reader, resource ID and retry revision;
changing identity or target immediately removes the predecessor's name, tenant,
ETag and version while retaining only the stable detail frame and regional
loading feedback. `400`, `401`, `403` and service/protocol failure stay distinct:
an invalid continuation restarts at the first window, forbidden does not reveal
whether resources exist, and failure never reuses stale or MOCK rows. Exact
detail keeps distinct forbidden, absent and retryable states. Product-owned
Deployment and tag MOCK workspaces remain isolated and mount only for the
preview's readable snapshot; LIVE does not invent those write contracts.

Source and synchronized embedded assets are committed at `d784f4e5a`. The
complete frontend suite passed 63 files/1,128 cases plus three
export-normalization cases. Typecheck, lint, architecture and 228-pair
theme-style gates passed; the production build generated 47 routes, normalized
45 segment files and matched all 259 embedded files, and complete repository Go
test/vet passed. Desktop and compact `390 × 844` DEV exercised fixture directory
→ exact detail → return with viewport, document and body widths equal, no Dialog
and no browser warning/error. This accepts a strict client for the fixed
directory and exact-read contracts plus a clearly isolated MOCK UX preview. It
does not claim browser-side policy evaluation, a resource-existence oracle,
completed Deployment/tag integration, the IAM branch's independent CI/release
acceptance or a full-stack LIVE browser release.

Same-path detail-query tests retain encoded IDs, draft-leave protection and
replace semantics without a Next page-tree navigation. Real static deep links
and browser back/forward observations belong to the
[User-boundary evidence](iam/FEAT-IAM-010-console.md).
The one-click DEV MOCK entry still returns to the requested User directory.
The normal DEV preview remains independent. ContentPage and PageSkeleton own
the shared transition behavior. Accepted navigation renders the destination's
stable frame immediately and reserves only unresolved data regions with
shape-matched skeletons; a feature must not replace an unchanged Card, toolbar
or page parent merely because one child read is pending. The content context
Header is the sole owner of route and page-read progress. The global Header
reports only work that it owns, such as loading the product directory, and must
not duplicate content-route progress. The committed URL and business selection
remain Next-owned until the real page transition completes. An immediate
provider projection reuses only an authoritative preview or managed snapshot
and cannot create data or authority. A true managed-service cache miss retains
the destination structure plus regional loading feedback instead of inventing
an empty success scene.

The IAM service-authorization directory now follows the same addressable task
contract as the other content workspaces. The Role collection dispatches
`/console/access/service-authorizations/` instead of retaining an inline-open
flag; the service-authorization renderer alone owns its remote data and local
detail state. Its LIVE relation directory, cursor-page cache, platform-template
directory and selected detail are owned by the exact client adapter instance,
not only by Account ID or `sessionRevision`. The provider may replace that
adapter while retaining the authenticated Session revision. Such a replacement
therefore keeps the fixed heading, responsibility explanation, tabs and query
controls, immediately removes the former client's rows or detail, and shows a
data-region skeleton until the new client resolves. A late result from the old
client cannot repopulate the new surface, and a forbidden replacement cannot
recover the former data. Query and filter preferences remain local operator
state rather than being treated as authorization evidence.

Direct parsing keeps the independent Service authorization navigation item
selected. Its collection heading has no synthetic Role parent/back control;
only nested relation and template details return to the service-authorization
directory. The DEV MOCK entry returns to the requested deep link after its
memory-only session is re-entered. The page observes templates, Account
authorization relations and exact binding history;
it does not turn an ACTIVE template into consent or expose a generic IAM bind /
unbind form. Those writes remain owned by the corresponding product-resource
workflow. The shared header now treats an accepted route change and an internal
content-area return as different focus events: a changed navigation key focuses
the destination H1 once, while a nested return restores the control that opened
the detail and is not overwritten by the unchanged route key. The service-
authorization renderer records the same intent atomically with its local view,
so forward transitions focus the new title and reverse transitions restore the
template, observation, review or Account-relation trigger without timers.

Source `4fe5c2be3` and synchronized embedded assets `dfb99958c` originally fixed
the service-authorization boundary. The real DEV browser at `4319` exercised
User → Service authorization route changes, directory → template → directory,
template → observation → template, template → review → template and Account
relation → observation → directory. Route changes ended on the destination H1;
every reverse transition ended on its original trigger after a settling
interval, with no stale nested heading or Dialog.

The shared navigation tests exercise all service and administrative routes
independently of their display order. The six affected suites passed 141 tests,
including searches, keyboard navigation, directory failures, and transitions
to authorized workspaces. The combined production export and embedded assets
matched byte for byte. Rebuilding the standalone console from the same sources
left its 174 assets unchanged.

On 2026-10-22 the same maintained `4317` preview extended that inspection
through all eleven entries exposed by Products and services: Region,
Application hosting, PostgreSQL, MySQL, Elasticsearch, RabbitMQ, DevOps, IAM,
Observability, Log Service and Audit. Every launcher selection closed the
directory before the destination was exposed, rendered one destination H1,
left no Dialog or horizontal document overflow, and kept the fixed service
frame available without a whole-content skeleton. PostgreSQL alone exposed
two local busy regions while its product heading, product navigation and
getting-started content remained mounted; that is a data-region load, not a
page replacement. The IAM User title actions also retained the exact same
desktop rectangles before and after selecting one User: `More actions` and
`Create user` both remained 106×32 pixels at the same X/Y coordinates while
only selection status and command availability changed. User, Group, Policy,
Role and AccessKey directories each rendered the shared page status, page-size
selector and previous/next controls with one table and no horizontal overflow.
The account menu's tenant, theme/language and account-action sections shared
the same transparent surface, inline inset and full-width separators. These are
isolated-MOCK presentation and interaction observations only. They neither
prove a latency service level nor replace the independent LIVE IAM and product
runtime gates.

The final closure rerun used pushed source and synchronized assets at
`369482c2a`. `npm run check` passed 79 frontend files / 2,073 cases and all
eight Node export-boundary cases, including typecheck, lint, architecture and
theme-style gates; the production export again produced 59 pages, normalized
57 segment files and matched all 324 embedded files byte-for-byte. PaaS UI Go
test and vet also passed. A fresh in-app-browser entry to the retained `4317`
preview reached the Dashboard, opened PostgreSQL from Products and services,
and switched IAM User → Group without a whole-page busy region or loading
placeholder; destination URLs and H1s changed and the launcher left no Dialog.
The corresponding real-IAM Role-recovery evidence and exact-source CI terminal
remain owned by FEAT-IAM-010/011 at IAM evidence commit `ae284497b`; this UI
rerun does not broaden that accepted slice into the full IAM matrix or a signed
release.

These gates do not establish a universal click-latency budget, a new whole-repository
or PostgreSQL runtime regression, a new APISIX installation/upgrade, or complete
IAM acceptance. Earlier live User-boundary evidence retains its named source
and is not inherited as a new backend acceptance result.

| IAM AuthorizationProfile candidate diff preview | The isolated product-onboarding review now compares the current catalog declaration with a visibly synthetic candidate in its IAM-validation stage. It fixes both immutable references and reports only structural declaration additions, removals and changes across product/calling-service and the complete Action shape; invalid revisions, duplicate Actions and cross-product candidates fail closed. Revision order, digest and diff counts never become an expansion/reduction, identity-impact, Allow/Deny, migration, PEP, approval, rollback or publish conclusion. No upload, save, ACTIVE or publish control exists, the entry stays absent from LIVE and no repository write occurs. The three-column table mounts only the current 10-row page; a 1,202-change behavior case proves pagination, while desktop and `390 × 844` checks show no Dialog, overflow or browser warning/error. Source and synchronized embed are pushed at `6314911b2`; 197 focused cases and the complete 62-file/1,047-case frontend suite passed with three normalization tests, type/lint/architecture/228-pair style gates, 45-page export, 43 normalized paths, 249-file embed equality and repository Go test/vet. Exact exclusions remain owned by [FEAT-IAM-010](iam/FEAT-IAM-010-console.md). |

### Retained shared UX and earlier named release evidence

- Live user and tenant cursor actions own their repository reads independently:
  user paging does not reload the current identity, tenant directory, policy
  directories or preview graph, and tenant paging does not reload the user or
  policy directories. The full refresh remains the explicit owner for related
  identity, capability and preview-workspace changes. A regression verifies the
  exact call boundary and signed cursor handoff for both directories; paging is
  never used as an implicit whole-account refresh.
  The policy-directory revision verifies all/preset versus custom-only columns,
  category/filter semantics, retained view context, and actual policy modification
  timestamps. All four creation methods are exercised through reviewed saves
  into the isolated preview store, with no live IAM calls. Tests cover required
  resource tags, selection retention, mode retention and refusing lossy feature
  conversion. Empty drafts from all four entries, cleared feature selections and
  incomplete tag conditions remain editable after JSON round trips; malformed
  or unrepresentable JSON remains intact. A browser check reproduces the reported
  template-selection/empty-JSON sequence and verifies all three alternate tabs
  are clickable without changing the draft or producing warning/error logs.
  Browser checks verify all four entry routes, tag-error correction,
  JSON projection, edit/review/return and discard protection. Chinese/English
  checks at 1475 x 866 and 360 x 800 cover the chooser, light/dark/mixed surfaces,
  and table-local horizontal scrolling with no page overflow. Project permissions
  remain unavailable. The shared catalog-driven author supports only exact
  Profile-declared trusted request and resource conditions; the revision-5
  resource-tag example remains isolated MOCK until its backend gates are green,
  and tag mutation is not part of policy authoring. The separate four-method
  resource-tag preview now scopes its request-tag omission to that isolated
  MOCK and directs catalog-driven behavior to the selected product Profile,
  rather than implying a platform-wide limitation. No external authorization
  was created or changed.
  Header/shell and appearance regression cases pass, including
  immediate directory content without a dimming stage and retained compact-panel
  dismissal, shared-trigger Enter/Space activation, expanded/panel semantics and
  selection/closure focus restoration.
  Three static-export normalization tests, type checking, lint,
  architecture and semantic-style gates (228 contrast pairs across light,
  mixed and dark workspace/shell surfaces) pass. Theme tests prove saved preference
  restoration, cross-tab synchronization, live system changes and draft
  preservation. Browser checks cover light global navigation, product directory,
  search, scope/account/message popups, a native IAM dialog and portalled
  table filters, plus 360px Chinese/English theme controls without page overflow.
  Directory checks at 1468 x 866 and 360 x 800 verify full-viewport coverage below
  the Header, opacity 1, no entrance animation or dimming overlay, search focus,
  repeated trigger/X closure and background isolation. Chromium checks on
  platform and isolated enterprise sessions confirmed that compact product and
  account menus share the same opaque surface, shadow and radius, switch with
  one press and leave the workspace at its original brightness. At 360 and
  390 CSS pixels, checks covered touch dismissal over a member row, keyboard
  focus return, a retained department draft and a single visible mask when
  inspecting tenant details from the properties drawer. The preview verified
  region, notifications, search, the full directory and a portalled quota
  picker whose first Escape leaves the installation drawer open.
  Account sections are browser-verified in light, dark and mixed with matching
  muted small-text/regular labels, shared 16px padding and full-width 1px rules.
  Desktop and 360px Chinese/English
  layouts retain one panel surface, aligned labels, bounded menu rows, danger
  text for logout and Home/End/Escape focus behavior.
  Shared product/region triggers are browser-verified with equal 40px height,
  14px/600 text, 18px icons and 14px chevrons in light, mixed and dark themes.
  Their outer groups share the Header's 63px content height; both button tops
  measure 11.5px and text tops 21px. The group, button, icon, visible label and
  chevron centers remain aligned at 31.5px in closed/expanded states, all three
  themes, English and Chinese, and the checked 360–1468px responsive widths.
  English layout checks at 1468, 1100, 1000, 720, 620, 420 and 360px retain
  bounded controls without page overflow; the 96px compact region entry fits
  its English label with padding. Chinese checks include the 421px compact
  boundary and 360px directory. Resize retains one region popup; selection,
  Escape, repeated product-trigger closure and X closure restore focus.
  The checked local browser interactions return no warning/error logs.
  The compact information-flow revision shares a 56px desktop context bar
  across collections, details and creation flows. The public ContentPage owns
  one persistent title/return frame; feature metadata updates that frame and
  only contextual actions use a provider-preserving portal. Regression tests
  retain the same title and parent elements through loading and registration,
  prove draft input causes no title-frame commits, and check that the return
  action still reads the latest draft. Loading-state tests prove static global
  Header controls do not rerender or duplicate progress when isolated
  content-route feedback starts or stops. Browser checks
  verify the equal 56px context bars for users and federations, detail and
  creation return controls, immediate route acknowledgement and destination
  frames whose unresolved regions reserve their final geometry immediately,
  one progress line in the content Header, and current-draft leave/cancel
  protection without creating an account. Sidebar checks retain a 56px header with one complete
  localized product name for application hosting, no generic navigation caption,
  and the IAM identity/permission groups. The shell/scene suites cover the
  Chinese/English identity and navigation behavior. No new warning/error logs
  were reported for the navigation journeys above. These are
  render-isolation and UI checks, not a GPU/compositor trace or a claim of zero
  browser paints. Pending navigation hides outgoing actions
  immediately, cancellation restores the existing draft, and returning to a
  visited collection restores its scroll container position without retaining
  the old page DOM. User and policy queries survive detail navigation; user
  batch targets are intentionally cleared. Public collection toolbars provide
  one keyword query, disclosed structured filters, removable active criteria,
  independent query/filter clearing and explicit empty-result reset. The same
  composition is used by IAM directories, resources, operations, log search
  and full-page messages; compact message read choices remain text controls.
  Browser checks at 1468 x 866 and 390 x 844 cover the primary/child detail,
  user directory, criteria retention, page-level create-user return confirmation,
  light/mixed/dark and Chinese/English controls. Narrow pages retain bounded
  content and table-local horizontal scrolling. Resource keyword matching,
  failed-operation filtering, message keyword matching, and combined trace/topic
  log filtering are also verified. After a complete reload, these journeys
  produce no new warning/error logs; transient Turbopack CSS hot-update errors
  during source editing are not treated as runtime or production evidence.
  The visual refinement is browser-checked at 1475 x 866 and 360 x 800 across
  user/policy tables, identity details, group dialogs and member selection,
  the dashboard, resources, operations, messages and user creation. Checks
  include light Chinese, dark English and mixed English surfaces; 40px table
  headers, neutral classification, readable object/metadata hierarchy,
  selected/mixed checkboxes, visible eligibility and stable More-trigger focus
  after cancelling an association dialog. A 1477px desktop selection check
  measured zero horizontal movement for both fixed Header commands: Users kept
  More/Create at x=1239/1349 and Policies kept More/Create at x=1200/1310 while
  selection count and Clear appeared to their left. The compact user and Transfer tables
  scroll locally without widening the 360px document. Wizard checks preserve
  required-field errors, page selection counts, opaque footer and guarded
  cancellation; the temporary draft was discarded without creating an account.
  Fresh-reload message checks verify full expanded content and read-state
  feedback without new warning/error logs. Shared control tests cover required
  semantics, classification/status distinction, controlled paging and dialog
  focus return; existing large-candidate and batch/permission gates remain.
  All 970 frontend tests and three static-export normalization tests pass,
  alongside TypeScript, lint, architecture and 228 theme contrast checks.
  All 233 generated production files from 42 static routes match the Go-embedded export, and Go UI
  tests and vet pass. Tables, forms, dialogs, choices,
  feedback, tabs and metrics use the public controls and shared composition
  described above; source-provided data is not mistranslated as interface copy.
  Policy details keep Associate users / groups / roles directly available at
  desktop and phone widths. Edit, Copy as custom policy and Delete share one
  secondary menu. The same component serves live roles, own sessions and IAM
  workspace collections and details. Each feature owns its permission checks,
  disabled reasons and destructive classifications.
  Extended IAM tests cover group membership, inherited permissions, policy
  editing/version/association invariants, provider-role dependencies,
  enterprise visibility and ungranted member import, one-time MOCK secrets,
  disabled-before-delete keys, reset isolation, safe reports, all registered
  bookmarkable IAM subroutes and IAM navigation independent of PaaS reads.
  Account-identity regression cases prove the owner summary is independent of
  administrator grants, unknown facts remain unknown, and access methods do
  not imply permissions. RootIdentity is absent from the user table, select-all,
  group candidates and ordinary policy/credential/lifecycle commands; forged
  owner IDs are rejected by both batch and workspace transitions. Ordinary-user
  group membership and user-to-group detail navigation remain covered. These
  checks do not establish live external-provider mutation behavior or final Matrix
  resource authorization; live Matrix group-management evidence is described
  below.
  The fixed live IAM projection now replaces built-in-role inference with
  direct, revisioned USER policy attachments and independent tenant/platform
  policy metadata directories. `iam.account.read` and `iam.account.create`
  remain independent navigation and action capabilities: a reader can reach the
  tenant directory without being offered account creation. Tenant rows retain
  the approved object-name navigation instead of an operation column; the
  content-area account detail exposes status and root-credential recovery only
  from their exact per-account capabilities, explains stable restriction
  reasons before a dead-end click, and requires an impact review before either
  mutation. The protected installation account and a manageable preview tenant
  were browser-checked in light, mixed and dark themes without changing either
  account. RootIdentity entries returned inside `UserList` now invalidate the
  whole live scene rather than entering ordinary-user selection. Focused
  contract and renderer verification includes new-user default deny, missing platform metadata,
  403 section degradation, non-authorization failure closure, stale policy
  reselection, exact attach/revoke revisions and preservation of the explicit
  MOCK workspace. This is management-plane evidence only; it does not claim
  policy documents or final effective authorization from a directory response.
  A live user selection now replaces the directory immediately with a stable
  detail frame built from the directory's already verified identity. Only the
  exact-target region uses a local skeleton while the dedicated `UserAccess`
  route resolves; no write affordance appears before exact capabilities, and
  failure retains the read-only identity context with an in-place retry. The
  global shell and directory provider do not own that request's loading state.
  The user header pairs the display name with the IAM state and keeps the
  login and owning account visible. Identity details disclose the stable ID.
  The default Permissions tab shows direct policies and the permission boundary.
  Access keys load on opening their tab. Sign-in and security groups password
  reset, account status and irreversible removal. Each tab has a direct URL.
  Profile edits change only `displayName` with optimistic resource-version
  concurrency. Access methods and credentials cannot be inferred from user status. Irreversible
  deletion stays unavailable while IAM reports `TARGET_MUST_BE_DISABLED`; once
  available, the user must type the immutable login name after reviewing the
  retained identity and resource effects. The client accepts only the strict
  non-secret deletion receipt. Target-read failures remain local and never
  fall back to MOCK or distinguish forbidden, cross-account and absent users.
  Focused transport and renderer tests cover exact paths and payloads, closed
  capability parsing, immediate loading feedback, profile revision handling,
  the disabled-before-delete gate and typed acknowledgement.
  Four user-directory integration journeys and ten batch transaction cases
  cover no-selection and current-page/mixed selection, filter/page clearing,
  primary/self protection, additive associations, stale/invalid target atomicity,
  shared deletion cleanup, review/cancel, duplicate-submit suppression,
  failure/retry, locale-preserved review and live single-user fallback. The
  desktop MOCK browser check at 1468 x 866 verifies the removed operation
  column, selection-driven menu, disabled explanations and group append/review;
  the original membership and grants remain intact. The synthetic membership
  added during that check was removed. Batch writes remain preview-only.
  The group directory is now an action-free locator: Preview shows its complete
  local membership sample and direct-policy counts, while live pages show only
  aggregates explicitly supplied by IAM. Edit, delete and relationship changes
  live in the selected group detail; member rows no longer duplicate a trailing
  operation column, and the empty state no longer suggests that RootIdentity
  can join a group. Shared small-directory and policy searches defer list
  calculation from the controlled input update so large preview policy sets
  do not put synchronous filtering work on the keystroke path. The fixed live
  group slice uses exact capabilities and stable relation IDs, keeps the
  signed opaque continuation inside the strict transport boundary, performs no
  N+1 user lookups and never presents one-item relation commands as atomic
  batch writes. The adapter accepts only the fixed bounded `ic1.` shape,
  verifies stable ID order within a returned page and never compares the
  continuation to resource IDs; application and presentation layers only pass
  it back unchanged.
  Group detail now renders its stable identity, metadata and direct-policy
  facts as soon as the exact group read succeeds; it does not wait for the
  membership relationship page. The member region uses the shared public
  `TableSkeleton`, keeps its loading/failure/retry state local and disables
  relationship-changing actions until the member facts are ready. A failed
  member read therefore neither blanks the group object nor reloads its exact
  object route when the user retries.
  The focused group-contract regression has 214 passing tests across the HTTP
  adapter, live/Preview renderers and isolated workspace repository. A desktop
  browser check on the existing 4317 DEMO verified the shared group detail and
  immediate add-member dialog without submitting a relationship change. The
  complete frontend gate, static export, 213-file Go embed comparison, Go UI
  test and Go vet all pass for this slice.
  The policy directory combines independent kind/service/action-type/resource-
  scope filters with localized keyword search, sorting and pagination. Page
  context survives list/detail navigation in the current account session;
  filter keystrokes remain local instead of updating the console shell.
  Shared policy-specific compositions own the service summary and inline
  operation explorer, structured differences, diagnostics, resource selection
  and association review. Summary and operation rendering are paginated;
  only the selected service expands to operation rows. Allow/Deny groups retain
  their independent statement branches and the source wildcard rules. All
  controls continue to use the public UI and theme tokens.
  The strict preview parser remains the single validation authority; bounded
  diagnostics distinguish blocking errors, broad-access warnings and structural
  duplicate suggestions, with navigable statement paths. Action granularity
  comes from the explicit catalog, not read/write/list classification. Each
  operation also declares supported conditions. The same capability definition
  limits resource service/type choices, enables compatible conditions and
  blocks unsupported drafts without deleting their restrictions.
  Interaction and domain gates prove preservation of independent filters and
  pagination, inventory selection without overwriting manual resource patterns,
  tag-mode/JSON restrictions, unsupported-draft retention, additive batch
  association atomicity, confirmation before mutation and failure/retry.
  Removal review explains surviving direct and group paths. Version review
  identifies affected subjects and boundary references separately from grants,
  while comparing changed statements rather than asserting effective access.
  Service exploration was verified in Chinese/dark and English/light at
  desktop and 360 x 800. Compact tables present labelled vertical entries;
  the measured table width/scroll width was 292px and page width was 360px.
  Opening a low-positioned service reveals its heading; return preserves the
  search/page and restores the originating service's keyboard focus. A local
  create/review/save/detail journey retained two `logs:search` statements with
  separate synthetic resource/IP restrictions plus a `logs:delete` deny.
  Exploring review details did not submit the form; only explicit Save created
  the unassociated MOCK record. Its saved JSON was unchanged, the temporary
  record was removed, and original language/theme preferences were restored.
  The checked browser journey returned no warning/error logs. These checks
  prove the supported UI/model contract, not a live authorization or performance
  guarantee.
  Browser verification covered Chinese/dark and English/light, 1280 x 800 and
  360 x 800 layouts, tag-policy creation/association, edited conditions,
  semantic review, save, cancellation and default-version rollback. Desktop
  differences appear side by side, compact differences stack, and full JSON is
  disclosed on request. At 360px the dialog measured 344px, its scroll width
  342px and document width 360px. Cancel restored the original trigger;
  successful rollback restored focus to the version-list region after the
  trigger disappeared. A clean-tab edit/save/rollback journey returned no
  warning/error logs. Intermediate source hot reloads can reset the intentionally
  page-local preview session; no persistent credentials or draft storage were
  introduced. These checks validate the bounded MOCK experience, not external
  syntax compatibility, live authorization or an INP performance target.
  The 2026-09-09 policy-lifecycle increment additionally proves unsupported
  restriction rejection without stripping the draft, lossless multi-statement
  handling, immutable names, description-only edits without new revisions,
  independent copies without inherited associations, the five-version limit,
  protected defaults, immutable revision contents and revision IDs that are
  not reused after deletion. Historical inspection does not activate a version;
  rollback confirmation presents the current and target documents with direct
  association impact. The semantic document viewer is shared by details and
  history; the public Dialog owns normal/wide sizing through theme tokens.
  Browser checks exercised content save, history, rollback and nondefault
  deletion, Chinese/dark and English/light presentation, desktop side-by-side
  comparison and stacked comparison at 360 CSS pixels. The compact dialog
  measured 344px with zero dialog/page horizontal overflow, an in-viewport
  footer and Escape restoring the version trigger. Detail navigation brings
  its toolbar into view without losing heading focus. No browser warning/error
  logs were returned during that local policy-lifecycle journey.
  Policy creation now uses the bookmarkable content-area `create-policy`
  route; copy and content edit share the same three-step workflow. The modal
  authoring path is removed. Interaction/domain tests prove multiple-statement
  visual/JSON round trips, ordering/removal, preservation of unsupported and
  non-representable drafts, template confirmation even after returning to an
  earlier step, localized validation, immutable edit names, metadata tags,
  cross-category selection retention, atomic creation/associations and
  failure/retry without a partial save. Capacity recovery explicitly nominates
  a nondefault revision and atomically replaces it only on successful save;
  defaults and original history remain unchanged after failure. The public
  TagEditor is shared with user creation, and policy association pages reuse the
  same bounded Transfer and Wizard compositions as the authoring workflow.
  Browser authoring checks covered Chinese/dark and English/light, creation
  with both user and group associations, saved tags, details, step navigation
  and explicit draft discard. At 360 CSS pixels there was no page-wide or
  content-element horizontal overflow. The English review footer measured
  73px high with all three actions aligned and visible inside the viewport.
  Shared Transfer labels now stack the name and description instead of
  squeezing both into a horizontal row. Desktop verification used 1280 x 720.
  A source hot-reload emitted a missing CSS-chunk error in the dev client;
  after a complete reload the checked route/step/cancel journey returned no
  warning/error logs. Parallel test runs under concurrent development or build
  load can exceed a long-input wizard test's five-second harness timeout. The
  final suite uses one worker and unchanged assertions/timeouts; longer fixture
  values in inventory/tag and condition round-trip tests use real paste
  interactions instead of redundant character-by-character setup.
  Neither observation is a new interaction-performance acceptance claim.
  Typed authoring now selects from 33 registered operations across the seven
  existing services, searchable by label/ID and filterable by access level.
  Structured resource rows retain tenant ownership, resource type, region and
  ID/prefix; account-level actions cannot silently widen an incompatible
  specific scope. Service replacement requires confirmation and retains
  conditions and other statements. IPv4/IPv6 CIDR, exact resource-tag and
  inclusive UTC conditions round-trip through visual/JSON/review/save.
  Unknown syntax, malformed or empty conditions and incompatible/cross-tenant
  resources block saving. The bookmarkable IAM policy-configuration route is a
  configuration review, not a policy-coverage or effective-access result. It
  inventories direct/group/Role/boundary references, local default versions,
  statement fields and condition-key presence without calling a policy evaluator.
  It explicitly labels backend PDP, session/credential truth, resource policy,
  product PEP and business execution as `NOT_EVALUATED`; changing an input removes
  the previous worksheet before a new local inventory can be generated. The
  superseded policy-coverage component, route and embedded export were removed in
  the same replacement; the route parser and Go static-server tests retain only
  the truthful policy-configuration URL.
  The expanded UI tests cover invalid local identities, input reset, direct and
  group references, boundary-document inventory, raw Deny declarations without
  prioritization, empty references, condition-field presence, locale switching
  and the absence of evaluator decision text. Changing source IP cannot turn the
  worksheet into an authorization result. Browser verification at desktop and
  `390 × 844` covered the Chinese/light worksheet; its scope cards change from
  four columns to one and the statement table becomes a labelled vertical card
  instead of horizontal page overflow. Generating a worksheet moves focus into
  its heading. The pure preview evaluator remains separately tested for the MOCK
  flows that still own it, but it is not imported by this page or release evidence.
  Visual validation now focuses and scrolls its error above the sticky footer:
  the measured compact error ended at 698px and the 73px footer began at 714px.
  Public FormField grid content aligns at the start, preventing an adjacent
  hint from stretching the input control.
  Local development and final Node gates used supported Node 24.19.0.
  The added IP dependency is pinned to 2.5.0; a scoped transitive js-yaml
  update removed the reported development advisory, and the full npm audit
  returned zero reported vulnerabilities. Source hot updates retained an
  older missing CSS-chunk log; no new warning/error appeared in the checked
  English/light journey after a complete reload. The unit harness still
  emits asynchronous act warnings from the existing Wizard, preferences and
  log-service tests; all tests pass, but those warnings are not a performance
  claim or suppressed by a longer timeout.
  Group creation now uses the bookmarkable two-step `create-group` route,
  replacing the combined metadata/member/policy dialog. Creation saves an
  empty group only; metadata editing never replaces memberships or policies.
  The group workspace owns reusable directory, detail, member-table and
  policy-table projections separately from its Preview adapter. It consumes normalized
  records and explicit action controls, disables mutating entries while a read
  or write is active, and renders the member-count column only when the adapter
  supplies an authoritative total. A focused interaction test proves that a
  live-style directory without that aggregate does not invent the column.
  Separate add/remove commands validate references and change one membership
  or direct policy attachment per independent intent, without presenting
  several requests as an atomic batch. Public Transfer controls retain the
  pending choice and distinguish an empty directory from an empty selection.
  Changes present the selected object and affected member count before
  confirmation, and failures leave the same choice editable for retry.
  Membership review shows the selected member once; policy review additionally
  identifies affected members. Removing a source
  warns that direct policies or other groups can still grant access.
  User policy rows now identify each granting group by name. User, group,
  policy and role references open their exact detail through an encoded query
  ID; unknown/unloaded IDs show an unavailable state rather than another
  object. The console transition boundary preserves query URLs, and sign-in
  retains the selected entity instead of returning to its directory. Query
  content never controls the redirect path or acts as authorization. A user's
  simulation entry retains the selected principal; an unknown principal is
  not replaced by the first available user.
  Domain and interaction tests cover empty-group creation, duplicate names,
  invalid references, one-item UX deltas, unloaded-member preservation, metadata
  isolation, reviewed policy/member changes, failure/retry, cancellation,
  locale-preserved drafts and precise cross-navigation. The real MOCK browser
  journey created an empty group, associated an existing policy, added a
  synthetic member, explained the inherited allow, removed the source and
  confirmed implicit deny. The test-only group was deleted; no external
  objects, real grants, users, policies or resources were deleted. Desktop
  English/light and compact Chinese/dark checks verified selection and review,
  no page-wide overflow at 360 x 780, bounded dialogs and visible footer
  actions. Back/Forward retained the selected user and full-reload sign-in
  preserved its query ID. Browser warning/error inspection after that final
  journey returned no entries. Header title and service navigation correctly
  identify the create-group workflow.
  Role creation now uses the four-step bookmarkable `create-role` route. It
  reuses public Wizard, Transfer, TagEditor, Select and Dialog controls and
  shared role-configuration fields. Trust, metadata, settings, attached-policy deltas and boundaries
  have isolated ownership. Role name and carrier are immutable; new roles
  receive no default grants. Boundary review shows the prior and proposed
  references and affected identity; policy details expose separately counted
  permission-policy and permission-boundary usage regions, while version impact
  and deletion protection cover both relationship types. Read-only principals
  cannot enter mutating role workspaces or the creation workflow.
  Pure-domain tests cover explicit account trust plus an exact `iam:assumeRole`
  grant, caller boundary restrictions, known workload principals, enabled
  provider/mapping requirements, atomic invalid-input rejection, immutable
  session expiry, current policy/boundary versions, deleted identities and
  individual revocation. Request condition time cannot extend a session.
  Interaction tests cover role creation, locale-preserved validation, draft
  cancellation, before/after account and provider trust review, reviewed policy
  and boundary changes, exact cross-links and preview session creation/revocation
  without changing the current login. Failed creation, metadata, trust, policy
  add/remove, boundary set/remove, settings, session create/revoke and role delete
  commands retain the relevant draft/review and the original workspace state.
  Retry changes only the owned fields. A pending metadata write proves duplicate
  and Escape dismissal prevention until the write settles. Local trust validation
  rejects an empty set before review; equivalent reordered sets cannot submit.
  The shared workspace dialog focuses the localized error and retains recovery
  controls. The public dialog includes native disclosures in its keyboard order.
  The local browser journey created a synthetic account-trusted role with a
  separate log boundary. Trust alone produced caller denial; attaching an exact
  assumption policy to the selected synthetic user allowed a preview session.
  Its log-search result identified only the role grant and boundary, not caller
  policies. Revocation then rejected the same session. The current login stayed
  preview-admin; no real credentials were issued. Chinese/dark and English/light
  checks covered desktop and 360 x 780 layouts. The compact boundary dialog
  measured 344px inside a 360px page with wrapping copy and visible actions.
  A complete reload cleared the session-only test role, policy and session;
  their old entity URL correctly showed unavailable instead of another role.
  The final role-list/new-role journey returned no browser warning/error logs;
  the preview was restored to Chinese/dark. No external objects or real grants
  were created, changed or deleted, and scan,
  payment and live security flows remained skipped.
  A separate local trust-edit journey verified empty-selection focus, explicit
  lin removal/chen addition, both complete JSON documents, and cancellation
  without a change. English/light confirmation changed only the synthetic role's
  trusted user; empty grants, no boundary and the 60-minute settings remained.
  Chinese/dark and English/light checks at 360 x 800 measured a 344px dialog
  inside a 360px page, with code-local sizing and footer actions fully in view.
  Keyboard Shift+Tab from the document disclosure reached the preceding control
  rather than jumping to Save. A full reload cleared the test-only role; the
  original two role fixtures remained. The restored Chinese/dark role directory
  returned no browser warning/error entries, and no external data was touched.
  A shared public unsaved-changes boundary now protects the user, group, policy
  and role content workflows. Eight component tests cover exact-once leave
  actions, save-in-flight handling, retry after interrupted traversal, native
  listener lifetime, language updates, forced unmount and focus return after a
  source popup closes. A Profiler assertion verifies dirty-field input and
  confirmation state do not commit the unrelated header. Navigation tests
  prove confirmation precedes the pending state, preserve replace/scroll and
  modified-click semantics, and delay accepted-visit callbacks. Four IAM
  workflow cases retain their distinct unsaved fields, including invalid raw
  policy JSON, with no partial command writes.
  The local browser journey verified sidebar, product-directory and search
  leave requests, native Back cancellation/resumption and Forward without
  manufactured history entries, plus sign-out cancellation and confirmation.
  Cancelled service navigation did not increment recently visited services.
  Appearance and locale changes retained the selected role
  principal. English/light at 360 x 800 had a bounded confirmation, wrapping
  copy and visible actions; Chinese/dark and the default viewport were restored.
  Warning/error log inspection returned no entries. Browser-forced or unsupported
  non-cancellable traversal and mobile process termination retain the limitations
  specified above; no draft storage or real credentials were added.
  Supporting-workspace regression adds sixteen cases: six action-classification
  cases and ten UI cases covering exact overview destinations, non-assessment
  security guidance, direct/group directory filters, localized policy metadata,
  key-state cancellation/deletion and isolated settings retries. Empty groups
  and boundaries alone are not
  displayed as grants. Existing enterprise tests prove visibility-constrained
  ungranted import, reference protection and session reset; report tests retain
  allowlisted fields without credentials.
  The browser verified overview-to-policy navigation and Back, matching user
  association details and localized shared controls. The superseded synthetic
  provider and User-SSO mutation flows are removed; current federation acceptance
  is owned by the external-federation readiness row above. Enterprise import
  exposed only the selected visible member, then the
  user directory showed the imported user without granting policies. The
  AccessKey experience now supersedes the earlier window: it first selects a
  non-Root User, then manages that User's keys inline, and removes one-time
  Secret material from the DOM after acknowledgement. Settings explicitly disclaimed real
  MFA/password enforcement/session revocation. Browser warning/error inspection
  returned no entries. Metadata code scrolling is labelled and keyboard-focusable.
  A full reload removed the acceptance-only enterprise member and key;
  the restored Chinese/dark overview showed the original two users, two groups,
  two roles. The federation pages remained explicitly planned and read-only, and the overview
  showed the single initial mock key. No reference-cloud state was changed.
  AppearanceProvider, LogServiceRenderer and Wizard tests still
  emit React act/suspension warnings despite passing; these test-harness warnings
  are not browser errors and are not silently suppressed.
  The documented IAM UX/MOCK subset has local functional acceptance. All
  authorization/session results remain diagnostics over synthetic data, not a
  production IAM or STS implementation or an accepted platform release.
  The separately documented slow-CPU performance work remains paused as requested.
  Browser verification opens every IAM workspace with no new console errors;
  group creation updates user-detail inheritance without another navigation
  reset. The content-boundary regression proves Header open/close does not
  invalidate the business renderer while region and locale updates still do;
  the IAM capability regression preserves permission changes without reacting
  to unrelated mutation pending state. Deferred-read Dialog tests prove opening,
  dismissing, failure and retry independently of data readiness. A 2,500-option
  Transfer test proves bounded available rows, full-collection search and
  retained off-page selection. Seven Transfer regressions cover atomic page
  selection, keyboard/mixed states, filtered page deselection, unavailable rows,
  capacity feedback and repeated filter resets. The user-wizard integration
  adds 42 custom policies, selects 20 on one page, reaches the separate 30-policy
  cap on the next, clears only that page, and retains group choices and locale
  changes without submitting a mutation. Broad-grant warnings are covered by
  the existing end-to-end mock creation test. Browser checks at 1468px desktop
  and 390/360px compact widths verify the native table, full narrow-screen
  names, bounded scrolling, retained selections, light/mixed/dark surfaces
  and English/Chinese controls. The 360px English table and page have no horizontal
  overflow after replacing decorative type badges with compact metadata text.
  The live role wizard shows one table and one occurrence of the checked user
  at 390px, 1315px and 1941px. In a browser with a 47-user directory fixture,
  reviewing and removing an off-page choice preserved the candidate page and
  search when returning to the full list.
  A full reload removes stale development HMR CSS/old-prop errors; the repeated
  selector journey creates no new browser warnings or errors. A later compact
  browser check found the shared policy/association Transfer still imposed a
  440px candidate table inside a 320px mobile viewport. The responsive table
  now removes that minimum and moves type annotations beside the option name;
  at 390px the user, group and role candidate tables each measure 320/320px
  table/viewport width, while the create-user policy table measures 280/280px
  at 360px with no document overflow. No real user or
  policy association was submitted on either console. Policy parsing is cached by document text;
  collapsed message details and their destination links are not mounted.
  Wizard tests cover explicit access methods, permission selection, preview
  creation, the live exact-capability contract and access-only dirty-draft cancellation.
  Mobile browser checks verify the compact stepper and non-overflowing permission
  hints. Policy-wizard scroll checks at 2560 x 1271, 1468 x 866 and 360 x 800
  verify the footer reaches the viewport bottom with no exposed fields beneath
  it, including mid-scroll and the end of the form. At 360px all three action
  buttons remain on one row; submitting the empty policy name focuses its
  visible error above the footer without page-wide horizontal overflow.
  The shared Wizard/Steps/Transfer boundaries own that repeated interaction.
  Production MOCK checks at `1440 × 900px` measured representative Header
  click processing at 12–63ms and Event Timing durations at 40–112ms without CPU
  throttling. These are local observations, not a field-performance guarantee.
  A prior 4x-throttled production trace on the IAM roles page measured about
  1,052ms interaction latency, including an eager product-wide provider read and
  substantial first-mount style/layout work. Product discovery no longer starts
  that provider read: regressions prove the IAM content renderer is untouched,
  while choosing a concrete service starts only that destination's declared
  resource slices. Preview-owned Applications, Logs, DevOps and Observability
  start no managed-service read; catalog, Region, Quota and Installation pages
  have distinct least-privilege read sets. A fresh
  memory-only DEV session measured 121ms automation wall time from click to the
  visible seven-service directory and 204ms from choosing PostgreSQL to its
  destination structure and loaded preview rows. These are unthrottled local
  observations, not a field-performance guarantee. First-mount style/layout still
  requires a new 4x production trace before closing the responsiveness target.
  Production preview network checks confirm ordinary and dynamic segment
  prefetch returns 200 after normalization, with no console errors during the
  checked navigation and Header interactions. Go HTTP tests independently prove
  those segment payloads survive embedding. A `390 × 844px` production check
  verifies bounded Header panels, catalog search focus/background isolation,
  repeated trigger closure and lazily mounted message details.
  Chinese/dark and English/light checks include grouped navigation,
  graduated navigation feedback, compact dialogs with retained action
  footers, Escape focus restoration and no horizontal page overflow down to
  a measured `319px` CSS viewport. Overview mini-tables fit their cards.
  Locale tests additionally preserve installation/alias drafts, safe IAM
  errors, operation filters and expanded details without another resource read.
  They verify explicit grants, native ID validation, quota quantity bounds,
  numeric health metrics, raw lifecycle states and safe timestamp formatting.
  Browser checks cover deep-navy and light surfaces, Chinese/English shell
  controls, menus, radio choices, search navigation/reopening, IAM management,
  Dashboard, resource/region views, operations, DevOps and monitoring. At
  `1440 × 900px`, metrics and service tables share density and status colors;
  at `840 × 600px`, collection tables scroll internally; at `360 × 600px`,
  workflow commands remain available in the page-action menu, instance lists precede their forms,
  reopening retains the installation draft, and health/detail layouts stack
  without horizontal page overflow. Table cells retain a readable minimum
  width instead of compressing names character by character. IAM's `600px`
  desktop and `344px` compact dialogs have bounded scrolling, a visible action
  footer, native modal isolation, title focus, Tab containment, password-reset
  focus, Escape return and suppression of global search shortcuts. Directory
  keyword clear restores focus, blank clicks/Escape keep it open, and X or a
  repeated Header-trigger click closes it and restores trigger focus. Desktop
  and `360px` browser checks also verify repeated open/close cycles with no
  runtime errors; selecting a service loads its own navigation. Region-trigger
  checks at `1133px` and `360px` confirm transparent resting borders/background,
  retained selection, visible keyboard-focus return and no horizontal overflow.
  Header badges
  reflect unread messages independently of firing alerts and running tasks. A fresh Go
  static-server session switches theme/language and retains a dummy account
  draft without CSP or hydration errors; its production login has no MOCK
  entry. This is current frontend/static-host acceptance, not a new installed
  backend release or a claim to translate user-authored resource names.
  Current navigation acceptance is owned by the development evidence above.
  All animation styling remains theme-owned; reduced-motion behavior is defined
  in the shared controls.
  Message tests distinguish unread counts from firing alerts and active tasks,
  share reading state between popup and full page, preserve expanded unread
  details, and prove session reset and unavailable live data. The Header has
  one bell; Dashboard discovery uses the single full-viewport directory.
  Shared Select tests cover labelled listbox semantics, selected focus,
  disabled choices/controls, keyboard typeahead, Escape, outside focus, form
  validation, empty values, reset and portal ownership. Browser checks at
  `1133px` and `360 × 600px` verified dark/light option surfaces, retained
  filters, bounded menus, the compact message filter and full-page text
  choices. In a native IAM dialog, the role list flips upward when needed and
  Escape closes only the list, restoring its trigger. No IAM mutation was
  performed for these component checks. A development CSS hot-update cache
  error cleared after reload; the refreshed interaction checks produced no
  new runtime errors. Production assets are verified separately from HMR.
  The responsive page-command and authorization-catalog regressions pass all
  513 frontend tests plus three static-export normalization tests. Type, lint,
  architecture and 228 semantic contrast checks pass. Policy authoring uses
  the shared native Table for the preview action catalog: its header checkbox
  selects only the current filtered results, retained selections survive
  filters, and read-only permission definitions expand in the content region
  without a Dialog. The definition separates the authorization target from an
  optional result resource kind and explicitly says that MOCK metadata is not
  an effective grant or product registration. Browser checks at default and
  `390 × 844px` widths verify bounded table scrolling, no page-wide horizontal
  overflow, automatic disclosure visibility below the sticky table header and
  compact mobile rows. Fresh development-browser checks at `360px`
  confirm a `56px` title bar and an identical trailing menu position on Users,
  Groups, Roles, Role SSO, Access keys and tenant directories. Policy selection
  leaves the title/trigger in place. Association now replaces the content area
  with the shared two-step Wizard instead of overlaying a large dialog; return
  navigation restores the policy detail or directory. English/dark and
  Chinese/light policy menus stay within the viewport with separated destructive
  commands. Installation-workspace checks restore the visible trigger when
  closing after both compact-to-desktop and desktop-to-compact resizes.
  The production static export, 213-file embed comparison and Go UI host tests
  pass for this slice; this is not an IAM backend release acceptance.
- The branded login slice uses the approved full-size horizontal signature on
  desktop and a compact lockup on mobile, with no abstract decorative diagram.
  The signature is byte-identical to the approved local brand kit and its
  source asset participates in the deterministic build ID. Application-level
  dark/light/system themes and Chinese/English messages are integrated with
  shared Brand, PasswordInput, FormField, Alert, Tabs and SelectionMenu
  components. Development-browser inspection at `1440 × 900px` verified
  the `480px` proportional signature and `44px` inputs; `360 × 600px` inspection
  verified English and qualified IAM login, one visible compact brand, bounded
  preference menus and no horizontal page overflow. A real local Go static
  server served the production build without a MOCK entry; theme and language
  radio menus worked under the unchanged CSP, preferences survived reload,
  changing language retained a keyboard-entered account draft, and the browser
  reported no CSP or hydration errors. One-click MOCK entry also reached the
  themed console with the shared compact Header brand. This is frontend and
  static-host evidence, not a new installed backend release acceptance.
- Gate A implementation replaces the Phase 1 page with the complete donor-
  shaped App Router -> route -> provider -> repository -> scene -> renderer ->
  public-component chain, twelve static routes, memory-only IAM sessions,
  deterministic Go embedding, strict CSP hashes, and a four-region shell.
  The console layout retains its provider across child-route navigation.
  Source gates cover the light theme, 20 semantic contrast pairs, and 80
  frontend tests, including visible failed revocation, logout during failed
  or pending resource loads, keyboard workspace sizing, and native instance-ID
  validation. Application commit
  `29821adb012535d525d1ba274aff03143bc3c11c` produced the signed candidate
  `matrix-v1.8.0-29821adb0125` with manifest SHA-256
  `93bcd8dc15d66c83486d833922a0fdeb225d3093aa49a8a8a468cbc8c3bcc1e6`.
  It installed to `READY` in a fresh external-network-disabled Docker
  namespace and passed post-journey platform verification. Its real IAM browser
  session completed login, client-side catalog/quota/installation transitions,
  one development-shape quota activation, and one PostgreSQL installation from
  queued state to a running endpoint before logout revoked the session. The
  `360px` browser target yielded a narrower `319px` effective content viewport:
  the shell and access route had no page-level horizontal overflow, the service
  table owned its horizontal scroll, and both compact drawers contained and
  restored keyboard focus. Direct anonymous entry after logout rendered only
  the login surface with an empty password field and no console navigation.
- The tenant-account UI adds an independently loadable `/console/access/`
  route with user, permissions, user-settings, and bootstrap-only tenant
  management views. One qualified child-login field replaces a tenant selector;
  current account ownership and operator identity are displayed separately.
  Creation defaults to no role, every subsequent grant requires an explicit
  role selection, and disable/revoke/reset actions use real IAM contracts.
  Source, type, lint, architecture, contrast, component, and HTTP-adapter gates
  cover these changes. A desktop browser against the real IAM/PostgreSQL test
  instance completed primary login, no-role child creation, qualified child
  login and mandatory first password change, live role refresh, independent
  alias modification, old-alias rejection/new-alias login, disable/session
  invalidation, and logout after server-side revocation. The same browser
  verified that IAM remains navigable when the PaaS upstream is unavailable.
  Browser inspection informed the explicit-choice grant default. This is a
  development-runtime IAM gate, not the installed-release PaaS purchase/deploy
  journey. Compact development-browser inspection additionally proves a
  single-row horizontally browsable tablist, stable trailing action placement, deliberate
  card-header action stacking, no page overflow, and arrow/`Home`/`End` focus
  movement at a viewport narrower than `360px`. Authenticated installed-release
  evidence from the `29821ad` candidate separately proves the same four-tab
  semantic navigation, arrow-key selection/focus, account-menu entry, and no
  page overflow at the `360px` browser target. Backend account and isolation
  evidence belongs to FEAT-006.
- The unified-cloud UX preview replaces the provisional console composition
  with the dimensioned shell and interaction contract above. It adds product
  and service discovery, a cross-product Resource Center, global region scope,
  searchable resources and pages, an Operation center, a
  notification center, DevOps delivery state, and observability health and
  alert views. Browser verification at the development runtime completed the
  one-click entry, product launcher, global search, direct product navigation,
  notification panel, region-scoped resource filtering, and the `390px`
  navigation drawer. A separate `360px` inspection proved the open drawer and
  resource workspace match the viewport width without page-level horizontal
  overflow. The brand-aligned `ConsoleHeader` now owns the global control
  composition and exclusive popup state; `GlobalSearch` owns search and its
  keyboard interaction. `RegionSwitcher` uses one shared popup and one option
  list for desktop and compact layouts. The global project selector, project
  filter state, and combined compact picker have been removed; resource
  ownership metadata is retained. Development-browser checks from `1440px`
  down to `360px` proved region selection, region-filtered resources, Escape
  focus return, and no page overflow. An open popup remained usable while
  resizing desktop-to-mobile-to-desktop. One-click entry reached the Dashboard
  with common products, recent resources, alerts, and running tasks. Component
  tests additionally prove primary-account and IAM-user default Dashboard
  entry, explicit requested-route return, and the mandatory first-password
  gate before either destination. Search arrow keys and Enter
  were exercised against the same development runtime. Regression tests and
  browser checks prove that pointer selection, keyboard navigation, and Escape
  all allow an already-focused search input to reopen on its next click;
  repeated clicks keep the list open without another navigation. The `1120px`, `840px`,
  and `720px` breakpoint edges were also checked for header overflow; mobile
  empty search, account-menu keyboard navigation, and notifications remained
  reachable at a `360 × 600px` viewport. The frontend and static-host gates
  reported above cover the current header slice.
  The shared frontend gates cover the directory slice, and Go static-host
  tests cover every new service
  subroute. The directory, search, favorites, Dashboard cards and local menus
  now share the service registry; feature-only entries for environments and
  alerts are removed from the global list. Application hosting has its own
  resource view; PostgreSQL retains its real quota/installation workflow.
  DevOps and Monitoring expose deep-linked local pages. Log Service is an
  explicitly labelled MOCK workspace with region-scoped overview, topic and
  collection pages, keyword/topic/severity filtering, and expandable event
  fields. Fixed sample timestamps never imply live collection. The compact
  renderer now replaces the event list's former `560px` horizontal canvas with
  a two-line event summary and single-column expanded facts, while topic and
  collection directories use the shared labelled stack table. At `390 × 844px`
  the overview and topic directory kept document, body and viewport at 390px,
  exposed one H1, left no over-wide content descendants or Dialog, and emitted
  no browser warning/error. Source [`892cf0439`](https://github.com/xiak/matrix/commit/892cf0439)
  and synchronized embed [`3b59b9350`](https://github.com/xiak/matrix/commit/3b59b9350)
  passed the focused four-case renderer suite, the complete 79-file/2,065-case
  frontend suite, typecheck, lint, architecture, 234-pair theme styles, eight
  static-export checks, 59-page/57-normalized-segment production build,
  324-file source/export/embed equality and PaaS Go test/vet. Browser checks
  at 1440px, 840px and 360px confirm full-viewport discovery, no page horizontal
  overflow, retained search while resizing, trigger/X closure, and inert
  background controls. Chinese/English and dark/light checks cover the new
  directory and logs workspace. The MOCK deep link returns to log search after
  sign-in; keyword search and expandable event fields work in the runtime.
  A fresh `390 × 844px` directory sweep then entered all 11 registered service
  homes through the same product launcher: Regions, Application hosting, four
  managed products, DevOps, IAM, Monitoring, Logs and Audit. Every destination
  committed its own route, exposed exactly one visible H1, transferred focus to
  that H1, kept document/body/viewport at 390px, left no over-wide content
  descendant or Dialog, and emitted no browser warning/error. This proves the
  shared compact shell and launcher boundary across the current directory; it
  does not promote the MOCK product data or pending IAM backend gate to LIVE.
  Permission-aware read handling is now fixed at source `f010de00d`: Account
  and managed-service pages share one `ReadBoundary`, while their owning
  adapters preserve `401` expiry, `403` denial, exact-object absence, missing
  runtime routes and temporary unavailability as distinct states. Only a
  temporary read offers retry; denial offers authorization guidance, diagnostics
  contain only bounded status/code/request identifiers, and stale product data
  never remains behind a failed replacement read. Fixed shell and explanatory
  content render independently from destination-owned data feedback.
  A real IAM/PostgreSQL browser gate kept one ordinary-User Session across
  exact reads, a single authorized Analyzer update, one controlled post-write
  `503`, exact update-action revocation and full permission revocation. Retry
  reread revision 2 with the saved 14-day window without replaying the write;
  exact revocation retained those facts while disabling update/disposition,
  full revocation produced report `403`, and a separate login proved an exact
  other-User AccessKey read without User-directory or own-key permission.
  Foreground Session activity remained proxied but was excluded from the
  business-write probe only for the exact query-free touch route. The 190-case
  focused suite, previously completed 82-file/2,133-case frontend suite,
  type/lint/architecture/234-pair style gates, 59-page/57-normalized-segment
  build, 322-file export/embed equality, PaaS/architecture/authority-process Go
  gates and the 241-second real browser gate passed. The isolated MOCK pages
  remain available; this evidence does not turn preview data into authority.
  Product discovery and notifications now use independently
  tested `ProductLauncher` and `NotificationCenter` composites over one shared
  header-popover surface. Notifications restore focus on `Escape`; the service
  directory follows the trigger-or-X modal dismissal contract above. Principal
  identity and logout live in one global header
  `AccountMenu` composite instead of being duplicated in product-local
  navigation. Its grouped icon, label, description, separator, and danger-state
  rows have semantic menu behavior and keyboard focus management. The PaaS
  journey also activated a MOCK quota, submitted an
  installation, showed its pending Operation, and resolved it to a stable
  endpoint. Installation rows now derive one engine/version label from
  authoritative engine fields instead of duplicating a version already present
  in an offering display name, and workspace toggles expose the actual quota,
  installation, or platform-status task. Operation history now has searchable
  and status-filtered collection controls plus keyboard-native details instead
  of a static feed. Component tests cover requested-route return,
  global-header and compact-drawer focus, search keyboard navigation, scope
  filtering, route projection, and a mutable in-memory installation journey.
  This explicitly labelled MOCK evidence validates future-product IA and
  interaction only. The separate installed `29821ad` journey proves current
  real IAM, quota, installation, and runtime integration; MOCK data does not
  substitute for those backend authorities.
- Gate B authority is complete for the admitted PostgreSQL slice: the closed
  managed-service Go/OpenAPI contract now includes collection and single-
  resource reads for offerings, regions, quota entitlements, service
  installations, and installation Operations. Existing-role IAM actions,
  forced organization RLS, serializable quota reservation, idempotent replay,
  worker leases, fencing transitions, and transactionally coupled Audit facts
  pass unit and real PostgreSQL 18 tests. The installed `44fa1c7` candidate
  completed real IAM-authorized single-resource reads, quota and installation
  equal replay, changed-request rejection, unsupported-offering rejection,
  exhausted-quota rejection, and revoked-session rejection. Resource and
  Operation reads retained their identities across platform lifecycle changes.
  The UI polls only active installation resources and reloads quota truth once
  an Operation becomes terminal.
- Gate C execution is complete through the fixed PostgreSQL 18 image:
  server-generated file credentials, pull-never/no-build Compose, exact
  ownership labels, persistent bind data, bounded resources, normalized
  endpoint/credential references, retry, terminal quota release, and
  uncertain-create reconciliation. Signed runtime source
  `44fa1c7bb4cd20f2f807e12ec1e8a753b65688b3` produced Release A
  `matrix-v1.5.0-44fa1c7bb4cd` and Release B `matrix-v1.6.0-44fa1c7bb4cd`.
  An empty, external-network-disabled Docker namespace installed A, resumed a
  durable managed-service request after worker restart, and completed failed-
  upgrade automatic rollback, successful upgrade, explicit N-1 rollback,
  protected platform backup/recovery, and sanitized support evidence. A second
  PostgreSQL installation created after the first backup made that old backup
  ineligible: recovery returned normalized `PRECONDITION_FAILED` without
  changing either installation, quota, or database. A new backup containing
  both installations completed the remaining lifecycle. The installations
  retained their endpoints, credential references, consumed quotas, Audit
  facts, and pre- and post-upgrade probe rows. The unified lifecycle passed in
  351.20 seconds. Whole-engine restart followed by authenticated SQL reads of
  both databases and repeated status/verify passed in 26.45 seconds. This proves
  in-place preservation, not managed-database backup or cross-host migration.

The authenticated candidate identities are:

| Release | Manifest SHA-256 |
| --- | --- |
| `matrix-v1.5.0-44fa1c7bb4cd` | `bb05294f217729b6af88c1d14c3b212808ce6176c3e72d2944d570f1cdbedc79` |
| `matrix-v1.6.0-44fa1c7bb4cd` | `b1337fcd38e6bdf08249c315829e81e908f3c8c1dd38fd576a236600776f3ef3` |

The clean pushed `44fa1c7` runtime source passed `go generate ./api/...`, module
verification, full unit, vet and race suites, Linux local-machine tests,
20 repeated backup/recovery checks, and five repeated provisioner/inventory
checks. Clean PostgreSQL 18 managed-service tenant isolation, application
hosting, IAM HTTP, and Audit HTTP integration passed inside the isolated Docker
host. The release-owned PostgreSQL artifact used a separate disposable cluster
with loopback-only SCRAM authentication for those tests. Linux amd64 release
builds, all UI type/lint/architecture/style/test/embed gates, Markdown links,
donor-dependency and social-term scans, and `git diff --check` passed. Frontend
source and the fixed-donor adoption decisions are unchanged by this recovery
slice.

The former Phase 1-only release test owner is now
`app/service/installation/test/releasee2e`. Its one platform journey includes
the application and managed-PostgreSQL checks; PostgreSQL probes use the
release-owned client with passwords on standard input, not an installation
dependency or a credential-bearing command argument. Restart checks wait for
bounded platform readiness before asserting stable status and verification.
Linux behavior tests additionally prove that a backup is not published if its
managed-service inventory changes during the dump; recovery refuses inventory
drift before effects and again after stopping writers; an authenticated backup
without the required witness is rejected; and replay cannot replace the
original backup's witness. Provider inventory failures remain normalized and
do not expose native details.

The account slice was verified only in the disposable signed candidate
installation; an operator upgrade must continue to move its IAM and Audit
schemas and binaries together. No permission application/approval or expiring-
grant UI is implemented.

Gate A authenticated installed-release browser acceptance is closed by the
`29821ad` candidate: real IAM login/logout, client-side route transitions, real
quota and installation mutations, semantic keyboard interactions, compact
focus management, and narrower-than-`360px` layouts all passed before a final
platform `VERIFY` returned `READY`. API, source, component, MOCK, or anonymous-
page checks were not used as substitutes for that browser evidence. The
unchanged platform lifecycle and recovery evidence remains owned by Gate C.

## Deferred

Money movement, invoices, tax, discounts, metering-based billing, marketplace
publishing, unrestricted customer-defined Logstash pipelines,
Redis Cluster/Sentinel, arbitrary Helm/Compose templates, customer
images, public-cloud accounts, VM/network provisioning, Kubernetes,
multi-region placement, high availability, read replicas, point-in-time
restore, engine upgrades, live external IdP/LDAP,
SAML/OIDC authentication, WebAuthn, corporate-directory
integration and mobile-native applications remain outside
this target. Access-management configuration previews do not implement these
unimplemented backend security capabilities. Existing LIVE custom policies,
MFA clients and service termination are not Deferred merely because their
remaining runtime gates are open. Vendor-specific collaboration invitations,
message-only identities and batch account creation are not represented as
supported Matrix IAM contracts.

The product and source dependency boundaries remain owned by
[`ADR-0002`](../architecture/ADR-0002-product-boundary.md) and
[`DEPENDENCY-RULES`](../architecture/DEPENDENCY-RULES.md). Fixed donor
decisions are owned by the
[`FEAT-007 adoption review`](../adoption/FEAT-007-control-plane-console.md).
