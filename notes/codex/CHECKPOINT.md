# Codex working checkpoint

> Non-authoritative portable memory. Validate against Git and the owning FEAT.

- Updated: 2026-12-16
- Repository: https://github.com/xiak/matrix.git
- Pushed implementation: `02c434e855ad242c9fa58d5ae87580f3b11d80de` on `main` via [PR #54](https://github.com/xiak/matrix/pull/54)

Read [FEAT-010](../../docs/features/FEAT-010-product-foundation-shell.md#independent-product-lifecycle)
for the independent Redis lifecycle, evidence and scope. Follow its links to
the shared product boundary. Operator commands belong to the
[installation runbook](../../docs/runbooks/platform-installation.md#独立接入和维护-redis).
The accepted exercise used disposable installations. No customer installation
was converted and no release was published.

Preserve the existing demo and local installation data. Live account and
signing material stays outside the repository. See
[FEAT-005](../../docs/features/FEAT-005-offline-platform-lifecycle.md)
for the separate release and environment evidence.
