# Threat Model

## Security goals

- Execute untrusted plugins with explicit policy constraints.
- Block unauthorized filesystem and network operations.
- Limit abuse blast radius with deterministic CPU/memory/time/egress budgets.
- Produce explainable decision logs for audit and debugging.

## In scope attackers

- Malicious plugin code attempting host data access.
- Plugins attempting path traversal and allowlist bypass.
- Plugins attempting resource exhaustion (fuel burn, egress floods, connection spam).
- Plugins sending malformed host-call arguments.

## Out of scope

- Host kernel compromise or full VM escape.
- Side-channel hardening beyond basic resource controls.
- Confidential computing guarantees.

## Enforced controls (current)

- CPU fuel budgets (Wasmtime fuel metering).
- Wall-clock execution deadline (epoch interruption).
- Memory limits (store memory caps).
- Capability broker for host imports (`sandbox.fs_read`, `sandbox.fs_write`, `sandbox.net_connect`, `sandbox.net_egress`).
- Policy-based path/host/port allowlists and byte/connection budgets.
- Structured `allow`/`deny` event metadata with reason codes.

## Hardening coverage added in Phase 4

- Path traversal regression checks (`..` denied even under allowed prefixes).
- Guest pointer validation regression checks (negative/out-of-bounds pointers denied).
- Wildcard host matching regression checks (wildcard does not match bare root domain).
- Property-style randomized parser checks for policy parsing robustness.

## Validation and demo coverage in Phase 5

- End-to-end launch demo script (`scripts/phase5_show_hn_demo.sh`).
- Comprehensive usage harness (`scripts/usage_run.sh`) that validates:
  - allowed and deny-heavy execution paths
  - deny explanation coverage (`--report-file` and `--event-json`)
  - policy lint baseline and warning-producing noisy policy
  - policy template generation for strict/balanced/dev presets
  - benchmark artifact generation

## Residual risk notes

- Policy misconfiguration can still unintentionally over-permit behavior.
- Runtime engine CVEs remain a dependency risk and require timely upgrades.
- Network broker is policy-gated simulation layer today; real socket mediation hardening is future work.
