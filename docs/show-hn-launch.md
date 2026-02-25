# Show HN Launch Draft

## Candidate titles

1. Show HN: WASM sandbox for untrusted plugins with syscall budgets and explainable deny logs
2. Show HN: Run untrusted WASM plugins with CPU/mem/network/file quotas and policy reason codes
3. Show HN: A policy-driven WASM plugin sandbox (with `sandbox explain` and benchmark tooling)

## Post body draft

Hi HN, I built an open-source WASM sandbox for running untrusted plugins under explicit policy limits.

The runtime enforces:

- CPU fuel budget
- Wall-clock timeout
- Memory cap
- File path allowlists + read/write byte budgets
- Network host/port allowlists + connection/egress budgets

It also emits structured allow/deny events with `rule_id`, `reason_code`, and context metadata so denials are explainable instead of opaque.

Quick demo (one command):

```bash
./scripts/phase5_show_hn_demo.sh
```

Comprehensive verification run (also one command, writes artifacts):

```bash
./scripts/usage_run.sh
```

This runs:

1. An allowed plugin flow
2. A deny-heavy plugin flow (with explicit denial reason codes)
3. `sandbox explain` on a denied event
4. Policy lint
5. A benchmark snapshot

The comprehensive usage run additionally demonstrates:

- explain flow with both `--report-file` and `--event-json`
- noisy policy lint warnings
- strict/balanced/dev template generation
- test suite run and artifact output bundle

Threat model and benchmark notes are in:

- `docs/threat-model.md`
- `docs/benchmarks.md`

I’d love feedback on:

- Policy schema ergonomics
- Missing capability operations
- Real-world abuse cases I should add to the regression suite

## First comment draft

Thanks for checking this out. A few implementation details likely interesting for this audience:

- Runtime: Wasmtime with fuel metering + epoch interruption
- Capability model: only `sandbox.*` imports are accepted; unsupported imports fail before execution
- Explainability: deny logs carry machine-readable reason codes and context, with `sandbox explain` producing remediation hints
- Hardening tests currently include path traversal, malformed pointer arguments, wildcard-host edge cases, and parser robustness checks

Known limitations:

- This is an app-level sandbox, not a kernel-isolation boundary
- Network/file operations are currently policy-gated capability calls, not full host syscall interception

If this direction is useful, next step is wiring real capability mediation backends for filesystem and sockets behind the same policy engine.
