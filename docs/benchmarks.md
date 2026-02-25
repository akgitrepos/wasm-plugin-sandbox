# Benchmarks

## Scope

Phase 4 benchmark focuses on runtime overhead at the CLI boundary:

- Allowed flow (`examples/plugins/capability_allowed.wat`)
- Deny-heavy flow (`examples/plugins/capability_denied.wat`)

Each case is executed repeatedly and wall time is captured per run.

## Run

```bash
ITERATIONS=25 ./scripts/phase4_bench.sh
```

The benchmark script now runs against the built binary (`target/debug/sandbox-cli`) for cleaner timing (instead of `cargo run` per iteration).

Optional output file override:

```bash
OUT_JSON=/tmp/custom_bench.json ./scripts/phase4_bench.sh
```

Override binary path if needed:

```bash
BIN=/custom/path/sandbox-cli ITERATIONS=25 ./scripts/phase4_bench.sh
```

Run the full usage harness (includes benchmark + reports):

```bash
ITERATIONS=25 ./scripts/usage_run.sh
```

The script prints a markdown table and writes raw JSON results.

The usage harness writes benchmark outputs into the artifact directory as:
- `benchmark.json`
- `benchmark_table.txt`

## Metrics

- `min_ms`
- `median_ms`
- `p95_ms`
- `max_ms`
- `mean_ms`

## Interpretation

- Compare allowed vs deny-heavy median and p95 latency to estimate policy-check overhead.
- Track changes over commits to detect regressions.
- Use a stable machine state and warm build cache for consistent comparisons.
