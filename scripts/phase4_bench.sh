#!/usr/bin/env bash
set -euo pipefail

ITERATIONS="${ITERATIONS:-25}"
OUT_JSON="${OUT_JSON:-/tmp/sandbox_phase4_bench.json}"
BIN="${BIN:-target/debug/sandbox-cli}"

if [[ ! -x "$BIN" ]]; then
  echo "Building sandbox-cli binary..."
  cargo build -q -p sandbox-cli
fi

run_case() {
  local label="$1"
  local plugin="$2"
  local policy="$3"

  python3 - "$BIN" "$label" "$plugin" "$policy" "$ITERATIONS" <<'PY'
import json
import statistics
import subprocess
import sys
import time

bin_path, label, plugin, policy, iterations = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
durations_ms = []

for _ in range(iterations):
    start = time.perf_counter()
    subprocess.run(
        [
            bin_path,
            "run",
            "--policy",
            policy,
            "--plugin",
            plugin,
        ],
        check=True,
        capture_output=True,
    )
    end = time.perf_counter()
    durations_ms.append((end - start) * 1000)

print(json.dumps({
    "label": label,
    "iterations": iterations,
    "min_ms": min(durations_ms),
    "median_ms": statistics.median(durations_ms),
    "p95_ms": sorted(durations_ms)[max(0, int(iterations * 0.95) - 1)],
    "max_ms": max(durations_ms),
    "mean_ms": statistics.mean(durations_ms),
}))
PY
}

echo "Running benchmark iterations: $ITERATIONS"

allowed_result=$(run_case "allowed_flow" "examples/plugins/capability_allowed.wat" "policies/phase2-demo.yaml")
denied_result=$(run_case "deny_heavy_flow" "examples/plugins/capability_denied.wat" "policies/phase2-demo.yaml")

python3 - "$allowed_result" "$denied_result" "$OUT_JSON" <<'PY'
import json
import sys

allowed = json.loads(sys.argv[1])
denied = json.loads(sys.argv[2])
out_path = sys.argv[3]

payload = {"cases": [allowed, denied]}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)

print("Wrote benchmark JSON to", out_path)
print()
print("| case | iterations | min_ms | median_ms | p95_ms | max_ms | mean_ms |")
print("|---|---:|---:|---:|---:|---:|---:|")
for case in payload["cases"]:
    print(
        f"| {case['label']} | {case['iterations']} | {case['min_ms']:.2f} | {case['median_ms']:.2f} | {case['p95_ms']:.2f} | {case['max_ms']:.2f} | {case['mean_ms']:.2f} |"
    )
PY
