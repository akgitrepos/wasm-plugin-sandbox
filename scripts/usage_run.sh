#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="$REPO_ROOT/target/debug/sandbox-cli"
POLICY="$REPO_ROOT/policies/phase2-demo.yaml"
NOISY_POLICY="$REPO_ROOT/policies/phase4-lint-noisy.yaml"
ALLOWED_PLUGIN="$REPO_ROOT/examples/plugins/capability_allowed.wat"
DENIED_PLUGIN="$REPO_ROOT/examples/plugins/capability_denied.wat"

RUN_ID="$(date +%Y%m%d_%H%M%S)"
ARTIFACT_DIR="${ARTIFACT_DIR:-/tmp/wasm_sandbox_usage_$RUN_ID}"
ITERATIONS="${ITERATIONS:-15}"
RUN_TESTS="${RUN_TESTS:-1}"
RUN_BENCH="${RUN_BENCH:-1}"

mkdir -p "$ARTIFACT_DIR/explain_events"

step() {
  printf "\n[%s] %s\n" "$1" "$2"
}

step "1/11" "Building sandbox CLI"
cargo build -q -p sandbox-cli --manifest-path "$REPO_ROOT/Cargo.toml"

if [[ "$RUN_TESTS" == "1" ]]; then
  step "2/11" "Running test suite"
  cargo test -q --manifest-path "$REPO_ROOT/Cargo.toml" > "$ARTIFACT_DIR/tests.txt"
else
  step "2/11" "Skipping test suite (RUN_TESTS=$RUN_TESTS)"
fi

step "3/11" "Running allowed plugin flow"
"$BIN" run --policy "$POLICY" --plugin "$ALLOWED_PLUGIN" --pretty > "$ARTIFACT_DIR/allowed_report.json"

step "4/11" "Running deny-heavy plugin flow"
"$BIN" run --policy "$POLICY" --plugin "$DENIED_PLUGIN" --pretty > "$ARTIFACT_DIR/denied_report.json"

step "5/11" "Explaining all deny events from denied report"
python3 - "$ARTIFACT_DIR/denied_report.json" <<'PY' > "$ARTIFACT_DIR/deny_event_indices.txt"
import json
import sys

report = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for idx, event in enumerate(report.get("events", [])):
    if event.get("decision") == "deny":
        print(idx)
PY

while IFS= read -r idx; do
  [[ -z "$idx" ]] && continue
  "$BIN" explain --report-file "$ARTIFACT_DIR/denied_report.json" --event-index "$idx" --pretty \
    > "$ARTIFACT_DIR/explain_events/event_${idx}.json"
done < "$ARTIFACT_DIR/deny_event_indices.txt"

step "6/11" "Explaining first deny event via --event-json"
python3 - "$ARTIFACT_DIR/denied_report.json" <<'PY' > "$ARTIFACT_DIR/first_deny_event.json"
import json
import sys

report = json.load(open(sys.argv[1], "r", encoding="utf-8"))
for event in report.get("events", []):
    if event.get("decision") == "deny":
        print(json.dumps(event))
        break
PY

"$BIN" explain --event-json "$(python3 - "$ARTIFACT_DIR/first_deny_event.json" <<'PY'
import json
import sys

event = json.load(open(sys.argv[1], "r", encoding="utf-8"))
print(json.dumps(event))
PY
)" --pretty > "$ARTIFACT_DIR/explain_event_json.json"

step "7/11" "Linting baseline policy"
"$BIN" policy lint --policy "$POLICY" --pretty > "$ARTIFACT_DIR/policy_lint_baseline.txt"

step "8/11" "Linting noisy policy to demonstrate warnings"
"$BIN" policy lint --policy "$NOISY_POLICY" --pretty > "$ARTIFACT_DIR/policy_lint_noisy.json"

step "9/11" "Generating strict/balanced/dev policy templates"
"$BIN" policy template --preset strict --output "$ARTIFACT_DIR/policy_template_strict.yaml" > /dev/null
"$BIN" policy template --preset balanced --output "$ARTIFACT_DIR/policy_template_balanced.yaml" > /dev/null
"$BIN" policy template --preset dev --output "$ARTIFACT_DIR/policy_template_dev.yaml" > /dev/null

if [[ "$RUN_BENCH" == "1" ]]; then
  step "10/11" "Running benchmark harness ($ITERATIONS iterations)"
  OUT_JSON="$ARTIFACT_DIR/benchmark.json" ITERATIONS="$ITERATIONS" "$REPO_ROOT/scripts/phase4_bench.sh" \
    > "$ARTIFACT_DIR/benchmark_table.txt"
else
  step "10/11" "Skipping benchmark harness (RUN_BENCH=$RUN_BENCH)"
fi

step "11/11" "Generating concise summary"
python3 - "$ARTIFACT_DIR" "$RUN_BENCH" <<'PY'
import json
import pathlib
import sys

artifact_dir = pathlib.Path(sys.argv[1])
run_bench = sys.argv[2] == "1"

allowed = json.loads((artifact_dir / "allowed_report.json").read_text())
denied = json.loads((artifact_dir / "denied_report.json").read_text())
explain = json.loads((artifact_dir / "explain_event_json.json").read_text())
noisy_lint = json.loads((artifact_dir / "policy_lint_noisy.json").read_text())

deny_events = [e for e in denied.get("events", []) if e.get("decision") == "deny"]
deny_reasons = [e.get("reason_code") for e in deny_events if e.get("reason_code")]

print("=== Usage Run Summary ===")
print(f"Artifact directory: {artifact_dir}")
print(f"Allowed termination: {allowed.get('termination')}")
print(f"Denied-flow termination: {denied.get('termination')}")
print(f"Deny events: {len(deny_events)}")
print(f"Deny reason codes: {', '.join(deny_reasons) if deny_reasons else 'none'}")
print(f"First deny remediation: {explain.get('remediation')}")
print(f"Noisy policy warnings: {len(noisy_lint)}")

if run_bench:
    bench = json.loads((artifact_dir / "benchmark.json").read_text())
    for case in bench.get("cases", []):
        print(
            f"Benchmark {case['label']}: median={case['median_ms']:.2f}ms p95={case['p95_ms']:.2f}ms"
        )

print("Files:")
for path in sorted(artifact_dir.rglob("*")):
    if path.is_file():
        print(f"  - {path.relative_to(artifact_dir)}")
PY
