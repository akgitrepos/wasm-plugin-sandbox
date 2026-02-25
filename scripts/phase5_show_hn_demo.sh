#!/usr/bin/env bash
set -euo pipefail

BIN="target/debug/sandbox-cli"
POLICY="policies/phase2-demo.yaml"
ALLOWED_PLUGIN="examples/plugins/capability_allowed.wat"
DENIED_PLUGIN="examples/plugins/capability_denied.wat"
REPORT_FILE="/tmp/sandbox_show_hn_report.json"

echo "== Building sandbox-cli =="
cargo build -q -p sandbox-cli

echo
echo "== 1) Allowed plugin execution (should pass) =="
"$BIN" run --policy "$POLICY" --plugin "$ALLOWED_PLUGIN" --pretty

echo
echo "== 2) Deny-heavy plugin execution (should still complete with policy denials) =="
"$BIN" run --policy "$POLICY" --plugin "$DENIED_PLUGIN" --pretty > "$REPORT_FILE"
cat "$REPORT_FILE"

echo
echo "== 3) Explain first deny event =="
"$BIN" explain --report-file "$REPORT_FILE" --event-index 1 --pretty

echo
echo "== 4) Policy lint =="
"$BIN" policy lint --policy "$POLICY" --pretty

echo
echo "== 5) Benchmark snapshot (10 iterations) =="
ITERATIONS=10 ./scripts/phase4_bench.sh

echo
echo "Demo complete. Report artifact: $REPORT_FILE"
