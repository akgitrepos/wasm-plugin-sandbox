#!/usr/bin/env bash
set -euo pipefail

REPORT_FILE="/tmp/sandbox_report.json"

echo "== Generate execution report =="
cargo run -q -p sandbox-cli -- run \
  --policy policies/phase2-demo.yaml \
  --plugin examples/plugins/capability_denied.wat \
  --pretty > "$REPORT_FILE"
cat "$REPORT_FILE"

echo
echo "== Explain deny event (index 1) =="
cargo run -q -p sandbox-cli -- explain --report-file "$REPORT_FILE" --event-index 1 --pretty

echo
echo "== Lint policy =="
cargo run -q -p sandbox-cli -- policy lint --policy policies/phase2-demo.yaml --pretty

echo
echo "== Render strict template =="
cargo run -q -p sandbox-cli -- policy template --preset strict
