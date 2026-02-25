#!/usr/bin/env bash
set -euo pipefail

echo "== Allowed capability flow =="
cargo run -q -p sandbox-cli -- run \
  --policy policies/phase2-demo.yaml \
  --plugin examples/plugins/capability_allowed.wat \
  --pretty

echo
echo "== Mixed allow/deny capability flow =="
cargo run -q -p sandbox-cli -- run \
  --policy policies/phase2-demo.yaml \
  --plugin examples/plugins/capability_denied.wat \
  --pretty
