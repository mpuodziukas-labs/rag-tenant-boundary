#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
python3 gate.py cases/finding_cross_tenant/manifest.json cases/finding_cross_tenant/query_log.jsonl --report "${TMPDIR:-/tmp}/rtb-report.json"
