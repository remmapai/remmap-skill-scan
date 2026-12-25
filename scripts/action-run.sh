#!/usr/bin/env bash
set -euo pipefail

export PYTHONPATH="${ACTION_PATH}/src${PYTHONPATH:+:$PYTHONPATH}"

TARGET="${INPUT_PATH:-.}"
KIND="${INPUT_KIND:-auto}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
SARIF_FILE="${INPUT_SARIF_FILE:-}"

TMP_JSON="$(mktemp)"
trap 'rm -f "$TMP_JSON"' EXIT

set +e
python3 -m remmap_skill_scan scan "$TARGET" --kind "$KIND" --format json --fail-on "$FAIL_ON" --output "$TMP_JSON"
EXIT_CODE=$?
set -e

python3 -m remmap_skill_scan scan "$TARGET" --kind "$KIND" --format text --fail-on none || true

if [[ -n "$SARIF_FILE" ]]; then
  python3 -m remmap_skill_scan scan "$TARGET" --kind "$KIND" --format sarif --fail-on none --output "$SARIF_FILE"
fi

if [[ -s "$TMP_JSON" ]]; then
  read -r FINDINGS ERRORS WARNINGS < <(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
s = d.get("summary", {})
print(s.get("findings", 0), s.get("error", 0), s.get("warning", 0))
' "$TMP_JSON")
else
  FINDINGS=0
  ERRORS=0
  WARNINGS=0
fi

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "findings=${FINDINGS}"
    echo "errors=${ERRORS}"
    echo "warnings=${WARNINGS}"
    echo "exit-code=${EXIT_CODE}"
    echo "sarif-file=${SARIF_FILE}"
  } >> "$GITHUB_OUTPUT"
fi

exit "$EXIT_CODE"
