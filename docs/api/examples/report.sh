#!/bin/sh
# Makes a report and keeps it as a PDF. Needs ORISOC_URL and ORISOC_TOKEN with exports:read and reports:read.
set -eu
end=$(date -u +%Y-%m-%dT%H:%M:%SZ)
start=$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)
ask() { curl -fsS -H "Authorization: Bearer $ORISOC_TOKEN" -H "Content-Type: application/json" "$@"; }
# The same key makes the same report only once, also when the connection breaks.
run=$(ask -H "Idempotency-Key: weekly-$(date -u +%G-%V)" -d "{\"template\": \"incident-register\", \"start\": \"$start\", \"end\": \"$end\"}" "$ORISOC_URL/api/v1/reporting/runs" \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["id"])')
while :; do
  state=$(ask "$ORISOC_URL/api/v1/reporting/runs/$run" | python3 -c 'import json, sys; print(json.load(sys.stdin)["status"])')
  case $state in queued | running) sleep 2 ;; failed | cancelled) echo "The report is $state" >&2; exit 1 ;; *) break ;; esac
done
ask -o "${1:-report.pdf}" "$ORISOC_URL/api/v1/reporting/runs/$run/file.pdf"
echo "$run $state ${1:-report.pdf}"
