#!/usr/bin/env bash
# End-to-end check: start the built Collector, send OTLP/HTTP logs and traces that
# carry made-up identifiers, and confirm that none of them reach the exporter.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=./collector/dist/otelcol-logmask
[ -x "$BIN" ] || { echo "build first: builder --config collector/builder-config.yaml"; exit 1; }
OUT=$(mktemp)
"$BIN" --config collector/config.yaml >"$OUT" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true; rm -f "$OUT"' EXIT
for _ in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:4318/v1/logs -X POST -H 'Content-Type: application/json' -d '{}' && break; sleep 0.2; done

# Made-up values. The Aadhaar-format number has a valid check digit but belongs to no one.
AADHAAR=$(go run ./cmd/fakeid aadhaar)
PAN=ABCPE1234F
VPA=ravi12@okaxis
PHONE="+91 98765 43210"
AWB=959101229221

curl -sf http://127.0.0.1:4318/v1/logs -H 'Content-Type: application/json' -d @- <<JSON
{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"kyc-api"}}]},
 "scopeLogs":[{"logRecords":[{"body":{"stringValue":"kyc verified aadhaar=$AADHAAR pan=$PAN vpa=$VPA"},
  "attributes":[{"key":"customer.phone","value":{"stringValue":"$PHONE"}},{"key":"awb","value":{"stringValue":"$AWB"}}]}]}]}]}
JSON
curl -sf http://127.0.0.1:4318/v1/traces -H 'Content-Type: application/json' -d @- <<JSON
{"resourceSpans":[{"resource":{"attributes":[]},"scopeSpans":[{"spans":[{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174",
 "name":"GET /users/9876543210","kind":2,"startTimeUnixNano":"1798800000000000000","endTimeUnixNano":"1798800000100000000",
 "attributes":[{"key":"http.url","value":{"stringValue":"/pay?vpa=$VPA&pan=$PAN"}}]}]}]}]}
JSON
sleep 2
fail=0
for v in "$AADHAAR" "$PAN" "$VPA" "$PHONE" "9876543210"; do
  if grep -qF "$v" "$OUT"; then echo "LEAK: $v reached the exporter"; fail=1; fi
done
grep -qF "$AWB" "$OUT" || { echo "ignored awb field was changed"; fail=1; }
grep -qF "dpdp.redacted" "$OUT" || { echo "no summary attribute"; fail=1; }
echo "--- exporter output (redacted parts) ---"
grep -E "Body:|customer.phone|http.url|Name *:|dpdp.redacted|awb" "$OUT" | sed 's/^ *//' | head -20
[ $fail -eq 0 ] && echo "E2E PASS: no identifier left the Collector" || { echo "E2E FAIL"; exit 1; }
