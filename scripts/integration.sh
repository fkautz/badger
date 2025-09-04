#!/usr/bin/env bash
set -euo pipefail

# Basic integration test for badger server.
# Requires curl, shasum, openssl, xxd.

SECRET=${KEYSTORE_SECRET:-"test-secret-123"}
PORT=${PORT:-8082}
BASE="http://localhost:$PORT"

if ! command -v curl >/dev/null; then echo "curl required" >&2; exit 2; fi
if ! command -v shasum >/dev/null; then echo "shasum required" >&2; exit 2; fi
if ! command -v openssl >/dev/null; then echo "openssl required" >&2; exit 2; fi
if ! command -v xxd >/dev/null; then echo "xxd required" >&2; exit 2; fi

echo "Starting server on :$PORT ..."
KEYSTORE_SECRET="$SECRET" PORT="$PORT" go run . >/tmp/badger_test.log 2>&1 &
PID=$!
trap 'kill $PID >/dev/null 2>&1 || true' EXIT
sleep 0.5

tmpdir=$(mktemp -d)
body="$tmpdir/body.bin"
echo "Hello, badger $(date)" > "$body"

# Compute headers for POST
DIGEST=$(shasum -a 256 "$body" | awk '{print tolower($1)}')
TS=$(date +%s)
MAC=$(printf 'POST:/objects:%s:%s' "$DIGEST" "$TS" | openssl dgst -sha256 -hmac "$SECRET" -binary | xxd -p -c256)

echo "POST /objects ..."
resp=$(curl -sS -w "\n%{http_code}" -X POST \
  -H "X-Auth-Digest: $DIGEST" \
  -H "X-Auth-Timestamp: $TS" \
  -H "X-Auth-Mac: $MAC" \
  --data-binary @"$body" \
  "$BASE/objects")
code=$(echo "$resp" | tail -n1)
body_json=$(echo "$resp" | sed '$d')
test "$code" = "201" || { echo "POST failed: $code"; echo "$body_json"; exit 1; }

# GET and verify content
echo "GET /objects/$DIGEST ..."
curl -sS "$BASE/objects/$DIGEST" -o "$tmpdir/got.bin"
cmp -s "$body" "$tmpdir/got.bin" || { echo "GET content mismatch"; exit 1; }

# PUT same content to same id
TS=$(date +%s)
MAC=$(printf 'PUT:/objects/%s:%s:%s' "$DIGEST" "$DIGEST" "$TS" | openssl dgst -sha256 -hmac "$SECRET" -binary | xxd -p -c256)
echo "PUT /objects/$DIGEST ..."
resp=$(curl -sS -w "\n%{http_code}" -X PUT \
  -H "X-Auth-Digest: $DIGEST" \
  -H "X-Auth-Timestamp: $TS" \
  -H "X-Auth-Mac: $MAC" \
  --data-binary @"$body" \
  "$BASE/objects/$DIGEST")
code=$(echo "$resp" | tail -n1)
body_json=$(echo "$resp" | sed '$d')
test "$code" = "200" || { echo "PUT failed: $code"; echo "$body_json"; exit 1; }

# Negative test: wrong digest in PUT
BADIG=0000000000000000000000000000000000000000000000000000000000000000
TS=$(date +%s)
MAC=$(printf 'PUT:/objects/%s:%s:%s' "$DIGEST" "$BADIG" "$TS" | openssl dgst -sha256 -hmac "$SECRET" -binary | xxd -p -c256)
echo "PUT with mismatched digest should 400 ..."
set +e
resp=$(curl -sS -w "\n%{http_code}" -X PUT \
  -H "X-Auth-Digest: $BADIG" \
  -H "X-Auth-Timestamp: $TS" \
  -H "X-Auth-Mac: $MAC" \
  --data-binary @"$body" \
  "$BASE/objects/$DIGEST")
set -e
code=$(echo "$resp" | tail -n1)
if [ "$code" != "400" ]; then
  echo "Expected 400, got $code"
  echo "$resp" | sed '$d'
  exit 1
fi

echo "OK"
