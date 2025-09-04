#!/usr/bin/env bash
set -euo pipefail

# Usage: scripts/gen_headers.sh METHOD PATH FILE SECRET
# Outputs curl -H lines for auth headers.

if [ "$#" -ne 4 ]; then
  echo "usage: $0 METHOD PATH FILE SECRET" >&2
  exit 2
fi

METHOD="$1"
PATH_="$2"
FILE="$3"
SECRET="$4"

if [ ! -f "$FILE" ]; then
  echo "file not found: $FILE" >&2
  exit 2
fi

if ! command -v shasum >/dev/null 2>&1; then
  echo "shasum not found; install coreutils or use an alternative" >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl not found" >&2
  exit 2
fi
if ! command -v xxd >/dev/null 2>&1; then
  echo "xxd not found" >&2
  exit 2
fi

DIGEST=$(shasum -a 256 "$FILE" | awk '{print tolower($1)}')
TS=$(date +%s)
MAC=$(printf '%s:%s:%s:%s' "$METHOD" "$PATH_" "$DIGEST" "$TS" | openssl dgst -sha256 -hmac "$SECRET" -binary | xxd -p -c256)

echo -H "X-Auth-Digest: $DIGEST"
echo -H "X-Auth-Timestamp: $TS"
echo -H "X-Auth-Mac: $MAC"

