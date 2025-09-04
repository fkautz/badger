# badger — HMAC-backed blob store

[![codecov](https://codecov.io/gh/fkautz/badger/branch/main/graph/badge.svg)](https://codecov.io/gh/fkautz/badger)

Content-addressed key-value store with HMAC integrity, written in Go.

Features:

- SHA-256 ID: IDs are the SHA-256 of the blob.
- HMAC integrity: Server stores and verifies HMAC-SHA256 tags using a secret.
- REST API: POST to store, GET to retrieve, PUT with known ID.
- Disk-backed: Blobs stored under a fan-out directory structure.

## Run

Set a secret (persistent across restarts) and start the server:

```bash
export KEYSTORE_SECRET="change-me-super-secret"
export DATA_DIR="./data"           # optional (default: ./data)
export PORT=8080                    # optional (default: 8080)
export MAX_BODY_BYTES=$((16*1024*1024))  # optional (default: 16MiB)
export AUTH_MAX_SKEW_SECONDS=300    # optional (default: 300s)

go run .
```

## CI and Coverage

- GitHub Actions runs lint and tests on pushes and PRs.
- Coverage is uploaded to Codecov. For public repos, no token is needed. For private repos, add a `CODECOV_TOKEN` secret:
  - GitHub Settings → Secrets and variables → Actions → New repository secret
  - Name: `CODECOV_TOKEN`, Value: token from your Codecov project settings.

## License

Apache License 2.0 — see `LICENSE` for details.

## API

- POST `/objects`
  - Body: raw bytes
  - Auth headers required (see Auth)
  - Response: `201 Created`, JSON `{ "id": "<sha256>", "size": <n> }`
  - Headers: `Location: /objects/<id>`

- PUT `/objects/{id}`
  - Body: raw bytes whose SHA-256 must equal `{id}`
  - Auth headers required (see Auth)
  - Response: `200 OK`, JSON `{ "id": "<sha256>", "size": <n> }`

- GET `/objects/{id}`
  - Response: `200 OK`, raw bytes; `ETag: <id>`

## Examples

```bash
# Store a new object (with auth)
DIGEST=$(shasum -a 256 somefile.bin | awk '{print tolower($1)}')
METHOD=POST
PATH=/objects
TS=$(date +%s)
MAC=$(printf '%s:%s:%s:%s' "$METHOD" "$PATH" "$DIGEST" "$TS" | openssl dgst -sha256 -hmac "$KEYSTORE_SECRET" -binary | xxd -p -c256)
curl -sS -X "$METHOD" \
  -H "X-Auth-Digest: $DIGEST" \
  -H "X-Auth-Timestamp: $TS" \
  -H "X-Auth-Mac: $MAC" \
  --data-binary @somefile.bin \
  "http://localhost:8080$PATH"
# => {"id":"<sha256>","size":1234}

# Retrieve it
curl -sS http://localhost:8080/objects/<sha256> -o retrieved.bin

# Idempotent PUT at a known ID (with auth)
ID=<sha256>
METHOD=PUT
PATH=/objects/$ID
TS=$(date +%s)
MAC=$(printf '%s:%s:%s:%s' "$METHOD" "$PATH" "$ID" "$TS" | openssl dgst -sha256 -hmac "$KEYSTORE_SECRET" -binary | xxd -p -c256)
curl -sS -X "$METHOD" \
  -H "X-Auth-Digest: $ID" \
  -H "X-Auth-Timestamp: $TS" \
  -H "X-Auth-Mac: $MAC" \
  --data-binary @somefile.bin \
  "http://localhost:8080$PATH"
```

## Notes

- HMAC secret is server-side only; clients do not provide it. It is used to verify on read that stored blobs have not been tampered with.
- Files are stored at `DATA_DIR/aa/bb/<id>.bin` with a companion `.mac` file for the HMAC tag.

## Auth

For POST/PUT requests, clients must send three headers:

- `X-Auth-Digest`: lowercase hex SHA-256 of the body. For PUT, it must equal the `{id}` path param.
- `X-Auth-Timestamp`: Unix seconds at request time (UTC).
- `X-Auth-Mac`: lowercase hex HMAC-SHA256 over `"<METHOD>:<PATH>:<DIGEST>:<TIMESTAMP>"` using `KEYSTORE_SECRET`.

Notes:
- `METHOD` is the HTTP method name (e.g., `POST`, `PUT`).
- `PATH` is the exact request path (e.g., `/objects`, `/objects/<id>`).
- Timestamps must be within `AUTH_MAX_SKEW_SECONDS` (default 300s) of server time.
