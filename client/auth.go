package client

import (
    "bytes"
    "crypto/hmac"
    "crypto/sha256"
    "encoding/hex"
    "net/http"
    "net/url"
    "strconv"
    "strings"
    "time"
)

// Headers computes the authentication headers for a request.
// - method: HTTP method, e.g. "POST" or "PUT" (case-insensitive)
// - path: request path (no scheme/host), e.g. "/objects" or "/objects/<id>"
// - body: full request body bytes
// - secret: HMAC secret
// - ts: timestamp; if zero, time.Now() is used
func Headers(method, path string, body, secret []byte, ts time.Time) map[string]string {
    if ts.IsZero() {
        ts = time.Now()
    }
    // digest of body (lowercase hex sha256)
    sum := sha256.Sum256(body)
    digest := hex.EncodeToString(sum[:])
    // mac over METHOD:PATH:DIGEST:TIMESTAMP
    mac := hmac.New(sha256.New, secret)
    mac.Write([]byte(strings.ToUpper(method)))
    mac.Write([]byte(":"))
    mac.Write([]byte(path))
    mac.Write([]byte(":"))
    mac.Write([]byte(digest))
    mac.Write([]byte(":"))
    mac.Write([]byte(strconv.FormatInt(ts.Unix(), 10)))
    tag := hex.EncodeToString(mac.Sum(nil))
    return map[string]string{
        "X-Auth-Digest":     digest,
        "X-Auth-Timestamp":  strconv.FormatInt(ts.Unix(), 10),
        "X-Auth-Mac":        tag,
        "Content-Type":      "application/octet-stream",
    }
}

// BuildRequest creates an *http.Request with the auth headers set.
func BuildRequest(baseURL, method, path string, body []byte, secret []byte, ts time.Time) (*http.Request, error) {
    u, err := url.Parse(baseURL)
    if err != nil {
        return nil, err
    }
    // Ensure path is absolute and join with base
    if !strings.HasPrefix(path, "/") {
        path = "/" + path
    }
    u.Path = strings.TrimRight(u.Path, "/") + path
    req, err := http.NewRequest(strings.ToUpper(method), u.String(), bytes.NewReader(body))
    if err != nil {
        return nil, err
    }
    for k, v := range Headers(method, path, body, secret, ts) {
        req.Header.Set(k, v)
    }
    return req, nil
}
