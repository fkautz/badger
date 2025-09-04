package main

import (
    "bytes"
    "crypto/hmac"
    "crypto/sha256"
    "encoding/hex"
    "fmt"
    "io"
    "net/http"
    "net/http/httptest"
    "strings"
    "testing"
    "time"
)

func macHex(secret []byte, method, path, digest string, ts int64) string {
    h := hmac.New(sha256.New, secret)
    h.Write([]byte(strings.ToUpper(method)))
    h.Write([]byte(":"))
    h.Write([]byte(path))
    h.Write([]byte(":"))
    h.Write([]byte(digest))
    h.Write([]byte(":"))
    h.Write([]byte(fmt.Sprintf("%d", ts)))
    return hex.EncodeToString(h.Sum(nil))
}

func TestAuthVariants_POST_Table(t *testing.T) {
    dir := t.TempDir()
    secret := []byte("secret")
    store := NewStore(dir, secret, 1<<20)
    authMaxSkew = 5 * time.Minute
    srv := httptest.NewServer(newMux(store))
    defer srv.Close()

    body := []byte("hello")
    sum := sha256.Sum256(body)
    digest := hex.EncodeToString(sum[:])
    now := time.Now().Unix()

    type tc struct {
        name   string
        hdrs   map[string]string
        code   int
    }

    good := map[string]string{
        "X-Auth-Digest":    digest,
        "X-Auth-Timestamp": fmt.Sprintf("%d", now),
        "X-Auth-Mac":       macHex(secret, "POST", "/objects", digest, now),
    }

    cases := []tc{
        {"ok", good, http.StatusCreated},
        {"missing-digest", map[string]string{"X-Auth-Timestamp": good["X-Auth-Timestamp"], "X-Auth-Mac": good["X-Auth-Mac"]}, http.StatusUnauthorized},
        {"missing-mac", map[string]string{"X-Auth-Digest": good["X-Auth-Digest"], "X-Auth-Timestamp": good["X-Auth-Timestamp"]}, http.StatusUnauthorized},
        {"missing-ts", map[string]string{"X-Auth-Digest": good["X-Auth-Digest"], "X-Auth-Mac": good["X-Auth-Mac"]}, http.StatusUnauthorized},
        {"bad-mac-hex", map[string]string{"X-Auth-Digest": good["X-Auth-Digest"], "X-Auth-Timestamp": good["X-Auth-Timestamp"], "X-Auth-Mac": "zzzz"}, http.StatusUnauthorized},
        {"wrong-method-in-mac", map[string]string{"X-Auth-Digest": good["X-Auth-Digest"], "X-Auth-Timestamp": good["X-Auth-Timestamp"], "X-Auth-Mac": macHex(secret, "GET", "/objects", digest, now)}, http.StatusUnauthorized},
        {"wrong-path-in-mac", map[string]string{"X-Auth-Digest": good["X-Auth-Digest"], "X-Auth-Timestamp": good["X-Auth-Timestamp"], "X-Auth-Mac": macHex(secret, "POST", "/objectz", digest, now)}, http.StatusUnauthorized},
    }

    for _, c := range cases {
        t.Run(c.name, func(t *testing.T) {
            req, _ := http.NewRequest(http.MethodPost, srv.URL+"/objects", bytes.NewReader(body))
            for k, v := range c.hdrs {
                req.Header.Set(k, v)
            }
            resp, err := http.DefaultClient.Do(req)
            if err != nil {
                t.Fatalf("http: %v", err)
            }
            defer resp.Body.Close()
            if resp.StatusCode != c.code {
                b, _ := io.ReadAll(resp.Body)
                t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, c.code, string(b))
            }
        })
    }
}

func TestAuthVariants_PUT_Table(t *testing.T) {
    dir := t.TempDir()
    secret := []byte("secret")
    store := NewStore(dir, secret, 1<<20)
    authMaxSkew = 5 * time.Minute
    srv := httptest.NewServer(newMux(store))
    defer srv.Close()

    // Prepare a blob to get a valid ID
    body := []byte("hello")
    sum := sha256.Sum256(body)
    id1 := hex.EncodeToString(sum[:])
    // different id for mismatch-id case
    sum2 := sha256.Sum256([]byte("alt"))
    id2 := hex.EncodeToString(sum2[:])
    now := time.Now().Unix()
    path1 := "/objects/" + id1
    path2 := "/objects/" + id2

    good := map[string]string{
        "X-Auth-Digest":    id1, // must equal path id
        "X-Auth-Timestamp": fmt.Sprintf("%d", now),
        "X-Auth-Mac":       macHex(secret, "PUT", path1, id1, now),
    }

    cases := []struct{
        name string
        hdrs map[string]string
        body []byte
        path string
        code int
    }{
        {"ok", good, body, path1, http.StatusOK},
        // Digest equals body digest (id1) but path id is id2 -> verifyAuth passes, handler returns 400
        {"digest-not-equal-id", map[string]string{"X-Auth-Digest": id1, "X-Auth-Timestamp": good["X-Auth-Timestamp"], "X-Auth-Mac": macHex(secret, "PUT", path2, id1, now)}, body, path2, http.StatusBadRequest},
        {"digest-matches-id-but-body-diff", good, []byte("DIFFERENT"), path1, http.StatusUnauthorized},
        {"wrong-path-in-mac", map[string]string{"X-Auth-Digest": id1, "X-Auth-Timestamp": good["X-Auth-Timestamp"], "X-Auth-Mac": macHex(secret, "PUT", "/objects/"+strings.Repeat("b",64), id1, now)}, body, path1, http.StatusUnauthorized},
    }

    for _, c := range cases {
        t.Run(c.name, func(t *testing.T) {
            req, _ := http.NewRequest(http.MethodPut, srv.URL+c.path, bytes.NewReader(c.body))
            for k, v := range c.hdrs {
                req.Header.Set(k, v)
            }
            resp, err := http.DefaultClient.Do(req)
            if err != nil {
                t.Fatalf("http: %v", err)
            }
            defer resp.Body.Close()
            if resp.StatusCode != c.code {
                b, _ := io.ReadAll(resp.Body)
                t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, c.code, string(b))
            }
        })
    }
}
