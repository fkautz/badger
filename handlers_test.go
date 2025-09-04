package main

import (
    "bytes"
    "encoding/json"
    "io"
    "net/http"
    "net/http/httptest"
    "testing"
    "time"

    clientpkg "github.com/fkautz/badger/client"
)

func newTestServer(t *testing.T, maxBytes int64) (*httptest.Server, *Store, []byte) {
    t.Helper()
    dir := t.TempDir()
    secret := []byte("secret")
    store := NewStore(dir, secret, maxBytes)
    authMaxSkew = 5 * time.Minute
    return httptest.NewServer(newMux(store)), store, secret
}

func TestHandlers_MethodNotAllowed_And_InvalidID(t *testing.T) {
    srv, _, secret := newTestServer(t, 1024)
    defer srv.Close()
    // Method not allowed on /objects
    req, _ := http.NewRequest(http.MethodGet, srv.URL+"/objects", nil)
    resp, _ := http.DefaultClient.Do(req)
    if resp.StatusCode != http.StatusMethodNotAllowed {
        t.Fatalf("expected 405, got %d", resp.StatusCode)
    }
    // Invalid ID on GET
    resp, _ = http.Get(srv.URL + "/objects/not-a-sha256")
    if resp.StatusCode != http.StatusBadRequest {
        t.Fatalf("expected 400, got %d", resp.StatusCode)
    }
    // Missing headers on POST -> 401
    resp, _ = http.Post(srv.URL+"/objects", "application/octet-stream", bytes.NewReader([]byte("x")))
    if resp.StatusCode != http.StatusUnauthorized {
        t.Fatalf("expected 401, got %d", resp.StatusCode)
    }

    // Proper POST then GET not found for random id
    body := []byte("ok")
    req, err := clientpkg.BuildRequest(srv.URL, http.MethodPost, "/objects", body, secret, time.Now())
    if err != nil { t.Fatal(err) }
    resp, err = http.DefaultClient.Do(req)
    if err != nil { t.Fatal(err) }
    var pr struct{ ID string `json:"id"` }
    if resp.StatusCode != http.StatusCreated { t.Fatalf("post %d", resp.StatusCode) }
    _ = json.NewDecoder(resp.Body).Decode(&pr)
    resp.Body.Close()
    // GET not found for different id
    resp, _ = http.Get(srv.URL + "/objects/ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
    if resp.StatusCode != http.StatusNotFound {
        t.Fatalf("expected 404, got %d", resp.StatusCode)
    }
}

func TestHandlers_OversizeBody(t *testing.T) {
    srv, _, secret := newTestServer(t, 4) // max 4 bytes
    defer srv.Close()
    body := []byte("12345") // 5 bytes
    req, err := clientpkg.BuildRequest(srv.URL, http.MethodPost, "/objects", body, secret, time.Now())
    if err != nil { t.Fatal(err) }
    resp, err := http.DefaultClient.Do(req)
    if err != nil { t.Fatal(err) }
    if resp.StatusCode != http.StatusRequestEntityTooLarge {
        b, _ := io.ReadAll(resp.Body)
        resp.Body.Close()
        t.Fatalf("expected 413, got %d body=%s", resp.StatusCode, string(b))
    }
    resp.Body.Close()
}

func TestHandlers_TimestampSkew(t *testing.T) {
    srv, _, secret := newTestServer(t, 1024)
    defer srv.Close()
    body := []byte("abc")
    past := time.Now().Add(-10 * time.Minute)
    req, err := clientpkg.BuildRequest(srv.URL, http.MethodPost, "/objects", body, secret, past)
    if err != nil { t.Fatal(err) }
    resp, err := http.DefaultClient.Do(req)
    if err != nil { t.Fatal(err) }
    if resp.StatusCode != http.StatusUnauthorized {
        t.Fatalf("expected 401 for skew, got %d", resp.StatusCode)
    }
}
