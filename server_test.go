package main

import (
    "encoding/json"
    "io"
    "net/http"
    "net/http/httptest"
    "os"
    "path/filepath"
    "testing"
    "time"

    clientpkg "github.com/fkautz/badger/client"
)

type postResp struct {
    ID   string `json:"id"`
    Size int    `json:"size"`
}

func TestIntegration_POST_GET_PUT(t *testing.T) {
    t.Parallel()
    tmp := t.TempDir()
    secret := []byte("test-secret-123")
    maxBytes := int64(16 << 20)
    store := NewStore(tmp, secret, maxBytes)
    authMaxSkew = 5 * time.Minute

    srv := httptest.NewServer(newMux(store))
    defer srv.Close()

    // Prepare a small body
    body := []byte("hello badger test")

    // POST /objects
    req, err := clientpkg.BuildRequest(srv.URL, http.MethodPost, "/objects", body, secret, time.Now())
    if err != nil {
        t.Fatalf("build post request: %v", err)
    }
    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        t.Fatalf("post: %v", err)
    }
    if resp.StatusCode != http.StatusCreated {
        b, _ := io.ReadAll(resp.Body)
        _ = resp.Body.Close()
        t.Fatalf("post status=%d body=%s", resp.StatusCode, string(b))
    }
    var pr postResp
    if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
        t.Fatalf("decode post resp: %v", err)
    }
    _ = resp.Body.Close()
    if pr.ID == "" || pr.Size != len(body) {
        t.Fatalf("unexpected post resp: %+v", pr)
    }

    // GET /objects/{id}
    getURL := srv.URL + "/objects/" + pr.ID
    resp, err = http.Get(getURL)
    if err != nil {
        t.Fatalf("get: %v", err)
    }
    if resp.StatusCode != http.StatusOK {
        b, _ := io.ReadAll(resp.Body)
        _ = resp.Body.Close()
        t.Fatalf("get status=%d body=%s", resp.StatusCode, string(b))
    }
    got, _ := io.ReadAll(resp.Body)
    _ = resp.Body.Close()
    if string(got) != string(body) {
        t.Fatalf("get mismatch: got=%q want=%q", string(got), string(body))
    }

    // PUT /objects/{id}
    putPath := "/objects/" + pr.ID
    req, err = clientpkg.BuildRequest(srv.URL, http.MethodPut, putPath, body, secret, time.Now())
    if err != nil {
        t.Fatalf("build put request: %v", err)
    }
    resp, err = http.DefaultClient.Do(req)
    if err != nil {
        t.Fatalf("put: %v", err)
    }
    if resp.StatusCode != http.StatusOK {
        b, _ := io.ReadAll(resp.Body)
        _ = resp.Body.Close()
        t.Fatalf("put status=%d body=%s", resp.StatusCode, string(b))
    }
    _ = resp.Body.Close()

    // Negative: mismatched digest on PUT should 400
    // Build a request with different body but path fixed to original id
    badBody := []byte("different content")
    req, err = clientpkg.BuildRequest(srv.URL, http.MethodPut, putPath, badBody, secret, time.Now())
    if err != nil {
        t.Fatalf("build bad put request: %v", err)
    }
    resp, err = http.DefaultClient.Do(req)
    if err != nil {
        t.Fatalf("bad put: %v", err)
    }
    if resp.StatusCode != http.StatusBadRequest {
        b, _ := io.ReadAll(resp.Body)
        _ = resp.Body.Close()
        t.Fatalf("bad put status=%d body=%s", resp.StatusCode, string(b))
    }
    _ = resp.Body.Close()

    // Ensure files exist on disk
    blobPath, macPath := store.objPaths(pr.ID)
    if _, err := os.Stat(blobPath); err != nil {
        t.Fatalf("blob not found: %v", err)
    }
    if _, err := os.Stat(macPath); err != nil {
        t.Fatalf("mac not found: %v", err)
    }
    if filepath.Dir(blobPath) == tmp {
        // noop; just touch tmp variable to avoid unused import complaints in future edits
    }
}
