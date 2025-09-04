package main

import (
    "crypto/hmac"
    "crypto/sha256"
    "encoding/hex"
    "errors"
    "fmt"
    "io"
    "log"
    "net/http"
    "os"
    "path/filepath"
    "regexp"
    "strconv"
    "strings"
    "time"
)

const (
    defaultPort     = "8080"
    defaultDataDir  = "data"
    envSecret       = "KEYSTORE_SECRET"
    envDataDir      = "DATA_DIR"
    envPort         = "PORT"
    envMaxBodyBytes = "MAX_BODY_BYTES"
    envMaxSkewSecs  = "AUTH_MAX_SKEW_SECONDS"
    defaultMaxBytes = int64(16 << 20) // 16 MiB
)

type Store struct {
    dataDir string
    key     []byte
    maxSize int64
}

var sha256HexRe = regexp.MustCompile(`^[a-f0-9]{64}$`)

func NewStore(dataDir string, key []byte, maxSize int64) *Store {
    return &Store{dataDir: dataDir, key: key, maxSize: maxSize}
}

func (s *Store) objPaths(id string) (blobPath, macPath string) {
    // Use fan-out directories: data/aa/bb/<id>.bin
    p1, p2 := id[:2], id[2:4]
    dir := filepath.Join(s.dataDir, p1, p2)
    return filepath.Join(dir, id+".bin"), filepath.Join(dir, id+".mac")
}

func ensureDir(path string) error {
    return os.MkdirAll(path, 0o755)
}

func (s *Store) computeIDAndMAC(data []byte) (id string, mac []byte) {
    sum := sha256.Sum256(data)
    id = hex.EncodeToString(sum[:])
    h := hmac.New(sha256.New, s.key)
    h.Write(data)
    mac = h.Sum(nil)
    return id, mac
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
    tmp := path + ".tmp"
    if err := os.WriteFile(tmp, data, perm); err != nil {
        return err
    }
    return os.Rename(tmp, path)
}

func (s *Store) Save(data []byte, expectedID string) (string, int, error) {
    id, mac := s.computeIDAndMAC(data)
    if expectedID != "" && expectedID != id {
        return "", 0, fmt.Errorf("id mismatch: provided=%s computed=%s", expectedID, id)
    }
    blobPath, macPath := s.objPaths(id)
    if err := ensureDir(filepath.Dir(blobPath)); err != nil {
        return "", 0, err
    }

    // If already exists, leave as-is (idempotent). Otherwise write atomically.
    if _, err := os.Stat(blobPath); errors.Is(err, os.ErrNotExist) {
        if err := writeAtomic(blobPath, data, 0o644); err != nil {
            return "", 0, err
        }
        if err := writeAtomic(macPath, mac, 0o644); err != nil {
            return "", 0, err
        }
    } else if err == nil {
        // Exists: sanity-check HMAC matches
        if ok, _ := s.verifyFile(blobPath, macPath); !ok {
            return "", 0, fmt.Errorf("integrity check failed for existing object %s", id)
        }
    } else {
        return "", 0, err
    }
    return id, len(data), nil
}

func (s *Store) verifyFile(blobPath, macPath string) (bool, error) {
    blob, err := os.ReadFile(blobPath)
    if err != nil {
        return false, err
    }
    tag, err := os.ReadFile(macPath)
    if err != nil {
        return false, err
    }
    h := hmac.New(sha256.New, s.key)
    h.Write(blob)
    expected := h.Sum(nil)
    return hmac.Equal(tag, expected), nil
}

func (s *Store) Load(id string) ([]byte, error) {
    if !sha256HexRe.MatchString(id) {
        return nil, fmt.Errorf("invalid id format")
    }
    blobPath, macPath := s.objPaths(id)
    if ok, err := s.verifyFile(blobPath, macPath); err != nil {
        if errors.Is(err, os.ErrNotExist) {
            return nil, os.ErrNotExist
        }
        return nil, err
    } else if !ok {
        return nil, fmt.Errorf("integrity verification failed")
    }
    return os.ReadFile(blobPath)
}

func maxBytes(r *http.Request, n int64) io.Reader {
    // Use a simple limited reader and enforce size after read.
    // Callers read all and should check length <= n.
    return io.LimitReader(r.Body, n+1)
}

func verifyAuth(secret []byte, method, path, providedDigest, providedMAC, ts string, body []byte, maxSkew time.Duration) error {
    if !sha256HexRe.MatchString(strings.ToLower(providedDigest)) {
        return fmt.Errorf("invalid digest")
    }
    // compute digest of body and compare
    s := sha256.Sum256(body)
    bodyDigest := hex.EncodeToString(s[:])
    if !hmac.Equal([]byte(strings.ToLower(providedDigest)), []byte(bodyDigest)) {
        return fmt.Errorf("digest mismatch")
    }
    // parse timestamp and enforce skew
    if ts == "" {
        return fmt.Errorf("missing timestamp")
    }
    sec, err := strconv.ParseInt(ts, 10, 64)
    if err != nil {
        return fmt.Errorf("invalid timestamp")
    }
    now := time.Now()
    t := time.Unix(sec, 0)
    if t.After(now.Add(maxSkew)) || t.Before(now.Add(-maxSkew)) {
        return fmt.Errorf("timestamp outside allowed skew window")
    }

    // expected MAC = HMAC(secret, METHOD+":"+PATH+":"+digest+":"+timestamp)
    mac := hmac.New(sha256.New, secret)
    mac.Write([]byte(strings.ToUpper(method)))
    mac.Write([]byte(":"))
    mac.Write([]byte(path))
    mac.Write([]byte(":"))
    mac.Write([]byte(bodyDigest))
    mac.Write([]byte(":"))
    mac.Write([]byte(ts))
    expected := mac.Sum(nil)
    macBytes, err := hex.DecodeString(strings.ToLower(providedMAC))
    if err != nil {
        return fmt.Errorf("invalid mac encoding")
    }
    if !hmac.Equal(macBytes, expected) {
        return fmt.Errorf("mac verification failed")
    }
    return nil
}

func handlePostObjects(s *Store) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        defer r.Body.Close()
        limited := maxBytes(r, s.maxSize)
        data, err := io.ReadAll(limited)
        if err != nil {
            http.Error(w, fmt.Sprintf("failed to read body: %v", err), http.StatusBadRequest)
            return
        }
        if int64(len(data)) > s.maxSize {
            http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
            return
        }
        // Authn via headers (stateless)
        digest := r.Header.Get("X-Auth-Digest")
        mac := r.Header.Get("X-Auth-Mac")
        ts := r.Header.Get("X-Auth-Timestamp")
        if err := verifyAuth(s.key, r.Method, r.URL.Path, digest, mac, ts, data, authMaxSkew); err != nil {
            http.Error(w, fmt.Sprintf("unauthorized: %v", err), http.StatusUnauthorized)
            return
        }

        id, size, err := s.Save(data, "")
        if err != nil {
            http.Error(w, err.Error(), http.StatusBadRequest)
            return
        }
        location := "/objects/" + id
        w.Header().Set("Location", location)
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(http.StatusCreated)
        fmt.Fprintf(w, `{"id":"%s","size":%d}\n`, id, size)
    }
}

func handlePutObject(s *Store) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        defer r.Body.Close()
        id := strings.TrimPrefix(r.URL.Path, "/objects/")
        if !sha256HexRe.MatchString(id) {
            http.Error(w, "invalid id", http.StatusBadRequest)
            return
        }
        limited := maxBytes(r, s.maxSize)
        data, err := io.ReadAll(limited)
        if err != nil {
            http.Error(w, fmt.Sprintf("failed to read body: %v", err), http.StatusBadRequest)
            return
        }
        if int64(len(data)) > s.maxSize {
            http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
            return
        }
        // Authn via headers (stateless)
        digest := r.Header.Get("X-Auth-Digest")
        mac := r.Header.Get("X-Auth-Mac")
        ts := r.Header.Get("X-Auth-Timestamp")
        if err := verifyAuth(s.key, r.Method, r.URL.Path, digest, mac, ts, data, authMaxSkew); err != nil {
            http.Error(w, fmt.Sprintf("unauthorized: %v", err), http.StatusUnauthorized)
            return
        }

        // Ensure provided digest matches path id as well
        if digest != "" && strings.ToLower(digest) != id {
            http.Error(w, "digest does not match id", http.StatusBadRequest)
            return
        }

        savedID, size, err := s.Save(data, id)
        if err != nil {
            http.Error(w, err.Error(), http.StatusBadRequest)
            return
        }
        // Idempotent PUT
        w.Header().Set("ETag", savedID)
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(http.StatusOK)
        fmt.Fprintf(w, `{"id":"%s","size":%d}\n`, savedID, size)
    }
}

func handleGetObject(s *Store) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        id := strings.TrimPrefix(r.URL.Path, "/objects/")
        if !sha256HexRe.MatchString(id) {
            http.Error(w, "invalid id", http.StatusBadRequest)
            return
        }
        data, err := s.Load(id)
        if err != nil {
            if errors.Is(err, os.ErrNotExist) {
                http.NotFound(w, r)
                return
            }
            http.Error(w, err.Error(), http.StatusInternalServerError)
            return
        }
        w.Header().Set("Content-Type", "application/octet-stream")
        w.Header().Set("ETag", id)
        w.WriteHeader(http.StatusOK)
        _, _ = w.Write(data)
    }
}

func parseMaxBytes() int64 {
    v := os.Getenv(envMaxBodyBytes)
    if v == "" {
        return defaultMaxBytes
    }
    n, err := strconv.ParseInt(v, 10, 64)
    if err != nil || n <= 0 {
        log.Printf("invalid %s, using default %d: %v", envMaxBodyBytes, defaultMaxBytes, err)
        return defaultMaxBytes
    }
    return n
}

func parseAuthMaxSkew() time.Duration {
    v := os.Getenv(envMaxSkewSecs)
    if v == "" {
        return 5 * time.Minute
    }
    n, err := strconv.ParseInt(v, 10, 64)
    if err != nil || n <= 0 {
        log.Printf("invalid %s, using default 300s: %v", envMaxSkewSecs, err)
        return 5 * time.Minute
    }
    return time.Duration(n) * time.Second
}

var authMaxSkew time.Duration

func main() {
    secret := os.Getenv(envSecret)
    if secret == "" {
        log.Fatalf("%s must be set to a non-empty secret", envSecret)
    }
    dataDir := os.Getenv(envDataDir)
    if dataDir == "" {
        dataDir = defaultDataDir
    }
    if err := ensureDir(dataDir); err != nil {
        log.Fatalf("failed to create data dir: %v", err)
    }

    maxBytes := parseMaxBytes()
    store := NewStore(dataDir, []byte(secret), maxBytes)
    authMaxSkew = parseAuthMaxSkew()

    mux := newMux(store)

    port := os.Getenv(envPort)
    if port == "" {
        port = defaultPort
    }
    addr := ":" + port
    log.Printf("badger listening on %s, data dir=%s, max=%d bytes, auth skew=%s", addr, dataDir, maxBytes, authMaxSkew)
    if err := http.ListenAndServe(addr, mux); err != nil {
        log.Fatalf("server error: %v", err)
    }
}

func newMux(store *Store) http.Handler {
    mux := http.NewServeMux()
    mux.HandleFunc("/objects", func(w http.ResponseWriter, r *http.Request) {
        switch r.Method {
        case http.MethodPost:
            handlePostObjects(store)(w, r)
        default:
            http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        }
    })
    mux.HandleFunc("/objects/", func(w http.ResponseWriter, r *http.Request) {
        switch r.Method {
        case http.MethodGet:
            handleGetObject(store)(w, r)
        case http.MethodPut:
            handlePutObject(store)(w, r)
        default:
            http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
        }
    })
    return mux
}
