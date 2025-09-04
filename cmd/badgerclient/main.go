package main

import (
    "flag"
    "fmt"
    "io"
    "log"
    "net/http"
    "os"
    "strings"
    "time"

    "github.com/fkautz/badger/client"
)

func main() {
    var (
        base   = flag.String("base", "http://localhost:8080", "Base server URL")
        method = flag.String("method", "POST", "HTTP method: POST or PUT")
        path   = flag.String("path", "/objects", "Request path, e.g. /objects or /objects/<id>")
        file   = flag.String("file", "", "Path to file to upload")
        secret = flag.String("secret", os.Getenv("KEYSTORE_SECRET"), "HMAC secret (default: $KEYSTORE_SECRET)")
        ts     = flag.Int64("ts", 0, "Unix timestamp override (default: now)")
    )
    flag.Parse()

    if *file == "" {
        log.Fatal("-file is required")
    }
    if *secret == "" {
        log.Fatal("-secret is required or set KEYSTORE_SECRET")
    }
    // Infer default path for PUT if not provided
    m := strings.ToUpper(*method)
    if m != "POST" && m != "PUT" {
        log.Fatalf("unsupported method: %s", m)
    }

    body, err := os.ReadFile(*file)
    if err != nil {
        log.Fatalf("read file: %v", err)
    }
    var t time.Time
    if *ts > 0 {
        t = time.Unix(*ts, 0)
    }
    req, err := client.BuildRequest(*base, m, *path, body, []byte(*secret), t)
    if err != nil {
        log.Fatalf("build request: %v", err)
    }
    resp, err := http.DefaultClient.Do(req)
    if err != nil {
        log.Fatalf("http: %v", err)
    }
    defer resp.Body.Close()
    b, _ := io.ReadAll(resp.Body)
    fmt.Printf("%s\n%s\n", resp.Status, string(b))
}

