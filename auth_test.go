package main

import (
    "crypto/hmac"
    "crypto/sha256"
    "encoding/hex"
    "strconv"
    "testing"
    "time"
)

func TestVerifyAuth_Success(t *testing.T) {
    secret := []byte("s3cr3t")
    method := "POST"
    path := "/objects"
    body := []byte("hello")
    sum := sha256.Sum256(body)
    digest := hex.EncodeToString(sum[:])
    ts := time.Now().Unix()
    mac := hmac.New(sha256.New, secret)
    mac.Write([]byte(method))
    mac.Write([]byte(":"))
    mac.Write([]byte(path))
    mac.Write([]byte(":"))
    mac.Write([]byte(digest))
    mac.Write([]byte(":"))
    mac.Write([]byte(strconv.FormatInt(ts, 10)))
    tag := hex.EncodeToString(mac.Sum(nil))
    if err := verifyAuth(secret, method, path, digest, tag, strconv.FormatInt(ts, 10), body, 5*time.Minute); err != nil {
        t.Fatalf("expected success, got %v", err)
    }
}

func TestVerifyAuth_Errors(t *testing.T) {
    secret := []byte("s3cr3t")
    method := "POST"
    path := "/objects"
    body := []byte("hello")
    sum := sha256.Sum256(body)
    digest := hex.EncodeToString(sum[:])
    now := time.Now()

    // invalid digest format
    if err := verifyAuth(secret, method, path, "nothex", "aa", "0", body, time.Minute); err == nil {
        t.Fatal("expected error for invalid digest format")
    }

    // digest mismatch
    if err := verifyAuth(secret, method, path, digest[:60]+"ffff", "aa", strconv.FormatInt(now.Unix(), 10), body, time.Minute); err == nil {
        t.Fatal("expected error for digest mismatch")
    }

    // missing timestamp
    // build a valid mac first
    mac := hmac.New(sha256.New, secret)
    mac.Write([]byte(method))
    mac.Write([]byte(":"))
    mac.Write([]byte(path))
    mac.Write([]byte(":"))
    mac.Write([]byte(digest))
    mac.Write([]byte(":"))
    mac.Write([]byte("0"))
    tag := hex.EncodeToString(mac.Sum(nil))
    if err := verifyAuth(secret, method, path, digest, tag, "", body, time.Minute); err == nil {
        t.Fatal("expected error for missing timestamp")
    }

    // invalid timestamp number
    if err := verifyAuth(secret, method, path, digest, tag, "abc", body, time.Minute); err == nil {
        t.Fatal("expected error for invalid timestamp")
    }

    // skew too large
    ts := now.Add(-10 * time.Minute).Unix()
    mac = hmac.New(sha256.New, secret)
    mac.Write([]byte(method))
    mac.Write([]byte(":"))
    mac.Write([]byte(path))
    mac.Write([]byte(":"))
    mac.Write([]byte(digest))
    mac.Write([]byte(":"))
    mac.Write([]byte(strconv.FormatInt(ts, 10)))
    tag = hex.EncodeToString(mac.Sum(nil))
    if err := verifyAuth(secret, method, path, digest, tag, strconv.FormatInt(ts, 10), body, time.Minute); err == nil {
        t.Fatal("expected error for timestamp skew")
    }

    // bad mac hex
    if err := verifyAuth(secret, method, path, digest, "zzzz", strconv.FormatInt(now.Unix(), 10), body, time.Minute); err == nil {
        t.Fatal("expected error for bad mac encoding")
    }

    // mac mismatch
    if err := verifyAuth(secret, method, path, digest, tag, strconv.FormatInt(now.Unix(), 10), body, time.Minute); err == nil {
        t.Fatal("expected mac mismatch error")
    }
}

