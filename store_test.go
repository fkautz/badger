package main

import (
    "os"
    "testing"
)

func TestStore_SaveLoad_Idempotent(t *testing.T) {
    dir := t.TempDir()
    s := NewStore(dir, []byte("k"), 1024)
    data := []byte("abc")

    id1, n1, err := s.Save(data, "")
    if err != nil || n1 != len(data) {
        t.Fatalf("save1 err=%v n=%d", err, n1)
    }
    id2, n2, err := s.Save(data, "")
    if err != nil || n2 != len(data) || id1 != id2 {
        t.Fatalf("save2 err=%v n=%d id mismatch", err, n2)
    }
    got, err := s.Load(id1)
    if err != nil || string(got) != string(data) {
        t.Fatalf("load err=%v got=%q", err, string(got))
    }
}

func TestStore_Save_MismatchID(t *testing.T) {
    dir := t.TempDir()
    s := NewStore(dir, []byte("k"), 1024)
    data := []byte("abc")
    if _, _, err := s.Save(data, "deadbeef"); err == nil {
        t.Fatal("expected id mismatch error")
    }
}

func TestStore_Load_NotFound_And_IntegrityFailure(t *testing.T) {
    dir := t.TempDir()
    s := NewStore(dir, []byte("k"), 1024)
    data := []byte("abc")
    id, _, err := s.Save(data, "")
    if err != nil {
        t.Fatalf("save err: %v", err)
    }
    // Not found
    if _, err := s.Load("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"); err == nil {
        t.Fatal("expected not found error")
    }
    // Tamper with mac to cause integrity failure
    _, mac := s.computeIDAndMAC([]byte("different"))
    _, macPath := s.objPaths(id)
    if err := os.WriteFile(macPath, mac, 0o644); err != nil {
        t.Fatalf("tamper mac: %v", err)
    }
    if _, err := s.Load(id); err == nil {
        t.Fatal("expected integrity verification failure")
    }
}

