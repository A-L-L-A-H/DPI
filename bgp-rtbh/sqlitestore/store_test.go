package sqlitestore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAndKeyValueConfig(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bgp.db")

	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected bgp.db to exist: %v", err)
	}

	if err := db.SaveJSON("global", `{"local_as":65001}`); err != nil {
		t.Fatalf("SaveJSON failed: %v", err)
	}
	got, ok, err := db.LoadJSON("global")
	if err != nil || !ok || got != `{"local_as":65001}` {
		t.Fatalf("LoadJSON got (%q, %v, %v)", got, ok, err)
	}
}
