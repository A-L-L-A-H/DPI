package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigStoreMigratesJSONToSQLite(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "config.json")
	if err := os.WriteFile(legacy, []byte(`{"local_as":65111,"router_id":"10.1.1.1"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cs := NewConfigStore(legacy)
	t.Cleanup(func() { _ = cs.Close() })
	if err := cs.Load(); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cs.GetGlobal().LocalAS != 65111 {
		t.Fatalf("expected migrated LocalAS 65111, got %d", cs.GetGlobal().LocalAS)
	}

	_ = os.Remove(legacy)
	if err := cs.Save(GlobalConfig{LocalAS: 65222, RouterID: "10.2.2.2"}); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy config.json must not be rewritten after SQLite save")
	}
	_ = cs.Close()

	cs2 := NewConfigStore(legacy)
	t.Cleanup(func() { _ = cs2.Close() })
	if err := cs2.Load(); err != nil {
		t.Fatalf("Load2 failed: %v", err)
	}
	if cs2.GetGlobal().LocalAS != 65222 {
		t.Fatalf("expected persisted LocalAS 65222 from SQLite, got %d", cs2.GetGlobal().LocalAS)
	}
}
