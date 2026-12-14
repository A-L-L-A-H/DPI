package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteConfigMigrationAndCRUD(t *testing.T) {
	dir := t.TempDir()

	// Seed legacy JSON config files (must migrate once, and never be rewritten).
	if err := os.WriteFile(filepath.Join(dir, "senderHosts.json"), []byte(`{
		"10.10.10.1": {"senderIP":"10.10.10.1","hostname":"gw-1","permit":true,"createdAt":"2026-01-01T00:00:00Z"}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignoredDomains.json"), []byte(`["localhost","root-servers.net"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "webhooks.json"), []byte(`[
		{"id":"wh_1","name":"Alert","enabled":true,"type":"url","url":{"endpoint":"http://127.0.0.1:9999"},"triggers":{"onThreat":true},"cooldownMs":60000,"createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"}
	]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.json"), []byte(`[
		{"domain":"v2z.ru","category":"Botnet/Spam","type":"Threats"}
	]`), 0o644); err != nil {
		t.Fatal(err)
	}

	st := NewState(dir, NewBlocklistStore())
	t.Cleanup(func() { _ = st.Close() })

	if _, err := os.Stat(filepath.Join(dir, "dpi.db")); err != nil {
		t.Fatalf("expected SQLite config DB dpi.db to exist: %v", err)
	}
	if got := st.ListSenders(); len(got) != 1 || got[0].Hostname != "gw-1" {
		t.Fatalf("expected migrated sender gw-1, got %+v", got)
	}
	if got := st.IgnoredList(); len(got) != 2 {
		t.Fatalf("expected 2 migrated ignored domains, got %v", got)
	}
	if got := st.ListWebhooks(); len(got) != 1 || got[0].Name != "Alert" {
		t.Fatalf("expected 1 migrated webhook, got %+v", got)
	}
	if cat, ok := st.CheckDomain("v2z.ru"); !ok || cat != "Botnet/Spam" {
		t.Fatalf("expected migrated domain rule v2z.ru -> Botnet/Spam, got (%q, %v)", cat, ok)
	}

	// Delete legacy JSON files; new mutations must persist purely in SQLite and NOT recreate JSON files.
	for _, legacy := range []string{"senderHosts.json", "ignoredDomains.json", "webhooks.json", "extra.json"} {
		_ = os.Remove(filepath.Join(dir, legacy))
	}

	st.UpsertSender(SenderHost{SenderIP: "10.20.30.40", Hostname: "edge-2", Permit: true})
	st.AddIgnoredDomain("corp.internal")
	st.UpsertDomainRule(DomainRule{Domain: "bad.example", Category: "Phishing", Type: "Threats"})
	preset := st.SaveFilterPreset(SavedFilter{Name: "Top Phishing", Engine: "syslog", Query: AnalyticsQuery{Category: "Phishing", GroupBy: "domain", Window: "1h"}})
	if preset.ID == "" {
		t.Fatal("expected generated preset ID")
	}

	if _, err := os.Stat(filepath.Join(dir, "senderHosts.json")); !os.IsNotExist(err) {
		t.Fatal("legacy senderHosts.json must not be rewritten once SQLite is active")
	}
	_ = st.Close()

	// Reopen from SQLite alone to verify persistence across restarts.
	st2 := NewState(dir, NewBlocklistStore())
	t.Cleanup(func() { _ = st2.Close() })

	if len(st2.ListSenders()) != 2 {
		t.Fatalf("expected 2 senders after SQLite reopen, got %d", len(st2.ListSenders()))
	}
	if len(st2.IgnoredList()) != 3 {
		t.Fatalf("expected 3 ignored domains after SQLite reopen, got %d", len(st2.IgnoredList()))
	}
	if cat, ok := st2.CheckDomain("sub.bad.example"); !ok || cat != "Phishing" {
		t.Fatalf("expected suffix domain rule match for sub.bad.example, got (%q, %v)", cat, ok)
	}
	filters := st2.ListFilterPresets()
	if len(filters) != 1 || filters[0].Name != "Top Phishing" {
		t.Fatalf("expected 1 saved filter preset, got %+v", filters)
	}

	// Delete filter & ignored domain
	if !st2.DeleteFilterPreset(preset.ID) {
		t.Fatal("expected DeleteFilterPreset to return true")
	}
	if !st2.RemoveIgnoredDomain("corp.internal") {
		t.Fatal("expected RemoveIgnoredDomain to return true")
	}
}
