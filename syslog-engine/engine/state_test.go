package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSyslogDNS(t *testing.T) {
	cases := []struct {
		name       string
		msg        string
		wantDomain string
		wantClient string
	}{
		{
			name:       "bind query log",
			msg:        `<30>Dec 14 10:00:00 dns1 named[123]: client @0x7f 192.168.1.50#51234 (evil.example.com): query: evil.example.com IN A + (10.0.0.1)`,
			wantDomain: "evil.example.com",
			wantClient: "192.168.1.50",
		},
		{
			name:       "unbound/generic dnsmasq query",
			msg:        `<134>dnsmasq[42]: query[A] tracker.bad.org from 10.20.30.40`,
			wantDomain: "tracker.bad.org",
			wantClient: "10.20.30.40",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := ParseDNSLine(tc.msg, "10.10.10.5")
			if ev.Domain != tc.wantDomain {
				t.Fatalf("got domain %q, want %q", ev.Domain, tc.wantDomain)
			}
			if ev.ClientIP != tc.wantClient {
				t.Fatalf("got client %q, want %q", ev.ClientIP, tc.wantClient)
			}
		})
	}
}

func TestParseSyslogDNSGenericLinePicksDomainOverIP(t *testing.T) {
	// A generic syslog line puts the client IP before the queried domain; the
	// domain must still win over the IPv4-shaped token.
	msg := `<134>1 2026-12-14T10:00:00Z host dns - - - client 203.0.113.9 evil-c2-domain-xyz7k3p9.ru A 192.0.2.10`

	ev := ParseDNSLine(msg, "10.10.10.5")
	if ev.Domain != "evil-c2-domain-xyz7k3p9.ru" {
		t.Fatalf("got domain %q, want %q", ev.Domain, "evil-c2-domain-xyz7k3p9.ru")
	}
	if ev.ClientIP != "203.0.113.9" {
		t.Fatalf("got client %q, want %q", ev.ClientIP, "203.0.113.9")
	}
}

func TestBlocklistMatchCIDR(t *testing.T) {
	bl := NewBlocklistStore()
	bl.AddCIDR("Malware", "203.0.113.0/24")
	bl.AddIP("Tor", "198.51.100.7")

	if cat, ok := bl.MatchIP("203.0.113.42"); !ok || cat != "Malware" {
		t.Fatalf("expected Malware match for 203.0.113.42, got (%q, %v)", cat, ok)
	}
	if cat, ok := bl.MatchIP("198.51.100.7"); !ok || cat != "Tor" {
		t.Fatalf("expected Tor match for 198.51.100.7, got (%q, %v)", cat, ok)
	}
	if _, ok := bl.MatchIP("8.8.8.8"); ok {
		t.Fatal("did not expect 8.8.8.8 to match")
	}
}

func TestBlocklistLoadFromDirJSON(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jsonBody := `{"ips":["162.243.103.246"],"cidrs":["1.10.16.0/20"]}`
	if err := os.WriteFile(filepath.Join(cacheDir, "Malware.json"), []byte(jsonBody), 0o644); err != nil {
		t.Fatal(err)
	}

	bl := NewBlocklistStore()
	if err := bl.LoadFromDir(dir); err != nil {
		t.Fatalf("LoadFromDir error: %v", err)
	}
	if sum := bl.Summary(); sum["Malware"] != 2 {
		t.Fatalf("expected 2 Malware entries from JSON cache, got %v", sum)
	}
	if cat, ok := bl.MatchIP("162.243.103.246"); !ok || cat != "Malware" {
		t.Fatalf("expected IP hit from JSON cache, got (%q, %v)", cat, ok)
	}
	if cat, ok := bl.MatchIP("1.10.16.55"); !ok || cat != "Malware" {
		t.Fatalf("expected CIDR hit from JSON cache, got (%q, %v)", cat, ok)
	}
}

func TestDeniedSenderDoesNotRecordQueriesOrThreats(t *testing.T) {
	bl := NewBlocklistStore()
	bl.AddIP("Malware", "203.0.113.9")
	st := NewState("", bl)
	st.UpsertSender(SenderHost{
		SenderIP: "10.10.10.99",
		Hostname: "blocked-fwd",
		Permit:   false,
	})

	ev := st.IngestLine(`dnsmasq[1]: query[A] bad.evil.ru from 203.0.113.9`, "10.10.10.99")
	if ev.SenderIP != "10.10.10.99" {
		t.Fatalf("expected parsed event sender, got %q", ev.SenderIP)
	}
	if got := st.TotalQueries.Load(); got != 0 {
		t.Fatalf("denied sender incremented TotalQueries to %d, want 0", got)
	}
	if got := st.TotalThreats.Load(); got != 0 {
		t.Fatalf("denied sender incremented TotalThreats to %d, want 0", got)
	}
	an := st.BuildAnalytics(AnalyticsQuery{Window: "all", Limit: 10})
	if an.Summary.MatchedEvents != 0 {
		t.Fatalf("denied sender polluted RecentEvents: %d events", an.Summary.MatchedEvents)
	}
}
