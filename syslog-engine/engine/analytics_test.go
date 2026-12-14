package engine

import (
	"testing"
	"time"
)

func TestAnalyticsFilterAndGrouping(t *testing.T) {
	bl := NewBlocklistStore()
	bl.AddCIDR("Malware", "203.0.113.0/24")
	bl.AddIP("Phishing", "198.51.100.42")

	st := NewState("", bl)
	st.IngestLine(`dnsmasq[1]: query[A] payload.evil.ru from 203.0.113.9`, "10.10.10.1")
	st.IngestLine(`dnsmasq[1]: query[A] payload.evil.ru from 203.0.113.9`, "10.10.10.1")
	st.IngestLine(`dnsmasq[1]: query[A] login.scam.xyz from 198.51.100.42`, "10.10.10.2")
	st.IngestLine(`dnsmasq[1]: query[A] clean.google.com from 192.168.1.10`, "10.10.10.1")

	res := st.BuildAnalytics(AnalyticsQuery{
		Window:     "1h",
		GroupBy:    "tld",
		Sender:     "10.10.10.1",
		ThreatOnly: true,
		Limit:      10,
	})

	if res.Summary.MatchedEvents != 2 {
		t.Fatalf("expected 2 threat events from sender 10.10.10.1, got %d", res.Summary.MatchedEvents)
	}
	if len(res.Grouped) != 1 || res.Grouped[0].Key != "ru" || res.Grouped[0].Total != 2 {
		t.Fatalf("expected grouped TLD ru with total=2, got %+v", res.Grouped)
	}
	if len(res.Series) == 0 {
		t.Fatal("expected non-empty time series buckets")
	}

	// Unfiltered grouping by domain
	all := st.BuildAnalytics(AnalyticsQuery{Window: "all", GroupBy: "domain", Limit: 10})
	if all.Summary.MatchedEvents != 4 || all.Summary.ThreatEvents != 3 {
		t.Fatalf("expected 4 matched and 3 threats overall, got %+v", all.Summary)
	}
	if len(all.TopCategories) != 2 {
		t.Fatalf("expected 2 threat categories, got %+v", all.TopCategories)
	}

	// Filtering by category=Benign must match clean events (ev.Category == "")
	benign := st.BuildAnalytics(AnalyticsQuery{Window: "all", Category: "Benign", Limit: 10})
	if benign.Summary.MatchedEvents != 1 || benign.Summary.ThreatEvents != 0 {
		t.Fatalf("expected 1 benign matched event and 0 threats, got %+v", benign.Summary)
	}

	// Requesting Limit > 100 (e.g. 200 by GeoMap or CSV export) must NOT silently clamp down to 20
	for i := 0; i < 45; i++ {
		st.IngestLine(`dnsmasq[1]: query[A] cdn.example.com from 192.168.1.10`, "10.10.10.1")
	}
	bulk := st.BuildAnalytics(AnalyticsQuery{Window: "all", Limit: 200})
	if len(bulk.RecentEvents) <= 20 {
		t.Fatalf("expected >20 RecentEvents when Limit=200, got %d", len(bulk.RecentEvents))
	}
}

func TestAnalyticsCrossDaySeriesBucketsDoNotCollide(t *testing.T) {
	st := NewState("", NewBlocklistStore())
	now := time.Now().UTC().Truncate(time.Minute)
	yesterdaySameClock := now.Add(-24 * time.Hour)

	st.mu.Lock()
	st.RecentEvents = []DNSEvent{
		{Time: yesterdaySameClock, Domain: "a.example.com", ClientIP: "10.0.0.1", SenderIP: "10.0.0.1"},
		{Time: now, Domain: "b.example.com", ClientIP: "10.0.0.2", SenderIP: "10.0.0.1"},
	}
	st.mu.Unlock()

	res := st.BuildAnalytics(AnalyticsQuery{Window: "all", Limit: 10})
	if len(res.Series) != 2 {
		t.Fatalf("expected 2 distinct date-qualified buckets across days, got %d (%+v)", len(res.Series), res.Series)
	}
}
