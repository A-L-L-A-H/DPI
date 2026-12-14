package engine

import "testing"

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
		Window:   "1h",
		GroupBy:  "tld",
		Sender:   "10.10.10.1",
		ThreatOnly: true,
		Limit:    10,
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
}
