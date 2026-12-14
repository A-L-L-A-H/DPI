package engine

import "testing"

func TestComputeDomainAnomaliesFlagsRandomLabelsNotDictionaryWords(t *testing.T) {
	domMap := map[string]*AnalyticsBucket{
		"qwrtpzxcvbnmqwerty-asdfgh.ru": {Key: "qwrtpzxcvbnmqwerty-asdfgh.ru", Total: 3, Threats: 0, Benign: 3},
		"normal-corporate-site.com":    {Key: "normal-corporate-site.com", Total: 3, Threats: 0, Benign: 3},
		"tracked-analytics-cdn.net":     {Key: "tracked-analytics-cdn.net", Total: 3, Threats: 0, Benign: 3},
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.ru": {
			Key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.ru", Total: 3, Threats: 0, Benign: 3,
		},
		"c2-beacon-xyz7k3p9.example": {Key: "c2-beacon-xyz7k3p9.example", Total: 3, Threats: 0, Benign: 3},
	}

	out := computeDomainAnomalies(domMap, 20)
	flagged := make(map[string]bool, len(out))
	for _, a := range out {
		flagged[a.Domain] = true
	}

	if !flagged["qwrtpzxcvbnmqwerty-asdfgh.ru"] {
		t.Error("expected random-looking label to be flagged")
	}
	if flagged["normal-corporate-site.com"] {
		t.Error("expected readable dictionary-style label to NOT be flagged")
	}
	if flagged["tracked-analytics-cdn.net"] {
		t.Error("expected hyphen-separated dictionary label to NOT be flagged")
	}
	if flagged["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.ru"] {
		t.Error("expected single repeated character label to NOT be flagged")
	}
	if !flagged["c2-beacon-xyz7k3p9.example"] {
		t.Error("expected high-entropy C2-looking label to be flagged")
	}
}

func TestCollectivePatternsDoesNotLabelDictionaryDomainsAsDGA(t *testing.T) {
	st := NewState("", NewBlocklistStore())
	st.RecentEvents = []DNSEvent{
		{Domain: "normal-corporate-site.com", ClientIP: "198.51.100.4"},
		{Domain: "qwrtpzxcvbnmqwerty-asdfgh.ru", ClientIP: "203.0.113.9"},
	}

	out := st.CollectivePatterns(10)
	byDomain := make(map[string]CollectivePattern, len(out))
	for _, p := range out {
		byDomain[p.Domain] = p
	}
	if p, ok := byDomain["normal-corporate-site.com"]; ok && p.PatternType == "high_entropy_dga" {
		t.Error("readable dictionary domain mislabelled as high_entropy_dga")
	}
	if p, ok := byDomain["qwrtpzxcvbnmqwerty-asdfgh.ru"]; !ok || p.PatternType != "high_entropy_dga" {
		t.Errorf("expected random label to be high_entropy_dga, got %+v", p)
	}
}

func TestComputeDomainAnomaliesAlwaysFlagsBlocklistedDomains(t *testing.T) {
	domMap := map[string]*AnalyticsBucket{
		"known-bad.example": {Key: "known-bad.example", Total: 1, Threats: 1, Benign: 0},
	}

	out := computeDomainAnomalies(domMap, 20)
	if len(out) != 1 {
		t.Fatalf("expected blocklisted domain to be flagged, got %d anomalies", len(out))
	}
	if out[0].Reason != "Matched blocklist/rule" {
		t.Fatalf("expected blocklist reason, got %q", out[0].Reason)
	}
}
