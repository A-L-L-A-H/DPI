package engine

import (
	"sort"
	"strings"
	"time"
)

type AnalyticsQuery struct {
	Window     string `json:"window,omitempty"`     // 15m, 1h, 6h, 24h, all
	Sender     string `json:"sender,omitempty"`     // exact sender IP
	Category   string `json:"category,omitempty"`   // exact threat category (case-insensitive)
	Client     string `json:"client,omitempty"`     // exact client IP or substring
	Domain     string `json:"domain,omitempty"`     // domain substring
	TLD        string `json:"tld,omitempty"`        // exact TLD (e.g. ru, xyz, com)
	ThreatOnly bool   `json:"threatOnly,omitempty"` // include threat events only
	GroupBy    string `json:"groupBy,omitempty"`    // domain, tld, client, sender, category
	Limit      int    `json:"limit,omitempty"`
}

type AnalyticsBucket struct {
	Key     string `json:"key"`
	Total   int64  `json:"total"`
	Threats int64  `json:"threats"`
	Benign  int64  `json:"benign"`
}

type SeriesPoint struct {
	Bucket  string `json:"bucket"`
	Total   int64  `json:"total"`
	Threats int64  `json:"threats"`
	Benign  int64  `json:"benign"`
}

type AnalyticsSummary struct {
	Window        string  `json:"window"`
	GroupBy       string  `json:"groupBy"`
	MatchedEvents int64   `json:"matchedEvents"`
	ThreatEvents  int64   `json:"threatEvents"`
	UniqueDomains int     `json:"uniqueDomains"`
	UniqueClients int     `json:"uniqueClients"`
	ThreatRate    float64 `json:"threatRate"`
}

type AnalyticsResponse struct {
	Summary       AnalyticsSummary  `json:"summary"`
	Series        []SeriesPoint     `json:"series"`
	Grouped       []AnalyticsBucket `json:"grouped"`
	TopCategories []AnalyticsBucket `json:"topCategories"`
	TopDomains    []AnalyticsBucket `json:"topDomains"`
	TopTLDs       []AnalyticsBucket `json:"topTlds"`
	TopClients    []AnalyticsBucket `json:"topClients"`
	TopSenders    []AnalyticsBucket `json:"topSenders"`
	Anomalies     []DomainAnomaly   `json:"anomalies,omitempty"`
	RecentEvents  []DNSEvent        `json:"recentEvents"`
}

func extractTLD(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return ""
	}
	idx := strings.LastIndexByte(d, '.')
	if idx < 0 || idx == len(d)-1 {
		return ""
	}
	return d[idx+1:]
}

func windowCutoff(window string, now time.Time) (time.Time, string) {
	switch strings.ToLower(strings.TrimSpace(window)) {
	case "15m":
		return now.Add(-15 * time.Minute), "15m"
	case "1h", "":
		return now.Add(-1 * time.Hour), "1h"
	case "6h":
		return now.Add(-6 * time.Hour), "6h"
	case "24h":
		return now.Add(-24 * time.Hour), "24h"
	case "all":
		return time.Time{}, "all"
	default:
		return now.Add(-1 * time.Hour), "1h"
	}
}

func (s *State) BuildAnalytics(q AnalyticsQuery) AnalyticsResponse {
	now := time.Now().UTC()
	cutoff, normWin := windowCutoff(q.Window, now)
	limit := q.Limit
	if limit <= 0 {
		limit = 20
	} else if limit > 5000 {
		limit = 5000
	}
	bucketLimit := limit
	if bucketLimit > 100 {
		bucketLimit = 100
	}
	groupBy := strings.ToLower(strings.TrimSpace(q.GroupBy))
	switch groupBy {
	case "domain", "tld", "client", "sender", "category":
	default:
		groupBy = "domain"
	}

	qSender := strings.TrimSpace(q.Sender)
	qCategory := strings.ToLower(strings.TrimSpace(q.Category))
	qClient := strings.TrimSpace(q.Client)
	qDomain := strings.ToLower(strings.TrimSpace(q.Domain))
	qTLD := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(q.TLD), "."))

	s.mu.RLock()
	events := make([]DNSEvent, len(s.RecentEvents))
	copy(events, s.RecentEvents)
	s.mu.RUnlock()

	groupedMap := make(map[string]*AnalyticsBucket)
	catMap := make(map[string]*AnalyticsBucket)
	domMap := make(map[string]*AnalyticsBucket)
	tldMap := make(map[string]*AnalyticsBucket)
	cliMap := make(map[string]*AnalyticsBucket)
	sndMap := make(map[string]*AnalyticsBucket)
	seriesMap := make(map[string]*SeriesPoint)
	uniqueDom := make(map[string]struct{})
	uniqueCli := make(map[string]struct{})

	var matched, threats int64
	recent := make([]DNSEvent, 0, limit)

	// Walk newest-first so RecentEvents are chronological descending
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		if !cutoff.IsZero() && ev.Time.Before(cutoff) {
			continue
		}
		if q.ThreatOnly && !ev.Threat {
			continue
		}
		if qSender != "" && ev.SenderIP != qSender {
			continue
		}
		if qCategory != "" {
			if qCategory == "benign" {
				if ev.Threat || (ev.Category != "" && !strings.EqualFold(ev.Category, "benign")) {
					continue
				}
			} else if strings.ToLower(ev.Category) != qCategory {
				continue
			}
		}
		if qClient != "" && !strings.Contains(ev.ClientIP, qClient) {
			continue
		}
		if qDomain != "" && !strings.Contains(ev.Domain, qDomain) {
			continue
		}
		tld := extractTLD(ev.Domain)
		if qTLD != "" && tld != qTLD {
			continue
		}

		matched++
		if ev.Threat {
			threats++
		}
		if ev.Domain != "" {
			uniqueDom[ev.Domain] = struct{}{}
		}
		if ev.ClientIP != "" {
			uniqueCli[ev.ClientIP] = struct{}{}
		}
		if len(recent) < limit {
			recent = append(recent, ev)
		}

		bucketKey := ev.Time.UTC().Format("15:04")
		if normWin == "24h" || normWin == "all" {
			bucketKey = ev.Time.UTC().Format("01-02 15:04")
		}
		sp := seriesMap[bucketKey]
		if sp == nil {
			sp = &SeriesPoint{Bucket: bucketKey}
			seriesMap[bucketKey] = sp
		}
		sp.Total++
		if ev.Threat {
			sp.Threats++
		} else {
			sp.Benign++
		}

		if ev.Category != "" {
			bumpBucket(catMap, ev.Category, ev.Threat)
		}
		if ev.Domain != "" {
			bumpBucket(domMap, ev.Domain, ev.Threat)
		}
		if tld != "" {
			bumpBucket(tldMap, tld, ev.Threat)
		}
		if ev.ClientIP != "" {
			bumpBucket(cliMap, ev.ClientIP, ev.Threat)
		}
		if ev.SenderIP != "" {
			bumpBucket(sndMap, ev.SenderIP, ev.Threat)
		}

		var gKey string
		switch groupBy {
		case "domain":
			gKey = ev.Domain
		case "tld":
			gKey = tld
		case "client":
			gKey = ev.ClientIP
		case "sender":
			gKey = ev.SenderIP
		case "category":
			gKey = ev.Category
			if gKey == "" {
				gKey = "Benign"
			}
		}
		if gKey != "" {
			bumpBucket(groupedMap, gKey, ev.Threat)
		}
	}

	series := make([]SeriesPoint, 0, len(seriesMap))
	for _, pt := range seriesMap {
		series = append(series, *pt)
	}
	sort.Slice(series, func(i, j int) bool { return series[i].Bucket < series[j].Bucket })

	rate := 0.0
	if matched > 0 {
		rate = (float64(threats) / float64(matched)) * 100
	}

	return AnalyticsResponse{
		Summary: AnalyticsSummary{
			Window:        normWin,
			GroupBy:       groupBy,
			MatchedEvents: matched,
			ThreatEvents:  threats,
			UniqueDomains: len(uniqueDom),
			UniqueClients: len(uniqueCli),
			ThreatRate:    rate,
		},
		Series:        series,
		Grouped:       topBuckets(groupedMap, bucketLimit),
		TopCategories: topBuckets(catMap, bucketLimit),
		TopDomains:    topBuckets(domMap, bucketLimit),
		TopTLDs:       topBuckets(tldMap, bucketLimit),
		TopClients:    topBuckets(cliMap, bucketLimit),
		TopSenders:    topBuckets(sndMap, bucketLimit),
		Anomalies:     computeDomainAnomalies(domMap, 12),
		RecentEvents:  recent,
	}
}

func bumpBucket(m map[string]*AnalyticsBucket, key string, threat bool) {
	b := m[key]
	if b == nil {
		b = &AnalyticsBucket{Key: key}
		m[key] = b
	}
	b.Total++
	if threat {
		b.Threats++
	} else {
		b.Benign++
	}
}

func topBuckets(m map[string]*AnalyticsBucket, limit int) []AnalyticsBucket {
	out := make([]AnalyticsBucket, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
