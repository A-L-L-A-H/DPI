package engine

import (
	"math"
	"sort"
	"strings"
)

type DomainAnomaly struct {
	Domain       string  `json:"domain"`
	Label        string  `json:"label"`
	Length       int     `json:"length"`
	Entropy      float64 `json:"entropy"`
	Hits         int64   `json:"hits"`
	Threats      int64   `json:"threats"`
	Reason       string  `json:"reason"`
	AnomalyScore int     `json:"anomalyScore"`
}

type CollectivePattern struct {
	Domain      string   `json:"domain"`
	PatternType string   `json:"patternType"`
	Category    string   `json:"category,omitempty"`
	Hits        int64    `json:"hits"`
	ClientCount int      `json:"clientCount"`
	Clients     []string `json:"clients"`
	Entropy     float64  `json:"entropy"`
	Threat      bool     `json:"threat"`
}

type CategoryDomainEntry struct {
	Domain   string `json:"domain"`
	Category string `json:"category"`
	Hits     int64  `json:"hits"`
	Source   string `json:"source"`
}

type ASNInsight struct {
	IP          string `json:"ip"`
	ASN         uint   `json:"asn"`
	Org         string `json:"org"`
	CountryCode string `json:"countryCode"`
	CountryName string `json:"countryName"`
	Queries     int64  `json:"queries"`
	Threats     int64  `json:"threats"`
	Mapped      bool   `json:"mapped"`
}

// ShannonEntropy returns bits/character over the primary leftmost DNS label.
func ShannonEntropy(domain string) (string, float64) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return "", 0
	}
	parts := strings.Split(d, ".")
	label := parts[0]
	// Skip common host prefixes to score the meaningful label when available.
	if (label == "www" || label == "mail" || label == "cdn" || label == "api") && len(parts) > 2 {
		label = parts[1]
	}
	if len(label) == 0 {
		return "", 0
	}
	var counts [256]int
	for i := 0; i < len(label); i++ {
		counts[label[i]]++
	}
	n := float64(len(label))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return label, math.Round(entropy*100) / 100
}

// looksRandom reports whether a label looks machine-generated rather than a
// readable word. Dictionary labels ("normal-corporate-site") score high on
// Shannon entropy yet are vowel-rich and hyphen-separated, so entropy alone
// flags far too many false positives. Generated labels show digits, or dense
// consonant runs with few vowels.
func looksRandom(label string) bool {
	if len(label) < 10 {
		return false
	}
	var digits, hyphens, vowels, consonants, run, maxRun int
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
			run = 0
		case c == '-':
			hyphens++
			run = 0
		case strings.IndexByte("aeiou", c) >= 0:
			vowels++
			run = 0
		default:
			consonants++
			run++
			if run > maxRun {
				maxRun = run
			}
		}
	}
	if digits >= 3 {
		return true
	}
	// Hyphen-separated alphabetic words ("tracked-analytics-cdn") read as prose.
	if digits == 0 && hyphens >= 2 && len(strings.Split(label, "-")) >= 3 {
		return false
	}
	if maxRun >= 8 {
		return true
	}
	return consonants-vowels >= 8 && consonants >= 8
}

func computeDomainAnomalies(domMap map[string]*AnalyticsBucket, limit int) []DomainAnomaly {
	out := make([]DomainAnomaly, 0, len(domMap))
	for domain, b := range domMap {
		label, ent := ShannonEntropy(domain)
		reason := ""
		random := looksRandom(label)
		score := int(math.Round(ent * 20))
		if b.Threats > 0 {
			score += 25
		}
		switch {
		case b.Threats > 0:
			reason = "Matched blocklist/rule"
		case ent >= 3.3 && len(label) >= 10 && random:
			reason = "High-entropy DGA candidate"
			score += 20
		case len(label) >= 24 && random:
			reason = "Long label / tunnel suspect"
			score += 15
		default:
			if score < 55 || !random {
				continue
			}
			reason = "Elevated label randomness"
		}
		if score > 100 {
			score = 100
		}
		out = append(out, DomainAnomaly{
			Domain:       domain,
			Label:        label,
			Length:       len(label),
			Entropy:      ent,
			Hits:         b.Total,
			Threats:      b.Threats,
			Reason:       reason,
			AnomalyScore: score,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AnomalyScore != out[j].AnomalyScore {
			return out[i].AnomalyScore > out[j].AnomalyScore
		}
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].Domain < out[j].Domain
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *State) CollectivePatterns(limit int) []CollectivePattern {
	if limit <= 0 {
		limit = 50
	}
	s.mu.RLock()
	events := make([]DNSEvent, len(s.RecentEvents))
	copy(events, s.RecentEvents)
	s.mu.RUnlock()

	type domAgg struct {
		hits     int64
		clients  map[string]struct{}
		category string
		threat   bool
	}
	byDomain := make(map[string]*domAgg)
	for _, ev := range events {
		if ev.Domain == "" {
			continue
		}
		a := byDomain[ev.Domain]
		if a == nil {
			a = &domAgg{clients: make(map[string]struct{})}
			byDomain[ev.Domain] = a
		}
		a.hits++
		if ev.ClientIP != "" {
			a.clients[ev.ClientIP] = struct{}{}
		}
		if ev.Threat {
			a.threat = true
			if a.category == "" {
				a.category = ev.Category
			}
		}
	}

	out := make([]CollectivePattern, 0)
	for dom, a := range byDomain {
		label, ent := ShannonEntropy(dom)
		isHighEnt := ent >= 3.2 && len(label) >= 10 && looksRandom(label)
		if len(a.clients) < 2 && !isHighEnt && !a.threat {
			continue
		}
		pType := "multi_client"
		if a.threat && len(a.clients) >= 2 {
			pType = "coordinated_threat"
		} else if isHighEnt {
			pType = "high_entropy_dga"
		} else if a.threat {
			pType = "threat_beacon"
		}
		clients := make([]string, 0, len(a.clients))
		for c := range a.clients {
			clients = append(clients, c)
		}
		sort.Strings(clients)
		out = append(out, CollectivePattern{
			Domain:      dom,
			PatternType: pType,
			Category:    a.category,
			Hits:        a.hits,
			ClientCount: len(clients),
			Clients:     clients,
			Entropy:     ent,
			Threat:      a.threat,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Threat != out[j].Threat {
			return out[i].Threat
		}
		if out[i].ClientCount != out[j].ClientCount {
			return out[i].ClientCount > out[j].ClientCount
		}
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].Domain < out[j].Domain
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *State) CategoryDomains(category string, limit int) []CategoryDomainEntry {
	if limit <= 0 {
		limit = 200
	}
	cat := strings.TrimSpace(category)
	s.mu.RLock()
	rules := make([]DomainRule, 0, len(s.DomainRules))
	for _, r := range s.DomainRules {
		rules = append(rules, r)
	}
	events := make([]DNSEvent, len(s.RecentEvents))
	copy(events, s.RecentEvents)
	s.mu.RUnlock()

	byDom := make(map[string]*CategoryDomainEntry)
	for _, r := range rules {
		if cat != "" && !strings.EqualFold(r.Category, cat) {
			continue
		}
		byDom[r.Domain] = &CategoryDomainEntry{
			Domain:   r.Domain,
			Category: r.Category,
			Source:   "rule",
		}
	}
	for _, ev := range events {
		if ev.Domain == "" || ev.Category == "" {
			continue
		}
		if cat != "" && !strings.EqualFold(ev.Category, cat) {
			continue
		}
		if e, ok := byDom[ev.Domain]; ok {
			e.Hits++
			if e.Source == "rule" {
				e.Source = "both"
			}
			continue
		}
		byDom[ev.Domain] = &CategoryDomainEntry{
			Domain:   ev.Domain,
			Category: ev.Category,
			Hits:     1,
			Source:   "observed",
		}
	}

	out := make([]CategoryDomainEntry, 0, len(byDom))
	for _, e := range byDom {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].Domain < out[j].Domain
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *State) ASNInsights(geo *GeoIPResolver, limit int) (entries []ASNInsight, unmappedCount int) {
	if limit <= 0 {
		limit = 100
	}
	s.mu.RLock()
	events := make([]DNSEvent, len(s.RecentEvents))
	copy(events, s.RecentEvents)
	s.mu.RUnlock()

	type counts struct {
		q int64
		t int64
	}
	byIP := make(map[string]*counts)
	for _, ev := range events {
		for _, ip := range []string{ev.ClientIP, ev.SenderIP} {
			if ip == "" {
				continue
			}
			c := byIP[ip]
			if c == nil {
				c = &counts{}
				byIP[ip] = c
			}
			c.q++
			if ev.Threat {
				c.t++
			}
		}
	}

	entries = make([]ASNInsight, 0, len(byIP))
	for ip, c := range byIP {
		pt := GeoPoint{IP: ip, CountryCode: "--", CountryName: "Unknown"}
		if geo != nil {
			pt = geo.Lookup(ip)
		}
		if pt.IsPrivate {
			continue
		}
		mapped := pt.ASN > 0
		if !mapped {
			unmappedCount++
		}
		org := pt.Org
		if org == "" {
			org = "Unmapped ASN"
		}
		entries = append(entries, ASNInsight{
			IP:          ip,
			ASN:         pt.ASN,
			Org:         org,
			CountryCode: pt.CountryCode,
			CountryName: pt.CountryName,
			Queries:     c.q,
			Threats:     c.t,
			Mapped:      mapped,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Mapped != entries[j].Mapped {
			return !entries[i].Mapped
		}
		if entries[i].Threats != entries[j].Threats {
			return entries[i].Threats > entries[j].Threats
		}
		if entries[i].Queries != entries[j].Queries {
			return entries[i].Queries > entries[j].Queries
		}
		return entries[i].IP < entries[j].IP
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries, unmappedCount
}
