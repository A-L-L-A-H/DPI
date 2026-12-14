package engine

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRecentEvents    = 20000
	maxPerSenderKeys   = 10000
	maxClientThreatIPs = 10000
)

type DNSEvent struct {
	SenderIP string    `json:"senderIP"`
	ClientIP string    `json:"clientIP"`
	Domain   string    `json:"domain"`
	Resolved string    `json:"resolved,omitempty"`
	Category string    `json:"category,omitempty"`
	Threat   bool      `json:"threat"`
	Time     time.Time `json:"timestamp"`
}

type SenderHost struct {
	SenderIP      string `json:"senderIP"`
	Hostname      string `json:"hostname"`
	Description   string `json:"description,omitempty"`
	Location      string `json:"location,omitempty"`
	Permit        bool   `json:"permit"`
	IsAutoCreated bool   `json:"isAutoCreated,omitempty"`
	CreatedAt     string `json:"createdAt"`
	TotalQueries  int64  `json:"totalQueries"`
	FirstSeen     string `json:"firstSeen,omitempty"`
	LastSeen      string `json:"lastSeen,omitempty"`
	IsOnline      bool   `json:"isOnline"`
}

type WebhookRule struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Enabled    bool           `json:"enabled"`
	Type       string         `json:"type"`
	Telegram   *TelegramCfg   `json:"telegram,omitempty"`
	URL        *URLCfg        `json:"url,omitempty"`
	Triggers   WebhookTrigger `json:"triggers"`
	CooldownMs int            `json:"cooldownMs"`
	CreatedAt  string         `json:"createdAt"`
	UpdatedAt  string         `json:"updatedAt"`
}

type TelegramCfg struct {
	BotToken  string `json:"botToken"`
	ChatID    string `json:"chatId"`
	ParseMode string `json:"parseMode,omitempty"`
}

type URLCfg struct {
	Endpoint     string            `json:"endpoint"`
	Method       string            `json:"method,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	BodyTemplate string            `json:"bodyTemplate,omitempty"`
}

type WebhookTrigger struct {
	OnThreat         bool     `json:"onThreat"`
	OnNewSender      bool     `json:"onNewSender"`
	OnHighQpm        bool     `json:"onHighQpm"`
	QpmThreshold     int      `json:"qpmThreshold"`
	ThreatCategories []string `json:"threatCategories,omitempty"`
	SenderFilter     []string `json:"senderFilter,omitempty"`
	MinThreatCount   int      `json:"minThreatCount,omitempty"`
}

type ThreatDetection struct {
	IP        string `json:"ip,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Category  string `json:"category"`
	ClientIP  string `json:"srcIP,omitempty"`
	SenderIP  string `json:"senderIP,omitempty"`
	Timestamp string `json:"timestamp"`
}

type senderLive struct {
	Total      int64
	Threats    int64
	FirstSeen  time.Time
	LastSeen   time.Time
	ClientHits map[string]int64
	DomainHits map[string]int64
	CatHits    map[string]int64
}

type State struct {
	mu             sync.RWMutex
	StartTime      time.Time
	DataDir        string
	db             *sqliteConfigStore
	Blocklists     *BlocklistStore
	Senders        map[string]*SenderHost
	LiveSenders    map[string]*senderLive
	IgnoredDomains map[string]bool
	DomainRules    map[string]DomainRule
	Webhooks       []WebhookRule
	SavedFilters   []SavedFilter
	Detections     []ThreatDetection
	RecentEvents   []DNSEvent
	ClientThreats  map[string]map[string]int64
	UniqueDomains  map[string]struct{}
	CatCounts      map[string]int64
	TotalQueries   atomic.Int64
	TotalThreats   atomic.Int64
	ThreatQueries  atomic.Int64
	QpmWindowStart time.Time
	QpmCurrent     int64
	QpmPeak        int64
	OnThreatHook   func(ThreatDetection)
}

var (
	reBindQuery = regexp.MustCompile(`client\s+(?:@\S+\s+)?(\d+\.\d+\.\d+\.\d+)#\d+.*?\(([^)]+)\):\s+query:\s+(\S+)`)
	reDnsmasq   = regexp.MustCompile(`query\[[A-Z0-9]+\]\s+(\S+)\s+from\s+(\d+\.\d+\.\d+\.\d+)`)
	reIPv4      = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reDomain    = regexp.MustCompile(`\b([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)\b`)
)

func NewState(dataDir string, bl *BlocklistStore) *State {
	if bl == nil {
		bl = NewBlocklistStore()
	}
	s := &State{
		StartTime:      time.Now().UTC(),
		DataDir:        dataDir,
		Blocklists:     bl,
		Senders:        make(map[string]*SenderHost),
		LiveSenders:    make(map[string]*senderLive),
		IgnoredDomains: make(map[string]bool),
		DomainRules:    make(map[string]DomainRule),
		ClientThreats:  make(map[string]map[string]int64),
		UniqueDomains:  make(map[string]struct{}),
		CatCounts:      make(map[string]int64),
		QpmWindowStart: time.Now().UTC().Truncate(time.Minute),
	}
	if store, err := openSQLiteConfigStore(dataDir); err == nil && store != nil {
		s.db = store
		s.Senders, s.IgnoredDomains, s.DomainRules, s.Webhooks, s.SavedFilters = store.loadAll()
	}
	return s
}

func (s *State) Close() error {
	if s.db != nil {
		return s.db.close()
	}
	return nil
}

func (s *State) StorageStats() map[string]any {
	return s.db.statsSummary()
}

// ParseDNSLine extracts client IP and queried domain from BIND/dnsmasq/syslog lines.
func ParseDNSLine(line, senderIP string) DNSEvent {
	ev := DNSEvent{SenderIP: senderIP, Time: time.Now().UTC()}
	if m := reBindQuery.FindStringSubmatch(line); len(m) == 4 {
		ev.ClientIP = m[1]
		ev.Domain = strings.ToLower(strings.TrimSuffix(m[3], "."))
		return ev
	}
	if m := reDnsmasq.FindStringSubmatch(line); len(m) == 3 {
		ev.Domain = strings.ToLower(strings.TrimSuffix(m[1], "."))
		ev.ClientIP = m[2]
		return ev
	}
	if ipMatch := reIPv4.FindStringSubmatch(line); len(ipMatch) == 2 {
		if addr, err := netip.ParseAddr(ipMatch[1]); err == nil {
			ev.ClientIP = addr.String()
		}
	}
	// Skip IPv4-shaped tokens: the client address often precedes the queried name.
	for _, domMatch := range reDomain.FindAllStringSubmatch(line, -1) {
		if len(domMatch) != 2 {
			continue
		}
		cand := strings.ToLower(domMatch[1])
		if _, err := netip.ParseAddr(cand); err == nil {
			continue
		}
		ev.Domain = cand
		break
	}
	return ev
}

// IngestLine records a syslog packet, checks blocklists/domain rules, and returns the parsed event.
func (s *State) IngestLine(line, senderIP string) DNSEvent {
	ev := ParseDNSLine(line, senderIP)

	now := time.Now().UTC()
	ev.Time = now
	var triggered *ThreatDetection

	s.mu.Lock()
	if sh, ok := s.Senders[senderIP]; ok {
		if !sh.Permit {
			if live, lok := s.LiveSenders[senderIP]; lok {
				live.LastSeen = now
			}
			s.mu.Unlock()
			return ev
		}
	} else if senderIP != "" {
		sh := &SenderHost{
			SenderIP:      senderIP,
			Hostname:      senderIP,
			Permit:        true,
			IsAutoCreated: true,
			CreatedAt:     now.Format(time.RFC3339),
		}
		s.Senders[senderIP] = sh
		_ = s.db.upsertSender(*sh)
	}

	s.TotalQueries.Add(1)

	live, ok := s.LiveSenders[senderIP]
	if !ok {
		live = &senderLive{
			FirstSeen:  now,
			ClientHits: make(map[string]int64),
			DomainHits: make(map[string]int64),
			CatHits:    make(map[string]int64),
		}
		s.LiveSenders[senderIP] = live
	}
	live.Total++
	live.LastSeen = now
	if ev.ClientIP != "" {
		if _, exists := live.ClientHits[ev.ClientIP]; exists || len(live.ClientHits) < maxPerSenderKeys {
			live.ClientHits[ev.ClientIP]++
		}
	}
	ignored := isDomainIgnoredLocked(s.IgnoredDomains, ev.Domain)
	if ev.Domain != "" && !ignored {
		if _, exists := live.DomainHits[ev.Domain]; exists || len(live.DomainHits) < maxPerSenderKeys {
			live.DomainHits[ev.Domain]++
		}
		if len(s.UniqueDomains) < 50000 {
			s.UniqueDomains[ev.Domain] = struct{}{}
		}
	}

	minute := now.Truncate(time.Minute)
	if minute.After(s.QpmWindowStart) {
		s.QpmWindowStart = minute
		s.QpmCurrent = 0
	}
	s.QpmCurrent++
	if s.QpmCurrent > s.QpmPeak {
		s.QpmPeak = s.QpmCurrent
	}

	// Check blocklist / domain threats
	if ev.ClientIP != "" {
		if cat, hit := s.Blocklists.MatchIP(ev.ClientIP); hit {
			ev.Threat = true
			ev.Category = cat
		}
	}
	if !ev.Threat && ev.Domain != "" && !ignored {
		if cat, hit := matchDomainRuleLocked(s.DomainRules, ev.Domain); hit {
			ev.Threat = true
			ev.Category = cat
		}
	}

	if ev.Threat {
		s.TotalThreats.Add(1)
		s.ThreatQueries.Add(1)
		live.Threats++
		live.CatHits[ev.Category]++
		s.CatCounts[ev.Category]++
		if ev.ClientIP != "" {
			if s.ClientThreats[ev.ClientIP] != nil || len(s.ClientThreats) < maxClientThreatIPs {
				if s.ClientThreats[ev.ClientIP] == nil {
					s.ClientThreats[ev.ClientIP] = make(map[string]int64)
				}
				s.ClientThreats[ev.ClientIP][ev.Category]++
			}
		}
		det := ThreatDetection{
			IP:        ev.ClientIP,
			Domain:    ev.Domain,
			Category:  ev.Category,
			ClientIP:  ev.ClientIP,
			SenderIP:  senderIP,
			Timestamp: now.Format(time.RFC3339),
		}
		s.Detections = append(s.Detections, det)
		if len(s.Detections) > 5000 {
			s.Detections = s.Detections[len(s.Detections)-5000:]
		}
		triggered = &det
	}

	s.RecentEvents = append(s.RecentEvents, ev)
	if len(s.RecentEvents) > maxRecentEvents {
		s.RecentEvents = s.RecentEvents[len(s.RecentEvents)-maxRecentEvents:]
	}

	hook := s.OnThreatHook
	s.mu.Unlock()

	if triggered != nil && hook != nil {
		go hook(*triggered)
	}
	return ev
}

func isDomainIgnoredLocked(ignored map[string]bool, domain string) bool {
	if domain == "" {
		return false
	}
	d := strings.ToLower(domain)
	for {
		if ignored[d] {
			return true
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 || idx == len(d)-1 {
			return false
		}
		d = d[idx+1:]
	}
}

func matchDomainRuleLocked(rules map[string]DomainRule, domain string) (string, bool) {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for d != "" {
		if r, ok := rules[d]; ok {
			return r.Category, true
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 || idx == len(d)-1 {
			return "", false
		}
		d = d[idx+1:]
	}
	return "", false
}

func (s *State) ListSenders() []SenderHost {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SenderHost, 0, len(s.Senders))
	now := time.Now().UTC()
	for ip, sh := range s.Senders {
		copySh := *sh
		copySh.SenderIP = ip
		if live, ok := s.LiveSenders[ip]; ok {
			copySh.TotalQueries = live.Total
			copySh.FirstSeen = live.FirstSeen.Format(time.RFC3339)
			copySh.LastSeen = live.LastSeen.Format(time.RFC3339)
			copySh.IsOnline = now.Sub(live.LastSeen) < 5*time.Minute
		}
		out = append(out, copySh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SenderIP < out[j].SenderIP })
	return out
}

func (s *State) UpsertSender(sh SenderHost) SenderHost {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sh.CreatedAt == "" {
		if existing, ok := s.Senders[sh.SenderIP]; ok && existing.CreatedAt != "" {
			sh.CreatedAt = existing.CreatedAt
		} else {
			sh.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
	}
	s.Senders[sh.SenderIP] = &sh
	_ = s.db.upsertSender(sh)
	return sh
}

func (s *State) PatchSender(ip string, patch map[string]any) (SenderHost, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.Senders[ip]
	if !ok {
		return SenderHost{}, false
	}
	if v, ok := patch["hostname"].(string); ok {
		sh.Hostname = v
	}
	if v, ok := patch["description"].(string); ok {
		sh.Description = v
	}
	if v, ok := patch["location"].(string); ok {
		sh.Location = v
	}
	if v, ok := patch["permit"].(bool); ok {
		sh.Permit = v
	}
	_ = s.db.upsertSender(*sh)
	return *sh, true
}

func (s *State) DeleteSender(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.Senders[ip]; !ok {
		return false
	}
	delete(s.Senders, ip)
	_ = s.db.deleteSender(ip)
	return true
}

func (s *State) AddIgnoredDomain(domain string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	if d != "" {
		s.IgnoredDomains[d] = true
		_ = s.db.addIgnoredDomain(d)
	}
	return s.ignoredListLocked()
}

func (s *State) RemoveIgnoredDomain(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	if !s.IgnoredDomains[d] {
		return false
	}
	delete(s.IgnoredDomains, d)
	_ = s.db.removeIgnoredDomain(d)
	return true
}

func (s *State) IgnoredList() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ignoredListLocked()
}

func (s *State) ignoredListLocked() []string {
	out := make([]string, 0, len(s.IgnoredDomains))
	for d := range s.IgnoredDomains {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func (s *State) ListDomainRules() []DomainRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DomainRule, 0, len(s.DomainRules))
	for _, r := range s.DomainRules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

func (s *State) UpsertDomainRule(r DomainRule) DomainRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Domain = strings.ToLower(strings.TrimSpace(r.Domain))
	if r.Type == "" {
		r.Type = "Threats"
	}
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if r.Domain != "" && r.Category != "" {
		s.DomainRules[r.Domain] = r
		_ = s.db.upsertDomainRule(r)
	}
	return r
}

func (s *State) DeleteDomainRule(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	if _, ok := s.DomainRules[d]; !ok {
		return false
	}
	delete(s.DomainRules, d)
	_ = s.db.deleteDomainRule(d)
	return true
}

func (s *State) ListWebhooks() []WebhookRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]WebhookRule, len(s.Webhooks))
	copy(out, s.Webhooks)
	return out
}

func (s *State) SaveWebhook(rule WebhookRule) WebhookRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if rule.ID == "" {
		rule.ID = fmt.Sprintf("wh_%d", time.Now().UnixNano())
		rule.CreatedAt = now
	}
	rule.UpdatedAt = now
	for i := range s.Webhooks {
		if s.Webhooks[i].ID == rule.ID {
			if rule.CreatedAt == "" {
				rule.CreatedAt = s.Webhooks[i].CreatedAt
			}
			s.Webhooks[i] = rule
			_ = s.db.upsertWebhook(rule)
			return rule
		}
	}
	s.Webhooks = append(s.Webhooks, rule)
	_ = s.db.upsertWebhook(rule)
	return rule
}

func (s *State) ToggleWebhook(id string) (WebhookRule, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Webhooks {
		if s.Webhooks[i].ID == id {
			s.Webhooks[i].Enabled = !s.Webhooks[i].Enabled
			s.Webhooks[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			_ = s.db.upsertWebhook(s.Webhooks[i])
			return s.Webhooks[i], true
		}
	}
	return WebhookRule{}, false
}

func (s *State) DeleteWebhook(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Webhooks {
		if s.Webhooks[i].ID == id {
			s.Webhooks = append(s.Webhooks[:i], s.Webhooks[i+1:]...)
			_ = s.db.deleteWebhook(id)
			return true
		}
	}
	return false
}

func (s *State) ListFilterPresets() []SavedFilter {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SavedFilter, len(s.SavedFilters))
	copy(out, s.SavedFilters)
	return out
}

func (s *State) SaveFilterPreset(f SavedFilter) SavedFilter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.ID == "" {
		f.ID = newPresetID()
	}
	if f.CreatedAt == "" {
		f.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if f.Engine == "" {
		f.Engine = "syslog"
	}
	for i := range s.SavedFilters {
		if s.SavedFilters[i].ID == f.ID {
			s.SavedFilters[i] = f
			_ = s.db.saveFilterPreset(f)
			return f
		}
	}
	s.SavedFilters = append([]SavedFilter{f}, s.SavedFilters...)
	_ = s.db.saveFilterPreset(f)
	return f
}

func (s *State) DeleteFilterPreset(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.SavedFilters {
		if s.SavedFilters[i].ID == id {
			s.SavedFilters = append(s.SavedFilters[:i], s.SavedFilters[i+1:]...)
			_ = s.db.deleteFilterPreset(id)
			return true
		}
	}
	return false
}

func (s *State) ClearLiveCache() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LiveSenders = make(map[string]*senderLive)
	s.Detections = nil
	s.RecentEvents = nil
	s.ClientThreats = make(map[string]map[string]int64)
	s.UniqueDomains = make(map[string]struct{})
	s.CatCounts = make(map[string]int64)
	s.TotalQueries.Store(0)
	s.TotalThreats.Store(0)
	s.ThreatQueries.Store(0)
	s.QpmCurrent = 0
}

type StatsSnapshot struct {
	QpmCurrent         int64
	QpmPeak            int64
	UniqueDomains      int
	ClientsWithThreats int
	CatCounts          map[string]int64
	ClientThreats      map[string]map[string]int64
}

func (s *State) StatsSnapshot() StatsSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cats := make(map[string]int64, len(s.CatCounts))
	for k, v := range s.CatCounts {
		cats[k] = v
	}
	clients := make(map[string]map[string]int64, len(s.ClientThreats))
	for c, m := range s.ClientThreats {
		inner := make(map[string]int64, len(m))
		for k, v := range m {
			inner[k] = v
		}
		clients[c] = inner
	}
	return StatsSnapshot{
		QpmCurrent:         s.QpmCurrent,
		QpmPeak:            s.QpmPeak,
		UniqueDomains:      len(s.UniqueDomains),
		ClientsWithThreats: len(s.ClientThreats),
		CatCounts:          cats,
		ClientThreats:      clients,
	}
}

func (s *State) DomainThreatCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.DomainRules)
}

func (s *State) CheckDomain(domain string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return matchDomainRuleLocked(s.DomainRules, domain)
}
