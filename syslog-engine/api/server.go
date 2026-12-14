package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"syslog-engine/config"
	"syslog-engine/engine"
)

type Server struct {
	cfg      config.Config
	state    *engine.State
	geo      *engine.GeoIPResolver
	webhooks *engine.WebhookDispatcher
	webFS    fs.FS
	mux      *http.ServeMux
	client   *http.Client
}

func NewServer(cfg config.Config, state *engine.State, webFS fs.FS) *Server {
	client := &http.Client{Timeout: 8 * time.Second}
	wh := engine.NewWebhookDispatcher(state, client)
	if state != nil && state.OnThreatHook == nil {
		state.OnThreatHook = wh.HandleThreat
	}
	s := &Server{
		cfg:   cfg,
		state: state,
		geo: engine.NewGeoIPResolver(engine.GeoIPConfig{
			Dir:         cfg.GeoIPDir,
			HomeCountry: cfg.GeoHomeCountry,
			HomeName:    cfg.GeoHomeName,
			HomeCity:    cfg.GeoHomeCity,
			HomeLat:     cfg.GeoHomeLat,
			HomeLon:     cfg.GeoHomeLon,
		}),
		webhooks: wh,
		webFS:    webFS,
		mux:      http.NewServeMux(),
		client:   client,
	}
	s.routes()
	return s
}

func (s *Server) SetTelegramAPIBase(base string) {
	if s.webhooks != nil {
		s.webhooks.SetTelegramAPIBase(base)
	}
}

func (s *Server) Close() error {
	if s.geo != nil {
		return s.geo.Close()
	}
	return nil
}

func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	// Unified Vite frontend (embedded fs.FS)
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	s.mux.HandleFunc("GET /stats", s.handleIndex)
	if s.webFS != nil {
		s.mux.Handle("GET /assets/", http.FileServer(http.FS(s.webFS)))
	}

	// Health & diagnostics
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	s.mux.HandleFunc("GET /api/v1/stats/{senderIP}", s.handleSenderStats)
	s.mux.HandleFunc("GET /api/v1/clients", s.handleClients)
	s.mux.HandleFunc("GET /api/v1/analytics", s.handleAnalytics)
	s.mux.HandleFunc("GET /api/v1/geomap", s.handleGeoMap)
	s.mux.HandleFunc("GET /api/v1/geoip/{ip}", s.handleGeoIP)
	s.mux.HandleFunc("GET /api/v1/storage", s.handleStorageStats)

	// Saved analytics filter presets (SQLite)
	s.mux.HandleFunc("GET /api/v1/filters", s.handleListFilters)
	s.mux.HandleFunc("POST /api/v1/filters", s.handleSaveFilter)
	s.mux.HandleFunc("DELETE /api/v1/filters/{id}", s.handleDeleteFilter)

	// Senders CRUD
	s.mux.HandleFunc("GET /api/v1/senders/hosts", s.handleListSenders)
	s.mux.HandleFunc("POST /api/v1/senders/hosts", s.handleUpsertSender)
	s.mux.HandleFunc("PATCH /api/v1/senders/hosts/{senderIP}", s.handlePatchSender)
	s.mux.HandleFunc("DELETE /api/v1/senders/hosts/{senderIP}", s.handleDeleteSender)

	// Webhooks CRUD + toggle + test
	s.mux.HandleFunc("GET /api/v1/webhooks", s.handleListWebhooks)
	s.mux.HandleFunc("POST /api/v1/webhooks", s.handleCreateWebhook)
	s.mux.HandleFunc("GET /api/v1/webhooks/{id}", s.handleGetWebhook)
	s.mux.HandleFunc("PUT /api/v1/webhooks/{id}", s.handleUpdateWebhook)
	s.mux.HandleFunc("PATCH /api/v1/webhooks/{id}", s.handleUpdateWebhook)
	s.mux.HandleFunc("DELETE /api/v1/webhooks/{id}", s.handleDeleteWebhook)
	s.mux.HandleFunc("PATCH /api/v1/webhooks/{id}/toggle", s.handleToggleWebhook)
	s.mux.HandleFunc("POST /api/v1/webhooks/{id}/test", s.handleTestWebhook)

	// Blocklists, domain threats, ignored domains, datasets (consumed by bgp-rtbh)
	s.mux.HandleFunc("GET /api/v1/blocklists", s.handleBlocklists)
	s.mux.HandleFunc("GET /api/v1/blocklists/search", s.handleBlocklistSearch)
	s.mux.HandleFunc("POST /api/v1/blocklists/reload", s.handleBlocklistsReload)
	s.mux.HandleFunc("GET /api/v1/domain-threats", s.handleDomainThreats)
	s.mux.HandleFunc("POST /api/v1/domain-threats/reload", s.handleDomainThreatsReload)
	s.mux.HandleFunc("GET /api/v1/domain-threats/rules", s.handleListDomainRules)
	s.mux.HandleFunc("POST /api/v1/domain-threats/rules", s.handleUpsertDomainRule)
	s.mux.HandleFunc("DELETE /api/v1/domain-threats/rules/{domain}", s.handleDeleteDomainRule)
	s.mux.HandleFunc("GET /api/v1/ignored-domains", s.handleGetIgnoredDomains)
	s.mux.HandleFunc("POST /api/v1/ignored-domains", s.handleAddIgnoredDomain)
	s.mux.HandleFunc("DELETE /api/v1/ignored-domains/{domain}", s.handleDeleteIgnoredDomain)
	s.mux.HandleFunc("GET /api/v1/unmapped-asns", s.handleUnmappedASNs)
	s.mux.HandleFunc("GET /api/v1/collective-patterns", s.handleCollectivePatterns)
	s.mux.HandleFunc("GET /api/v1/category/{category}/domains", s.handleCategoryDomains)

	// Datasets & checks
	s.mux.HandleFunc("GET /api/v1/dataset/ip", s.handleBlacklistJSON)
	s.mux.HandleFunc("GET /api/v1/dataset/domain", s.handleDomainDataset)
	s.mux.HandleFunc("GET /api/v1/blacklist", s.handleBlacklistJSON)
	s.mux.HandleFunc("GET /api/v1/blacklist.txt", s.handleBlacklistTxt)
	s.mux.HandleFunc("GET /api/v1/docs/datasets", s.handleDatasetDocs)
	s.mux.HandleFunc("GET /api/v1/check", s.handleCheck)
	s.mux.HandleFunc("GET /api/v1/check/ip/{ip}", s.handleCheckIP)
	s.mux.HandleFunc("GET /api/v1/check/domain/{domain}", s.handleCheckDomain)
	s.mux.HandleFunc("GET /api/v1/analyze/{ip}", s.handleCheckIP)

	// Maintenance
	s.mux.HandleFunc("POST /api/v1/redis/clear", s.handleClearCache)
	s.mux.HandleFunc("GET /api/v1/redis/clear", s.handleClearCache)
	s.mux.HandleFunc("POST /api/v1/system/emergency-cleanup", s.handleClearCache)

	// Proxies for the unified dashboard (BGP RTBH + Logixy Engine + NetFlow Engine)
	s.mux.HandleFunc("/api/bgp/", newPrefixProxyHandler(s.cfg.BGPAPIURL, "/api/bgp", "/api", "bgp", s.client))
	s.mux.HandleFunc("/api/logixy/", newPrefixProxyHandler(s.cfg.LogixyAPIURL, "/api/logixy", "", "logixy", s.client))
	s.mux.HandleFunc("/api/netflow/", newPrefixProxyHandler(s.cfg.NetflowAPIURL, "/api/netflow", "", "netflow", s.client))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/stats" {
		http.NotFound(w, r)
		return
	}
	if s.webFS == nil {
		http.Error(w, "UI bundle not loaded", http.StatusServiceUnavailable)
		return
	}
	raw, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		http.Error(w, "index.html not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"service":   "syslog-engine",
		"uptimeSec": int(time.Since(s.state.StartTime).Seconds()),
		"storage":   s.state.StorageStats(),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleStorageStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.state.StorageStats())
}

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if strings.EqualFold(q.Get("format"), "csv") && limit <= 0 {
		limit = 2000
	}
	query := engine.AnalyticsQuery{
		Window:     q.Get("window"),
		Sender:     q.Get("sender"),
		Category:   q.Get("category"),
		Client:     q.Get("client"),
		Domain:     q.Get("domain"),
		TLD:        q.Get("tld"),
		ThreatOnly: q.Get("threatOnly") == "true" || q.Get("threatOnly") == "1",
		GroupBy:    q.Get("groupBy"),
		Limit:      limit,
	}
	res := s.state.BuildAnalytics(query)
	if strings.EqualFold(q.Get("format"), "csv") {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="dpi-analytics.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"timestamp", "senderIP", "clientIP", "domain", "threat", "category"})
		for _, ev := range res.RecentEvents {
			_ = cw.Write([]string{
				ev.Time.UTC().Format(time.RFC3339),
				ev.SenderIP,
				ev.ClientIP,
				ev.Domain,
				strconv.FormatBool(ev.Threat),
				ev.Category,
			})
		}
		cw.Flush()
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListFilters(w http.ResponseWriter, r *http.Request) {
	filters := s.state.ListFilterPresets()
	writeJSON(w, http.StatusOK, map[string]any{"total": len(filters), "filters": filters})
}

func (s *Server) handleSaveFilter(w http.ResponseWriter, r *http.Request) {
	var f engine.SavedFilter
	if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(f.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name required"})
		return
	}
	saved := s.state.SaveFilterPreset(f)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "filter": saved})
}

func (s *Server) handleDeleteFilter(w http.ResponseWriter, r *http.Request) {
	if !s.state.DeleteFilterPreset(r.PathValue("id")) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "filter not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildStatsPayload(""))
}

func (s *Server) handleSenderStats(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("senderIP")
	writeJSON(w, http.StatusOK, s.buildStatsPayload(ip))
}

func (s *Server) buildStatsPayload(filterSender string) map[string]any {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	uptimeSec := time.Since(s.state.StartTime).Seconds()
	if uptimeSec < 1 {
		uptimeSec = 1
	}

	senders := s.state.ListSenders()
	totalQueries := s.state.TotalQueries.Load()
	totalThreats := s.state.TotalThreats.Load()
	threatQueries := s.state.ThreatQueries.Load()

	snap := s.state.StatsSnapshot()
	var byCategory []map[string]any
	var topClients []map[string]any
	qpmCurr := snap.QpmCurrent
	qpmPeak := snap.QpmPeak
	uniqueDomains := snap.UniqueDomains
	clientsWithThreats := snap.ClientsWithThreats

	if filterSender != "" {
		a := s.state.BuildAnalytics(engine.AnalyticsQuery{Window: "all", Sender: filterSender, Limit: 20})
		totalQueries = a.Summary.MatchedEvents
		totalThreats = a.Summary.ThreatEvents
		threatQueries = a.Summary.ThreatEvents
		uniqueDomains = a.Summary.UniqueDomains
		clientsWithThreats = a.Summary.UniqueClients
		for _, g := range a.TopCategories {
			pct := 0.0
			if totalThreats > 0 {
				pct = (float64(g.Threats) / float64(totalThreats)) * 100
			}
			byCategory = append(byCategory, map[string]any{
				"category": g.Key,
				"count":    g.Threats,
				"percent":  pct,
			})
		}
		for _, c := range a.TopClients {
			if c.Threats == 0 {
				continue
			}
			topClients = append(topClients, map[string]any{
				"srcIP": c.Key,
				"total": c.Threats,
			})
		}
	} else {
		for cat, cnt := range snap.CatCounts {
			pct := 0.0
			if totalThreats > 0 {
				pct = (float64(cnt) / float64(totalThreats)) * 100
			}
			byCategory = append(byCategory, map[string]any{
				"category": cat,
				"count":    cnt,
				"percent":  pct,
			})
		}
		sort.Slice(byCategory, func(i, j int) bool {
			return byCategory[i]["count"].(int64) > byCategory[j]["count"].(int64)
		})

		for clientIP, cats := range snap.ClientThreats {
			var tot int64
			var topCat string
			var topCnt int64
			for c, n := range cats {
				tot += n
				if n > topCnt {
					topCnt = n
					topCat = c
				}
			}
			topClients = append(topClients, map[string]any{
				"srcIP":   clientIP,
				"total":   tot,
				"threats": []map[string]any{{"category": topCat, "count": topCnt}},
			})
		}
		sort.Slice(topClients, func(i, j int) bool {
			return topClients[i]["total"].(int64) > topClients[j]["total"].(int64)
		})
		if len(topClients) > 10 {
			topClients = topClients[:10]
		}
	}

	threatRate := 0.0
	if totalQueries > 0 {
		threatRate = (float64(threatQueries) / float64(totalQueries)) * 100
	}

	activeSenders := 0
	for _, sh := range senders {
		if sh.IsOnline {
			activeSenders++
		}
	}

	return map[string]any{
		"overview": map[string]any{
			"uptime":                 map[string]any{"seconds": int(uptimeSec)},
			"totalQueries":           totalQueries,
			"totalThreatenedQueries": threatQueries,
			"threatRate":             threatRate,
			"activeSenders":          activeSenders,
			"totalSenders":           len(senders),
			"clientsWithThreats":     clientsWithThreats,
		},
		"queryRate": map[string]any{
			"averageQps":  float64(totalQueries) / uptimeSec,
			"realtimeQpm": qpmCurr,
			"peakQpm":     qpmPeak,
		},
		"threats": map[string]any{
			"totalEvents": totalThreats,
			"byCategory":  byCategory,
			"topClients":  topClients,
		},
		"pending":   map[string]any{"total": 0},
		"diversity": map[string]any{"uniqueDomains": uniqueDomains},
		"system": map[string]any{
			"process": map[string]any{
				"heapUsed": map[string]any{
					"bytes":     mem.Alloc,
					"formatted": fmt.Sprintf("%.1f MB", float64(mem.Alloc)/(1024*1024)),
				},
			},
		},
	}
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	senders := s.state.ListSenders()
	writeJSON(w, http.StatusOK, map[string]any{
		"total":   len(senders),
		"clients": senders,
	})
}

func (s *Server) handleListSenders(w http.ResponseWriter, r *http.Request) {
	senders := s.state.ListSenders()
	writeJSON(w, http.StatusOK, map[string]any{
		"total":   len(senders),
		"senders": senders,
	})
}

func (s *Server) handleUpsertSender(w http.ResponseWriter, r *http.Request) {
	var sh engine.SenderHost
	if err := json.NewDecoder(r.Body).Decode(&sh); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(sh.SenderIP) == "" || strings.TrimSpace(sh.Hostname) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "senderIP and hostname required"})
		return
	}
	saved := s.state.UpsertSender(sh)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sender": saved})
}

func (s *Server) handlePatchSender(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("senderIP")
	var patch map[string]any
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	updated, ok := s.state.PatchSender(ip, patch)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sender not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sender": updated})
}

func (s *Server) handleDeleteSender(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("senderIP")
	if !s.state.DeleteSender(ip) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sender not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	rules := s.state.ListWebhooks()
	writeJSON(w, http.StatusOK, map[string]any{"total": len(rules), "webhooks": rules})
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var rule engine.WebhookRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rule.ID = ""
	if rule.CooldownMs < 1000 {
		rule.CooldownMs = 60000
	}
	saved := s.state.SaveWebhook(rule)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhook": saved})
}

func (s *Server) handleGetWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, rule := range s.state.ListWebhooks() {
		if rule.ID == id {
			writeJSON(w, http.StatusOK, map[string]any{"webhook": rule})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook not found"})
}

func (s *Server) handleUpdateWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var rule engine.WebhookRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rule.ID = id
	saved := s.state.SaveWebhook(rule)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhook": saved})
}

func (s *Server) handleToggleWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rule, ok := s.state.ToggleWebhook(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webhook": rule})
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.state.DeleteWebhook(id) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	for _, rule := range s.state.ListWebhooks() {
		if rule.ID != id {
			continue
		}
		code, err := s.webhooks.SendRule(r.Context(), rule, map[string]any{
			"event":  "test",
			"source": "syslog-engine",
			"rule":   rule.Name,
		})
		if err != nil {
			if code < 400 {
				code = http.StatusBadGateway
			}
			writeJSON(w, code, map[string]any{"ok": false, "status": code, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": code, "rule": rule.Name})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "webhook not found"})
}

func (s *Server) handleBlocklists(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"summary": s.state.Blocklists.Summary()})
}

func (s *Server) handleBlocklistSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	hits := s.state.Blocklists.Search(q.Get("q"), q.Get("category"), limit)
	writeJSON(w, http.StatusOK, map[string]any{"total": len(hits), "entries": hits})
}

func (s *Server) handleBlocklistsReload(w http.ResponseWriter, r *http.Request) {
	n := s.state.Blocklists.RefreshFromSources(s.cfg.BlocklistDir)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sourcesFetched": n, "summary": s.state.Blocklists.Summary()})
}

func (s *Server) handleDomainThreats(w http.ResponseWriter, r *http.Request) {
	rules := s.state.ListDomainRules()
	writeJSON(w, http.StatusOK, map[string]any{
		"summary": map[string]int{"domains": len(rules)},
		"rules":   rules,
	})
}

func (s *Server) handleListDomainRules(w http.ResponseWriter, r *http.Request) {
	rules := s.state.ListDomainRules()
	writeJSON(w, http.StatusOK, map[string]any{"total": len(rules), "rules": rules})
}

func (s *Server) handleUpsertDomainRule(w http.ResponseWriter, r *http.Request) {
	var rule engine.DomainRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(rule.Domain) == "" || strings.TrimSpace(rule.Category) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain and category required"})
		return
	}
	saved := s.state.UpsertDomainRule(rule)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": saved})
}

func (s *Server) handleDeleteDomainRule(w http.ResponseWriter, r *http.Request) {
	if !s.state.DeleteDomainRule(r.PathValue("domain")) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "domain rule not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDomainThreatsReload(w http.ResponseWriter, r *http.Request) {
	s.handleDomainThreats(w, r)
}

func (s *Server) handleGetIgnoredDomains(w http.ResponseWriter, r *http.Request) {
	domains := s.state.IgnoredList()
	writeJSON(w, http.StatusOK, map[string]any{"total": len(domains), "domains": domains})
}

func (s *Server) handleAddIgnoredDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	domains := s.state.AddIgnoredDomain(body.Domain)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "total": len(domains), "domains": domains})
}

func (s *Server) handleDeleteIgnoredDomain(w http.ResponseWriter, r *http.Request) {
	if !s.state.RemoveIgnoredDomain(r.PathValue("domain")) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "domain not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domains": s.state.IgnoredList()})
}

func (s *Server) handleUnmappedASNs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, unmapped := s.state.ASNInsights(s.geo, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"total":         len(entries),
		"unmappedCount": unmapped,
		"mappedCount":   len(entries) - unmapped,
		"asns":          entries,
	})
}

func (s *Server) handleCollectivePatterns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	patterns := s.state.CollectivePatterns(limit)
	writeJSON(w, http.StatusOK, map[string]any{"total": len(patterns), "patterns": patterns})
}

func (s *Server) handleCategoryDomains(w http.ResponseWriter, r *http.Request) {
	cat := r.PathValue("category")
	domains := s.state.CategoryDomains(cat, 200)
	writeJSON(w, http.StatusOK, map[string]any{"category": cat, "total": len(domains), "domains": domains})
}

func (s *Server) handleBlacklistJSON(w http.ResponseWriter, r *http.Request) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit < 1 || limit > 10000 {
		limit = 500
	}
	slice, total := s.state.Blocklists.Slice((page-1)*limit, limit)
	totalPages := (total + limit - 1) / limit
	if totalPages == 0 {
		totalPages = 1
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"endpoint": r.URL.Path,
		"pagination": map[string]int{
			"page":       page,
			"limit":      limit,
			"total":      total,
			"totalPages": totalPages,
		},
		"data": slice,
	})
}

func (s *Server) handleBlacklistTxt(w http.ResponseWriter, r *http.Request) {
	entries := s.state.Blocklists.Entries()
	var buf strings.Builder
	for _, e := range entries {
		buf.WriteString(e.IP)
		buf.WriteByte('\n')
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(buf.String()))
}

func (s *Server) handleDomainDataset(w http.ResponseWriter, r *http.Request) {
	domains := s.state.CategoryDomains("", 500)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "endpoint": r.URL.Path, "total": len(domains), "data": domains})
}

func (s *Server) handleDatasetDocs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"endpoints": []map[string]string{
			{"path": "/api/v1/dataset/ip", "method": "GET"},
			{"path": "/api/v1/dataset/domain", "method": "GET"},
			{"path": "/api/v1/blacklist", "method": "GET"},
			{"path": "/api/v1/blacklist.txt", "method": "GET"},
		},
	})
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	cat, hit := "", false
	source := ""
	if ip != "" {
		if c, ok := s.state.Blocklists.MatchIP(ip); ok {
			cat, hit, source = c, true, "ip-blocklist"
		}
	}
	if !hit && domain != "" {
		if c, ok := s.state.CheckDomain(domain); ok {
			cat, hit, source = c, true, "domain-rule"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":       ip,
		"domain":   domain,
		"threat":   hit,
		"category": cat,
		"source":   source,
	})
}

func (s *Server) handleCheckIP(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	cat, hit := s.state.Blocklists.MatchIP(ip)
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip, "threat": hit, "category": cat})
}

func (s *Server) handleCheckDomain(w http.ResponseWriter, r *http.Request) {
	d := strings.ToLower(r.PathValue("domain"))
	cat, hit := s.state.CheckDomain(d)
	writeJSON(w, http.StatusOK, map[string]any{"domain": d, "threat": hit, "category": cat})
}

func (s *Server) handleClearCache(w http.ResponseWriter, r *http.Request) {
	s.state.ClearLiveCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Live cache cleared"})
}
