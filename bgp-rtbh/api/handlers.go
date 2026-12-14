package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"bgp-rtbh/config"
	"bgp-rtbh/feeds"
	"bgp-rtbh/models"
	"bgp-rtbh/pb"
	"bgp-rtbh/peers"
)

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	peerCount := s.manager.PeerStore.PeerCount()
	dynamicCount := s.manager.DynamicRouteCount()
	routeCount := s.manager.RouteCount()
	syslogStats := s.manager.GetSyslogStats()

	sessionStats := s.manager.GetPeerStats()
	connectedPeers := 0
	for _, stat := range sessionStats {
		if strings.Contains(strings.ToUpper(stat.SessionState), "ESTABLISHED") {
			connectedPeers++
		}
	}
	disconnectedPeers := peerCount - connectedPeers
	if disconnectedPeers < 0 {
		disconnectedPeers = 0
	}

	status := map[string]interface{}{
		"local_as":             s.manager.Config.LocalAS,
		"router_id":            s.manager.Config.RouterID,
		"peer_count":           peerCount,
		"connected_peers":      connectedPeers,
		"disconnected_peers":   disconnectedPeers,
		"dynamic_routes_count": dynamicCount,
		"route_count":          routeCount,
		"syslog_stats":         syslogStats,
		"status":               "running",
	}
	json.NewEncoder(w).Encode(status)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.manager.ActivityLogs())
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodGet {
		global := s.manager.ConfigStore.GetGlobal()
		localAS := global.LocalAS
		routerID := global.RouterID
		if localAS == 0 {
			localAS = s.manager.Config.LocalAS
		}
		if routerID == "" {
			routerID = s.manager.Config.RouterID
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"local_as":         localAS,
			"router_id":        routerID,
			"dynamic_duration": global.DynamicDuration,
			"min_threat_score": global.MinThreatScore,
			"app_name":         global.AppName,
		})
		return
	}

	if r.Method == http.MethodPost {
		var cfg config.GlobalConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if cfg.LocalAS == 0 || cfg.RouterID == "" {
			http.Error(w, "local_as and router_id required", http.StatusBadRequest)
			return
		}

		if cfg.AppName == "" {
			cfg.AppName = "NextBGP RTBH"
		}

		base := s.manager.ConfigStore.GetGlobal()
		if cfg.DynamicDuration <= 0 {
			cfg.DynamicDuration = base.DynamicDuration
			if cfg.DynamicDuration <= 0 {
				cfg.DynamicDuration = models.DefaultDynamicDuration
			}
		}
		if cfg.MinThreatScore < 0 || cfg.MinThreatScore > 100 {
			cfg.MinThreatScore = base.MinThreatScore
			if cfg.MinThreatScore <= 0 {
				cfg.MinThreatScore = models.DefaultMinThreatScore
			}
		}

		if err := s.manager.ConfigStore.Save(cfg); err != nil {
			http.Error(w, "Failed to save config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		s.manager.Config.LocalAS = cfg.LocalAS
		s.manager.Config.RouterID = cfg.RouterID

		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status": "ok", "message": "Configuration saved. Service restarting..."}`))
		go func() {
			time.Sleep(1 * time.Second)
			log.Println("Restarting service due to configuration change...")
			os.Exit(0)
		}()
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodPost {
		var req struct {
			Prefix   string `json:"prefix"`
			Duration int    `json:"duration"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Prefix == "" {
			http.Error(w, "prefix required", http.StatusBadRequest)
			return
		}

		// Use shared NormalizeCIDR helper instead of duplicated logic
		cidr, err := models.NormalizeCIDR(req.Prefix)
		if err != nil {
			http.Error(w, "invalid prefix or IP", http.StatusBadRequest)
			return
		}

		duration := req.Duration
		if duration <= 0 {
			global := s.manager.ConfigStore.GetGlobal()
			duration = global.DynamicDuration
			if duration < models.DefaultManualMinDuration {
				duration = models.DefaultManualMinDuration
			}
		}

		if s.manager.IsWhitelisted(cidr) {
			s.manager.AddLog(fmt.Sprintf("Failed to manual block %s: IP is whitelisted", cidr), "warning")
			http.Error(w, "prefix is whitelisted", http.StatusForbidden)
			return
		}

		// FIX: RegisterDynamicRoute now schedules withdrawal goroutine
		// Previously manual routes were never auto-withdrawn
		s.manager.RegisterDynamicRoute(cidr, time.Duration(duration)*time.Minute)

		if err := s.manager.AnnounceBlackhole(cidr, "dynamic"); err != nil {
			s.manager.AddLog(fmt.Sprintf("Failed to blackhole %s: %v", cidr, err), "error")
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		s.manager.AddLog(fmt.Sprintf("Manually blackholed %s for %d min", cidr, duration), "warning")
		w.WriteHeader(http.StatusOK)
		return
	}

	// GET - list all routes
	if r.Method == http.MethodGet {
		routes := s.manager.GetRoutes()

		// Also include active feed routes
		activeFeeds := s.manager.FeedStore.GetActiveFeeds()
		for _, feed := range activeFeeds {
			for _, prefix := range feed.Prefixes {
				routes = append(routes, models.RouteInfo{
					Prefix: prefix,
					Source: "feed",
				})
			}
		}

		json.NewEncoder(w).Encode(map[string]interface{}{
			"count":  len(routes),
			"routes": routes,
		})
		return
	}

	// DELETE - remove a route
	if r.Method == http.MethodDelete {
		prefix := r.URL.Query().Get("prefix")
		if prefix == "" {
			http.Error(w, "prefix required", http.StatusBadRequest)
			return
		}

		// Use shared NormalizeCIDR helper
		cidr, err := models.NormalizeCIDR(prefix)
		if err != nil {
			http.Error(w, "invalid prefix", http.StatusBadRequest)
			return
		}

		// 1. Local Withdrawal
		if err := s.manager.WithdrawBlackhole(cidr); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.manager.RemoveDynamicRoute(cidr)

		// 2. PocketBase update (mark inactive)
		if s.manager.PBClient != nil {
			record := pb.IPBlacklistRecord{
				Prefix: cidr,
				Active: false,
			}
			if err := s.manager.PBClient.UpsertIPBlacklistRecord(s.manager.Config.PBCollection, record); err != nil {
				log.Printf("[PocketBase] Failed to deactivate route: %v", err)
			}
		}

		s.manager.AddLog(fmt.Sprintf("Manually removed blackhole for %s", cidr), "warning")
		w.WriteHeader(http.StatusOK)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodGet {
		allPeers := s.manager.PeerStore.GetPeers()
		sessionStats := s.manager.GetPeerStats()
		result := make([]models.PeerResponse, 0, len(allPeers))
		for _, p := range allPeers {
			stat, ok := sessionStats[p.Address]
			if !ok {
				stat = models.PeerStats{
					SessionState: "IDLE",
					Uptime:       "-",
					Downtime:     "-",
				}
			}
			result = append(result, models.PeerResponse{
				ASN:           p.ASN,
				Address:       p.Address,
				TenantName:    p.TenantName,
				SessionState:  stat.SessionState,
				Connected:     strings.Contains(strings.ToUpper(stat.SessionState), "ESTABLISHED"),
				Stats:         stat,
				RouteTypes:    p.RouteTypes,
				Subscriptions: p.Subscriptions,
			})
		}
		json.NewEncoder(w).Encode(result)
		return
	}

	if r.Method == http.MethodPost {
		var p peers.PeerConfig
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if net.ParseIP(p.Address) == nil || p.ASN == 0 {
			http.Error(w, "address and asn required", http.StatusBadRequest)
			return
		}
		p.RouteTypes = models.NormalizeRouteTypes(p.RouteTypes)

		if err := s.manager.PeerStore.AddPeer(p); err != nil {
			if err == os.ErrExist {
				http.Error(w, "peer address already exists", http.StatusConflict)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.manager.AddBGPPeer(p); err != nil {
			_ = s.manager.PeerStore.RemovePeer(p.Address)
			http.Error(w, "failed to apply peer policy to BGP runtime", http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(p)
		return
	}

	if r.Method == http.MethodPut {
		var req models.PeerUpdateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Address == "" || req.ASN == 0 {
			http.Error(w, "address and asn required", http.StatusBadRequest)
			return
		}
		if net.ParseIP(req.Address) == nil {
			http.Error(w, "invalid peer address", http.StatusBadRequest)
			return
		}
		if req.OldAddress == "" {
			req.OldAddress = req.Address
		}
		req.RouteTypes = models.NormalizeRouteTypes(req.RouteTypes)

		previous, found := s.manager.PeerStore.GetPeer(req.OldAddress)
		if !found {
			http.Error(w, "peer not found", http.StatusNotFound)
			return
		}

		updated := peers.PeerConfig{
			ASN:           req.ASN,
			Address:       req.Address,
			TenantName:    req.TenantName,
			RouteTypes:    req.RouteTypes,
			Subscriptions: req.Subscriptions,
		}

		if err := s.manager.PeerStore.UpdatePeer(req.OldAddress, updated); err != nil {
			if err == os.ErrNotExist {
				http.Error(w, "peer not found", http.StatusNotFound)
				return
			}
			if err == os.ErrExist {
				http.Error(w, "peer address already exists", http.StatusConflict)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if err := s.manager.RemoveBGPPeer(req.OldAddress); err != nil {
			_ = s.manager.PeerStore.UpdatePeer(updated.Address, previous)
			http.Error(w, "failed to remove old peer from BGP runtime", http.StatusInternalServerError)
			return
		}
		if err := s.manager.AddBGPPeer(updated); err != nil {
			_ = s.manager.PeerStore.UpdatePeer(updated.Address, previous)
			_ = s.manager.AddBGPPeer(previous)
			http.Error(w, "failed to apply updated policy to BGP runtime", http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(updated)
		return
	}

	if r.Method == http.MethodDelete {
		address := r.URL.Query().Get("address")
		if address == "" {
			http.Error(w, "address required", http.StatusBadRequest)
			return
		}
		if err := s.manager.PeerStore.RemovePeer(address); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := s.manager.RemoveBGPPeer(address); err != nil {
			log.Printf("Failed to remove BGP peer: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var alert models.AlertPayload
	if err := json.NewDecoder(r.Body).Decode(&alert); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Normalize Threats to string
	var threatsStr string
	switch v := alert.Threats.(type) {
	case string:
		threatsStr = v
	case []interface{}:
		var parts []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				parts = append(parts, s)
			}
		}
		threatsStr = strings.Join(parts, ", ")
	}

	// Check Minimum Score
	minScore := s.manager.ConfigStore.GetGlobal().MinThreatScore
	if alert.ThreatScore < minScore {
		log.Printf("[Alert-Ignored] Score too low: %d (Min: %d)", alert.ThreatScore, minScore)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(fmt.Sprintf("Ignored: Score %d < %d", alert.ThreatScore, minScore)))
		return
	}

	// Decide what to block
	ipsToBlock := []string{}
	if alert.DstIP != "" {
		ipsToBlock = append(ipsToBlock, alert.DstIP)
	}
	if strings.Contains(threatsStr, "Botnet/Spam") && alert.SrcIP != "" {
		ipsToBlock = append(ipsToBlock, alert.SrcIP)
	}
	if len(ipsToBlock) == 0 {
		http.Error(w, "Missing both srcIP and dstIP", http.StatusBadRequest)
		return
	}

	// Dynamic Duration: 1 score point = 5 minutes
	durationMins := alert.ThreatScore * 5
	if durationMins <= 0 {
		durationMins = 5 // Minimum 5 minutes
	}
	duration := time.Duration(durationMins) * time.Minute

	for _, rawIP := range ipsToBlock {
		cidr, err := models.NormalizeCIDR(rawIP)
		if err != nil {
			log.Printf("[Alert-Warning] Skipping invalid IP: %s", rawIP)
			continue
		}

		log.Printf("[Alert] Threat: %s (Score: %d). Blackholing for %d min.", cidr, alert.ThreatScore, durationMins)

		if s.manager.IsWhitelisted(cidr) {
			s.manager.AddLog(fmt.Sprintf("Ignored Threat %s: IP is whitelisted", cidr), "info")
			continue
		}

		// Save to PocketBase if available
		if s.manager.PBClient != nil {
			record := pb.IPBlacklistRecord{
				Prefix:      cidr,
				Type:        "dynamic",
				Score:       alert.ThreatScore,
				ThreatTypes: threatsStr,
				ExpiresAt:   pb.PBTime(time.Now().Add(duration)),
				Active:      true,
			}
			// 1. Always announce and register locally first for immediate protection
			if err := s.manager.AnnounceBlackhole(cidr, "dynamic"); err != nil {
				log.Printf("[Alert] Local announcement failed: %v", err)
			}
			s.manager.RegisterDynamicRoute(cidr, duration)

			// 2. Sync to PocketBase in the background/secondary
			if err := s.manager.PBClient.UpsertIPBlacklistRecord(s.manager.Config.PBCollection, record); err != nil {
				log.Printf("[PocketBase] Failed to upsert alert: %v", err)
			} else {
				s.manager.AddLog(fmt.Sprintf("Threat upserted to PocketBase: %s (Score: %d).", cidr, alert.ThreatScore), "success")
			}
		} else {
			// Pure local mode if no PocketBase
			if err := s.manager.AnnounceBlackhole(cidr, "dynamic"); err != nil {
				log.Printf("[Alert] Failed to announce %s: %v", cidr, err)
				continue
			}
			s.manager.AddLog(fmt.Sprintf("Threat detected: %s (Score: %d). Blackholed local.", cidr, alert.ThreatScore), "danger")
			s.manager.RegisterDynamicRoute(cidr, duration)
		}
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("Processed"))
}

func (s *Server) handleFeeds(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodGet {
		allFeeds := s.manager.FeedStore.GetFeeds()
		json.NewEncoder(w).Encode(allFeeds)
		return
	}

	if r.Method == http.MethodPost {
		var f struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Prefixes    []string `json:"prefixes"`
			NextHop     string   `json:"next_hop"`
			Community   string   `json:"community"`
			Active      bool     `json:"active"`
		}
		if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if f.Name == "" || len(f.Prefixes) == 0 {
			http.Error(w, "name and prefixes required", http.StatusBadRequest)
			return
		}

		// Validate community format if provided
		if f.Community != "" {
			if _, err := models.ParseCommunity(f.Community); err != nil {
				http.Error(w, "invalid community format: "+err.Error(), http.StatusBadRequest)
				return
			}
		}

		// Validate all prefixes
		for _, p := range f.Prefixes {
			if _, err := models.NormalizeCIDR(p); err != nil {
				http.Error(w, fmt.Sprintf("invalid prefix %q: %v", p, err), http.StatusBadRequest)
				return
			}
		}

		newFeed := feeds.Feed{
			Name:        f.Name,
			Description: f.Description,
			Prefixes:    f.Prefixes,
			NextHop:     f.NextHop,
			Community:   f.Community,
			Active:      f.Active,
		}

		created, err := s.manager.FeedStore.AddFeed(newFeed)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}

		// Announce if active
		if created.Active {
			if err := s.manager.AnnounceFeedRoutes(created); err != nil {
				log.Printf("[Feed] Announce error for %s: %v", created.Name, err)
			}
			s.manager.AddLog(fmt.Sprintf("Feed created and announced: %s (%d prefixes)", created.Name, len(created.Prefixes)), "success")
		} else {
			s.manager.AddLog(fmt.Sprintf("Feed created (inactive): %s", created.Name), "info")
		}

		json.NewEncoder(w).Encode(created)
		return
	}

	if r.Method == http.MethodPut {
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}

		oldFeed, found := s.manager.FeedStore.GetFeed(id)
		if !found {
			http.Error(w, "feed not found", http.StatusNotFound)
			return
		}

		var f struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Prefixes    []string `json:"prefixes"`
			NextHop     string   `json:"next_hop"`
			Community   string   `json:"community"`
			Active      bool     `json:"active"`
		}
		if err := json.NewDecoder(r.Body).Decode(&f); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if f.Name == "" || len(f.Prefixes) == 0 {
			http.Error(w, "name and prefixes required", http.StatusBadRequest)
			return
		}

		if f.Community != "" {
			if _, err := models.ParseCommunity(f.Community); err != nil {
				http.Error(w, "invalid community format: "+err.Error(), http.StatusBadRequest)
				return
			}
		}

		// Withdraw old routes first
		if oldFeed.Active {
			s.manager.WithdrawFeedRoutes(oldFeed)
		}

		updated := feeds.Feed{
			Name:        f.Name,
			Description: f.Description,
			Prefixes:    f.Prefixes,
			NextHop:     f.NextHop,
			Community:   f.Community,
			Active:      f.Active,
		}

		result, err := s.manager.FeedStore.UpdateFeed(id, updated)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// Re-announce if active
		if result.Active {
			if err := s.manager.AnnounceFeedRoutes(result); err != nil {
				log.Printf("[Feed] Re-announce error for %s: %v", result.Name, err)
			}
		}

		s.manager.AddLog(fmt.Sprintf("Feed updated: %s", result.Name), "info")
		json.NewEncoder(w).Encode(result)
		return
	}

	if r.Method == http.MethodDelete {
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}

		feed, found := s.manager.FeedStore.GetFeed(id)
		if !found {
			http.Error(w, "feed not found", http.StatusNotFound)
			return
		}

		// Withdraw all routes
		if feed.Active {
			s.manager.WithdrawFeedRoutes(feed)
		}

		if err := s.manager.FeedStore.RemoveFeed(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		s.manager.AddLog(fmt.Sprintf("Feed deleted: %s", feed.Name), "warning")
		w.WriteHeader(http.StatusOK)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}
