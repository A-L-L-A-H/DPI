package bgp

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/server"
	"github.com/sirupsen/logrus"

	"bgp-rtbh/config"
	"bgp-rtbh/feeds"
	"bgp-rtbh/models"
	"bgp-rtbh/pb"
	"bgp-rtbh/peers"
)

// BGPManager handles BGP session and route injection
type BGPManager struct {
	Config      config.BGPConfig
	PeerStore   *peers.PeerStore
	ConfigStore *config.ConfigStore
	FeedStore   *feeds.FeedStore

	server      *gobgp.BgpServer
	blacklisted map[string]bool
	mu          sync.RWMutex

	feedTracker *feedRouteTracker

	dynamicRoutes map[string]time.Time
	dynamicMu     sync.RWMutex
	dynamicFile   string

	logsMu       sync.RWMutex
	activityLogs []models.ActivityLog

	stopChan chan struct{}

	syslogMu    sync.RWMutex
	syslogStats models.SyslogStats

	PBClient   *pb.PBClient
	pbLastSync time.Time
	pbMu       sync.RWMutex

	withdrawalCancels map[string]context.CancelFunc
}

// NewBGPManager creates a new BGP manager instance
func NewBGPManager(cfg config.BGPConfig) *BGPManager {
	logrus.SetLevel(logrus.WarnLevel)
	logrus.SetFormatter(&logrus.TextFormatter{FullTimestamp: true})

	if err := os.MkdirAll(cfg.DataDir, 0755); err != nil {
		log.Printf("[Init] Failed to create data dir: %v", err)
	}

	peerStore := peers.NewPeerStore(fmt.Sprintf("%s/peers.json", cfg.DataDir))
	if err := peerStore.Load(); err != nil {
		log.Printf("[Init] Failed to load peers: %v", err)
	}

	configStore := config.NewConfigStore(fmt.Sprintf("%s/config.json", cfg.DataDir))
	if err := configStore.Load(); err != nil {
		log.Printf("[Init] Failed to load global config: %v", err)
	}

	feedStore := feeds.NewFeedStore(fmt.Sprintf("%s/feeds.json", cfg.DataDir))
	if err := feedStore.Load(); err != nil {
		log.Printf("[Init] Failed to load feeds: %v", err)
	}

	// Set defaults if zero
	global := configStore.GetGlobal()
	updated := false
	if global.MinThreatScore == 0 {
		global.MinThreatScore = models.DefaultMinThreatScore
		updated = true
	}
	if global.DynamicDuration == 0 {
		global.DynamicDuration = models.DefaultDynamicDuration
		updated = true
	}
	if global.AppName == "" {
		global.AppName = "NextBGP RTBH"
		updated = true
	}
	if updated {
		configStore.Save(global)
	}

	// Override Config from Store if exists
	if global.LocalAS != 0 {
		log.Printf("[Init] Using LocalAS from store: %d", global.LocalAS)
		cfg.LocalAS = global.LocalAS
	}
	if global.RouterID != "" {
		log.Printf("[Init] Using RouterID from store: %s", global.RouterID)
		cfg.RouterID = global.RouterID
	}

	// Import legacy env config to store if empty
	if peerStore.PeerCount() == 0 && cfg.PeerAddress != "" {
		log.Printf("[Init] Importing peer from ENV: %s (AS%d)", cfg.PeerAddress, cfg.PeerAS)
		peerStore.AddPeer(peers.PeerConfig{
			ASN:     cfg.PeerAS,
			Address: cfg.PeerAddress,
		})
	}

	m := &BGPManager{
		Config:            cfg,
		server:            gobgp.NewBgpServer(),
		blacklisted:       make(map[string]bool),
		dynamicRoutes:     make(map[string]time.Time),
		dynamicFile:       fmt.Sprintf("%s/dynamic_routes.json", cfg.DataDir),
		PeerStore:         peerStore,
		ConfigStore:       configStore,
		FeedStore:         feedStore,
		feedTracker:       newFeedRouteTracker(),
		stopChan:          make(chan struct{}),
		activityLogs:      make([]models.ActivityLog, 0),
		withdrawalCancels: make(map[string]context.CancelFunc),
	}

	if cfg.PBUrl != "" {
		m.PBClient = pb.NewPBClient(cfg)
	} else {
		m.loadDynamicRoutes()
	}

	return m
}

// Start initializes the BGP server and starts background workers
func (m *BGPManager) Start() error {
	go m.server.Serve()

	if err := m.server.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{
			Asn:        m.Config.LocalAS,
			RouterId:   m.Config.RouterID,
			ListenPort: m.Config.ListenPort,
		},
	}); err != nil {
		return fmt.Errorf("failed to start BGP global: %v", err)
	}

	allPeers := m.PeerStore.GetPeers()
	for _, p := range allPeers {
		if net.ParseIP(p.Address) == nil {
			return fmt.Errorf("invalid peer address in store: %s", p.Address)
		}
		time.Sleep(models.PeerAddDelay)
		if err := m.AddBGPPeer(p); err != nil {
			return fmt.Errorf("failed to add peer %s: %v", p.Address, err)
		}
		log.Printf("[GoBGP] Peer added: %s (AS%d)", p.Address, p.ASN)
	}

	if m.Config.SyslogEndpoint != "" && m.Config.EnableSyslogSync {
		go m.startPeriodicFetcher()
	}

	if m.Config.EnableWatcher {
		go m.startRouteWatcher()
	}

	if m.PBClient == nil {
		// Restore/Announce Dynamic Routes from local storage (ONLY if not using PocketBase)
		m.dynamicMu.RLock()
		for cidr := range m.dynamicRoutes {
			if err := m.AnnounceBlackhole(cidr, "dynamic"); err != nil {
				log.Printf("[GoBGP] Failed to restore dynamic route %s: %v", cidr, err)
			}
		}
		m.dynamicMu.RUnlock()
	}

	if m.PBClient != nil {
		log.Printf("[PocketBase] Performing blocking initial sync...")
		m.syncFromPocketBase()
		go m.startPocketBaseSync()
	}

	// Announce active feeds
	activeFeeds := m.FeedStore.GetActiveFeeds()
	for _, feed := range activeFeeds {
		if err := m.AnnounceFeedRoutes(feed); err != nil {
			log.Printf("[Feed] Failed to announce feed %s: %v", feed.Name, err)
		} else {
			log.Printf("[Feed] Announced feed: %s (%d prefixes)", feed.Name, len(feed.Prefixes))
		}
	}

	return nil
}

// Stop stops the BGP server
func (m *BGPManager) Stop() {
	close(m.stopChan)
	m.server.Stop()
	if m.PeerStore != nil {
		_ = m.PeerStore.Close()
	}
	if m.ConfigStore != nil {
		_ = m.ConfigStore.Close()
	}
	if m.FeedStore != nil {
		_ = m.FeedStore.Close()
	}
}

// AddLog adds an activity log entry
func (m *BGPManager) AddLog(msg string, logType string) {
	m.logsMu.Lock()
	defer m.logsMu.Unlock()

	newLog := models.ActivityLog{
		Timestamp: time.Now(),
		Message:   msg,
		Type:      logType,
	}
	m.activityLogs = append([]models.ActivityLog{newLog}, m.activityLogs...)
	if len(m.activityLogs) > models.MaxActivityLogs {
		m.activityLogs = m.activityLogs[:models.MaxActivityLogs]
	}
	log.Printf("[%s] %s", strings.ToUpper(logType), msg)
}

// ActivityLogs returns a copy of current activity logs
func (m *BGPManager) ActivityLogs() []models.ActivityLog {
	m.logsMu.RLock()
	defer m.logsMu.RUnlock()
	logs := make([]models.ActivityLog, len(m.activityLogs))
	copy(logs, m.activityLogs)
	return logs
}

// GetSyslogStats returns a copy of syslog stats
func (m *BGPManager) GetSyslogStats() models.SyslogStats {
	m.syslogMu.RLock()
	defer m.syslogMu.RUnlock()
	return m.syslogStats
}

// DynamicRouteCount returns the count of active dynamic routes
func (m *BGPManager) DynamicRouteCount() int {
	m.dynamicMu.RLock()
	defer m.dynamicMu.RUnlock()
	return len(m.dynamicRoutes)
}

// RouteCount returns the total count of blacklisted routes
func (m *BGPManager) RouteCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.blacklisted)
}

// IsBlacklisted reports whether cidr is currently active in the blackhole map.
func (m *BGPManager) IsBlacklisted(cidr string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.blacklisted[cidr]
}

// GetRoutes returns all current routes with their type and expiry
func (m *BGPManager) GetRoutes() []models.RouteInfo {
	m.mu.RLock()
	currentRoutes := make([]string, 0, len(m.blacklisted))
	for r := range m.blacklisted {
		currentRoutes = append(currentRoutes, r)
	}
	m.mu.RUnlock()

	m.dynamicMu.RLock()
	dynamicMap := make(map[string]time.Time, len(m.dynamicRoutes))
	for k, v := range m.dynamicRoutes {
		dynamicMap[k] = v
	}
	m.dynamicMu.RUnlock()

	result := make([]models.RouteInfo, 0, len(currentRoutes))
	for _, prefix := range currentRoutes {
		info := models.RouteInfo{
			Prefix: prefix,
			Source: "static",
		}
		if expireTime, ok := dynamicMap[prefix]; ok {
			exp := expireTime
			info.Source = "dynamic"
			info.ExpiresAt = &exp
		}
		result = append(result, info)
	}
	return result
}

// RegisterDynamicRoute adds a dynamic route with expiry and schedules withdrawal
// FIX: This was missing the withdrawal scheduler for manual routes
func (m *BGPManager) RegisterDynamicRoute(cidr string, duration time.Duration) {
	expiry := time.Now().Add(duration)
	m.dynamicMu.Lock()
	m.dynamicRoutes[cidr] = expiry
	m.dynamicMu.Unlock()
	m.saveDynamicRoutes()
	m.scheduleWithdrawal(cidr, duration)
}

// RemoveDynamicRoute removes a dynamic route from tracking
func (m *BGPManager) RemoveDynamicRoute(cidr string) {
	m.dynamicMu.Lock()
	if cancel, ok := m.withdrawalCancels[cidr]; ok {
		cancel()
		delete(m.withdrawalCancels, cidr)
	}
	delete(m.dynamicRoutes, cidr)
	m.dynamicMu.Unlock()
	m.saveDynamicRoutes()
}

// scheduleWithdrawal schedules a goroutine to withdraw a route after duration
func (m *BGPManager) scheduleWithdrawal(cidr string, duration time.Duration) {
	m.dynamicMu.Lock()
	m.scheduleWithdrawalLocked(cidr, duration)
	m.dynamicMu.Unlock()
}

// scheduleWithdrawalLocked assumes m.dynamicMu is held by the caller.
func (m *BGPManager) scheduleWithdrawalLocked(cidr string, duration time.Duration) {
	if oldCancel, ok := m.withdrawalCancels[cidr]; ok {
		oldCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.withdrawalCancels[cidr] = cancel

	go func() {
		defer cancel()

		select {
		case <-time.After(duration):
			log.Printf("[Dynamic] Expired: Removing blackhole %s", cidr)
			if err := m.WithdrawBlackhole(cidr); err != nil {
				log.Printf("[Dynamic] Failed to withdraw %s: %v", cidr, err)
			}
			m.RemoveDynamicRoute(cidr)

			// 3. Deactivate in PocketBase
			if m.PBClient != nil {
				record := pb.IPBlacklistRecord{
					Prefix: cidr,
					Active: false,
				}
				if err := m.PBClient.UpsertIPBlacklistRecord(m.Config.PBCollection, record); err != nil {
					log.Printf("[PocketBase] Failed to deactivate expired route %s: %v", cidr, err)
				}
			}

			m.AddLog(fmt.Sprintf("Blackhole expired for %s", cidr), "info")
		case <-ctx.Done():
			return
		case <-m.stopChan:
			return
		}
	}()
}

// loadDynamicRoutes restores persisted dynamic routes
func (m *BGPManager) loadDynamicRoutes() {
	data, err := os.ReadFile(m.dynamicFile)
	if err != nil {
		return
	}

	var routes map[string]time.Time
	if err := json.Unmarshal(data, &routes); err != nil {
		log.Printf("[Dynamic] Failed to parse routes file: %v", err)
		return
	}

	m.dynamicMu.Lock()
	defer m.dynamicMu.Unlock()

	now := time.Now()
	count := 0
	for cidr, expiry := range routes {
		if expiry.Before(now) {
			continue
		}
		m.dynamicRoutes[cidr] = expiry
		count++

		duration := expiry.Sub(now)
		m.scheduleWithdrawalLocked(cidr, duration)
	}
	log.Printf("[Dynamic] Restored %d active routes", count)
}

// saveDynamicRoutes persists dynamic routes to disk
func (m *BGPManager) saveDynamicRoutes() {
	if m.PBClient != nil {
		return // Skip local saving when using PocketBase
	}

	m.dynamicMu.RLock()
	data, err := json.MarshalIndent(m.dynamicRoutes, "", "  ")
	m.dynamicMu.RUnlock()

	if err != nil {
		log.Printf("[Dynamic] Failed to marshal routes: %v", err)
		return
	}
	if err := os.WriteFile(m.dynamicFile, data, 0644); err != nil {
		log.Printf("[Dynamic] Failed to save routes: %v", err)
	}
}

func parseIPOrCIDRNet(s string) (*net.IPNet, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if strings.Contains(s, "/") {
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, false
		}
		return ipNet, true
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, false
	}
	suffix := "/128"
	if ip4 := ip.To4(); ip4 != nil {
		suffix = "/32"
	}
	_, ipNet, err := net.ParseCIDR(ip.String() + suffix)
	if err != nil {
		return nil, false
	}
	return ipNet, true
}

// IsWhitelisted checks if an IP or CIDR overlaps any user-defined Whitelist entry.
func (m *BGPManager) IsWhitelisted(ipStr string) bool {
	targetNet, ok := parseIPOrCIDRNet(ipStr)
	if !ok {
		return false
	}

	wl := m.ConfigStore.GetGlobal().Whitelist
	for _, entry := range wl {
		entryNet, ok := parseIPOrCIDRNet(entry)
		if !ok {
			continue
		}
		if entryNet.Contains(targetNet.IP) || targetNet.Contains(entryNet.IP) {
			return true
		}
	}

	return false
}
