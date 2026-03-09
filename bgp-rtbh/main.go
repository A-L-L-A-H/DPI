package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/server"
	"github.com/joho/godotenv"
	"google.golang.org/protobuf/types/known/anypb"
	"github.com/sirupsen/logrus"
)

//go:embed web
var content embed.FS

// BGPConfig holds configuration for the BGP server
type BGPConfig struct {
	LocalAS        uint32
	RouterID       string
	ListenPort     int32
	PeerAS         uint32 // Deprecated: Use Peers list
	PeerAddress    string // Deprecated: Use Peers list
	SyslogEndpoint string
	HTTPPort       int
	DataDir        string
}

// BGPManager handles BGP session and route injection
type BGPManager struct {
	config      BGPConfig
	server      *gobgp.BgpServer
	blacklisted map[string]bool // Local cache of blacklisted prefixes
	
	// Dynamic Routes Tracking
	dynamicRoutes map[string]time.Time
	dynamicMu     sync.RWMutex
	dynamicFile   string
	
	logsMu        sync.RWMutex
	activityLogs  []ActivityLog

	peerStore   *PeerStore
	configStore *ConfigStore
	mu          sync.RWMutex
	stopChan    chan struct{}
	
	// Syslog Sync Stats
	syslogMu    sync.RWMutex
	syslogStats SyslogStats
}

type SyslogStats struct {
	Count      int       `json:"count"`
	LastSync   time.Time `json:"last_sync"`
	LastStatus string    `json:"last_status"` // "success", "error"
	ErrorMsg   string    `json:"error_msg"`
}

type ActivityLog struct {
	Timestamp time.Time `json:"timestamp"`
	Message   string    `json:"message"`
	Type      string    `json:"type"` // "info", "warning", "danger"
}

func (m *BGPManager) addLog(msg string, logType string) {
	m.logsMu.Lock()
	defer m.logsMu.Unlock()
	
	newLog := ActivityLog{
		Timestamp: time.Now(),
		Message:   msg,
		Type:      logType,
	}
	
	// Keep only last 50 logs
	m.activityLogs = append([]ActivityLog{newLog}, m.activityLogs...)
	if len(m.activityLogs) > 50 {
		m.activityLogs = m.activityLogs[:50]
	}
	log.Printf("[%s] %s", strings.ToUpper(logType), msg)
}

type PeerStats struct {
	SessionState string `json:"session_state"`
	Uptime       string `json:"uptime"`
	Downtime     string `json:"downtime"`
	RouterID     string `json:"router_id"`
	Advertised   uint32 `json:"advertised"`
	Received     uint32 `json:"received"`
}

type PeerResponse struct {
	ASN          uint32    `json:"asn"`
	Address      string    `json:"address"`
	TenantName   string    `json:"tenant_name"`
	SessionState string    `json:"session_state"`
	Connected    bool      `json:"connected"`
	Stats        PeerStats `json:"stats"`
	RouteTypes   []string  `json:"route_types"`
}

type PeerUpdateRequest struct {
	OldAddress string   `json:"old_address"`
	ASN        uint32   `json:"asn"`
	Address    string   `json:"address"`
	TenantName string   `json:"tenant_name"`
	RouteTypes []string `json:"route_types"`
}

const (
	authUser = "admin"
	authPass = "Youknowm@2025"
)

func loadConfig() BGPConfig {
	_ = godotenv.Load() // Load .env file if it exists

	localAS, _ := strconv.ParseUint(os.Getenv("BGP_LOCAL_AS"), 10, 32)
	peerAS, _ := strconv.ParseUint(os.Getenv("BGP_PEER_AS"), 10, 32)
	listenPort, _ := strconv.ParseInt(os.Getenv("BGP_PORT"), 10, 32)
	if listenPort == 0 {
		listenPort = 179
	}
	httpPort, _ := strconv.ParseInt(os.Getenv("HTTP_PORT"), 10, 32)
	if httpPort == 0 {
		httpPort = 8082
	}
	
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}

	return BGPConfig{
		LocalAS:        uint32(localAS),
		RouterID:       os.Getenv("BGP_ROUTER_ID"),
		ListenPort:     int32(listenPort),
		PeerAS:         uint32(peerAS),
		PeerAddress:    os.Getenv("BGP_PEER_ADDR"),
		SyslogEndpoint: os.Getenv("SYSLOG_ENDPOINT"), // e.g., http://localhost:3000/api/v1/blacklist
		HTTPPort:       int(httpPort),
		DataDir:        dataDir,
	}
}

// NewBGPManager creates a new BGP manager instance
func NewBGPManager(cfg BGPConfig) *BGPManager {
	// Configure global logrus to Warn level to reduce noise from unconfigured peers
	logrus.SetLevel(logrus.WarnLevel)
	logrus.SetFormatter(&logrus.TextFormatter{
		FullTimestamp: true,
	})
	
	// Ensure data directory exists
	if err := os.MkdirAll(cfg.DataDir, 0755); err != nil {
		log.Printf("[Init] Failed to create data dir: %v", err)
	}

	// Initialize PeerStore
	peerStore := NewPeerStore(fmt.Sprintf("%s/peers.json", cfg.DataDir))
	if err := peerStore.Load(); err != nil {
		log.Printf("[Init] Failed to load peers: %v", err)
	}

	// Initialize ConfigStore (Global Settings)
	configStore := NewConfigStore(fmt.Sprintf("%s/config.json", cfg.DataDir))
	if err := configStore.Load(); err != nil {
		log.Printf("[Init] Failed to load global config: %v", err)
	}

	// Override Config from Store if exists
	if configStore.Global.LocalAS != 0 {
		log.Printf("[Init] Using LocalAS from store: %d", configStore.Global.LocalAS)
		cfg.LocalAS = configStore.Global.LocalAS
	}
	if configStore.Global.RouterID != "" {
		log.Printf("[Init] Using RouterID from store: %s", configStore.Global.RouterID)
		cfg.RouterID = configStore.Global.RouterID
	}

	// Import legacy env config to store if empty and env vars exist
	if len(peerStore.Peers) == 0 && cfg.PeerAddress != "" {
		log.Printf("[Init] Importing peer from ENV: %s (AS%d)", cfg.PeerAddress, cfg.PeerAS)
		peerStore.AddPeer(PeerConfig{
			ASN:     cfg.PeerAS,
			Address: cfg.PeerAddress,
		})
	}

	m := &BGPManager{
		config:        cfg,
		server:        gobgp.NewBgpServer(),
		blacklisted:   make(map[string]bool),
		dynamicRoutes: make(map[string]time.Time),
		dynamicFile:   fmt.Sprintf("%s/dynamic_routes.json", cfg.DataDir),
		peerStore:     peerStore,
		configStore:   configStore,
		stopChan:      make(chan struct{}),
		activityLogs:  make([]ActivityLog, 0),
	}

	m.loadDynamicRoutes()
	return m
}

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

		// Schedule withdrawal
		duration := expiry.Sub(now)
		go func(c string, d time.Duration) {
			time.Sleep(d)
			log.Printf("[Dynamic] Expired: Removing restored blackhole %s", c)
			if err := m.withdrawBlackhole(c); err != nil {
				log.Printf("[Dynamic] Failed to withdraw %s: %v", c, err)
			}
			m.removeDynamicRoute(c)
		}(cidr, duration)
	}
	log.Printf("[Dynamic] Restored %d active routes", count)
}

func (m *BGPManager) saveDynamicRoutes() {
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

func (m *BGPManager) removeDynamicRoute(cidr string) {
	m.dynamicMu.Lock()
	delete(m.dynamicRoutes, cidr)
	m.dynamicMu.Unlock()
	m.saveDynamicRoutes()
}

// Start initializes the BGP server and starts the periodic fetcher
func (m *BGPManager) Start() error {
	go m.server.Serve()

	// Start BGP Global
	if err := m.server.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{
			Asn:        m.config.LocalAS,
			RouterId:   m.config.RouterID,
			ListenPort: m.config.ListenPort,
		},
	}); err != nil {
		return fmt.Errorf("failed to start BGP global: %v", err)
	}

	// Add Export Policy for RTBH (NextHop Rewrite)
	if err := m.addExportPolicy(); err != nil {
		log.Printf("[GoBGP] CRITICAL: Failed to add export policy: %v", err)
		return err
	}

	// Add Peers from Store (after policies are ready)
	m.peerStore.mu.RLock()
	peers := m.peerStore.Peers
	m.peerStore.mu.RUnlock()

	for _, p := range peers {
		if net.ParseIP(p.Address) == nil {
			return fmt.Errorf("invalid peer address in store: %s", p.Address)
		}

		time.Sleep(100 * time.Millisecond)
		if err := m.addBGPPeer(p); err != nil {
			return fmt.Errorf("failed to add peer %s: %v", p.Address, err)
		}
		log.Printf("[GoBGP] Peer added: %s (AS%d)", p.Address, p.ASN)
	}

	// Start periodic fetcher if endpoint is configured
	if m.config.SyslogEndpoint != "" {
		go m.startPeriodicFetcher()
	}

	// Start Monitoring Route Changes (Debugging)
	go m.startRouteWatcher()

	// Start HTTP Server
	go m.StartHTTP()

	// Restore/Announce Dynamic Routes (Last, to ensure system is up)
	m.dynamicMu.RLock()
	for cidr := range m.dynamicRoutes {
		if err := m.announceBlackhole(cidr, "dynamic"); err != nil {
			log.Printf("[GoBGP] Failed to announce restored dynamic route %s: %v", cidr, err)
		}
	}
	m.dynamicMu.RUnlock()

	return nil
}

func (m *BGPManager) startRouteWatcher() {
	// Simple polling loop for debugging, as Watch API usage might be complex with types
	// Actually, let's use Watch correctly.
	// But first, let's fix imports and types.
	go func() {
		// WatchEvent is the correct method for v3 server
		err := m.server.WatchEvent(context.Background(), &gobgpapi.WatchEventRequest{
			Table: &gobgpapi.WatchEventRequest_Table{
				Filters: []*gobgpapi.WatchEventRequest_Table_Filter{
					{
						Type: gobgpapi.WatchEventRequest_Table_Filter_BEST,
					},
				},
			},
		}, func(r *gobgpapi.WatchEventResponse) {
			if t := r.GetTable(); t != nil {
				for _, path := range t.Paths {
					if path == nil || path.Nlri == nil {
						continue
					}
					
					var prefix string
					// Correctly unmarshal NLRI
					m, err := path.Nlri.UnmarshalNew()
					if err != nil {
						continue
					}
					
					switch p := m.(type) {
					case *gobgpapi.IPAddressPrefix:
						// Additional Debug for empty prefix
						// if p.Prefix == "" {
						// 	log.Printf("[Watcher-Debug] Got Empty Prefix. Raw NLRI: %v", path.Nlri)
						// }
						prefix = fmt.Sprintf("%s/%d", p.Prefix, p.PrefixLen)
					default:
						// log.Printf("[Watcher-Debug] Unknown NLRI type: %T", p)
						continue // Not IPv4
					}

					if path.IsWithdraw {
						log.Printf("[Watcher] Route Withdrawn: %s", prefix)
					} else {
						nh := getNextHop(path)
						log.Printf("[Watcher] Best Path Updated: %s (NextHop: %s)", prefix, nh)
					}
				}
			}
		})
		if err != nil {
			log.Printf("[Watcher] Error: %v", err)
		}
	}()
}

func getNextHop(path *gobgpapi.Path) string {
	for _, attr := range path.Pattrs {
		var nh gobgpapi.NextHopAttribute
		if err := anypb.UnmarshalTo(attr, &nh, proto.UnmarshalOptions{}); err == nil {
			return nh.NextHop
		}
	}
	return "unknown"
}

func (m *BGPManager) addExportPolicy() error {
	// 1. Create Defined Sets (Community Sets)
	// We use precise matching
	sets := []*gobgpapi.DefinedSet{
		{
			DefinedType: gobgpapi.DefinedType_COMMUNITY,
			Name:        "set-static",
			List:        []string{"65535:100"},
		},
		{
			DefinedType: gobgpapi.DefinedType_COMMUNITY,
			Name:        "set-dynamic",
			List:        []string{"65535:200"},
		},
		{
			DefinedType: gobgpapi.DefinedType_COMMUNITY,
			Name:        "set-all",
			List:        []string{"65535:666"},
		},
	}

	for _, s := range sets {
		// Try to delete first to ensure clean state (ignore error)
		_ = m.server.DeleteDefinedSet(context.Background(), &gobgpapi.DeleteDefinedSetRequest{DefinedSet: s, All: false})
		
		err := m.server.AddDefinedSet(context.Background(), &gobgpapi.AddDefinedSetRequest{DefinedSet: s})
		if err != nil {
			log.Printf("[GoBGP-Error] DefinedSet %s add result: %v", s.Name, err)
			return fmt.Errorf("critical: failed to add defined set %s: %v", s.Name, err)
		}
	}

	// 2. Define Policy Statements referencing Defined Sets
	// Helper to create fresh statement structs
	createStmt := func(name string, setName string) *gobgpapi.Statement {
		return &gobgpapi.Statement{
			Name: name,
			Conditions: &gobgpapi.Conditions{
				CommunitySet: &gobgpapi.MatchSet{
					Type: gobgpapi.MatchSet_ANY,
					Name: setName,
				},
			},
			Actions: &gobgpapi.Actions{
				Nexthop: &gobgpapi.NexthopAction{
					Address: "192.0.2.1",
				},
				RouteAction: gobgpapi.RouteAction_ACCEPT,
			},
		}
	}

	// Drop All (Explicit)
	createDropStmt := func() *gobgpapi.Statement {
		return &gobgpapi.Statement{
			Name: "stmt-drop-all",
			Actions: &gobgpapi.Actions{
				RouteAction: gobgpapi.RouteAction_REJECT,
			},
		}
	}

	// 3. Create Policies
	// We create policies one by one and panic/error if any fail.
	policies := []struct {
		Name string
		Stmt *gobgpapi.Statement
	}{
		{"RTBH-STATIC", createStmt("match-static", "set-static")},
		{"RTBH-DYNAMIC", createStmt("match-dynamic", "set-dynamic")},
		{"RTBH-ALL", createStmt("match-all", "set-all")},
		{"DROP-ALL", createDropStmt()},
	}

	for _, p := range policies {
		// Clean up old policy if exists
		_ = m.server.DeletePolicy(context.Background(), &gobgpapi.DeletePolicyRequest{Policy: &gobgpapi.Policy{Name: p.Name}, All: false})

		policy := &gobgpapi.Policy{
			Name:       p.Name,
			Statements: []*gobgpapi.Statement{p.Stmt},
		}
		
		err := m.server.AddPolicy(context.Background(), &gobgpapi.AddPolicyRequest{Policy: policy})
		if err != nil {
			log.Printf("[GoBGP-Error] Policy %s add result: %v", p.Name, err)
			return fmt.Errorf("critical: failed to add policy %s: %v", p.Name, err)
		}
		log.Printf("[GoBGP] Policy added: %s", p.Name)
	}
	return nil
}

func (m *BGPManager) addBGPPeer(p PeerConfig) error {
	// Determine Policies based on RouteTypes
	assignedPolicies := []*gobgpapi.Policy{}
	
	// Default to RTBH-ALL if empty (Legacy support) -> NO, Default to DROP if empty/invalid for safety!
	// But let's check what user wants. If empty, maybe they want nothing?
	// Let's assume if explicit types are given, use them.
	
	if len(p.RouteTypes) > 0 {
		for _, t := range p.RouteTypes {
			t = strings.TrimSpace(strings.ToLower(t))
			if t == "static" {
				assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-STATIC"})
			}
			if t == "dynamic" {
				assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-DYNAMIC"})
			}
			if t == "all" {
				assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-ALL"})
			}
		}
	} else {
		// Default to SAFE: Only allow Dynamic routes if not specified.
		// Previous legacy behavior allowed ALL, which caused leaks.
		log.Printf("[GoBGP] Warning: Peer %s has no route_types defined. Defaulting to RTBH-DYNAMIC for safety.", p.Address)
		assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-DYNAMIC"})
	}
	
	// Verify policies exist before assigning
	// This prevents "policy not found" errors which might lead to open access
	// We can't easily check existence for every peer add without overhead, 
	// but we can trust strict init.
	// However, as a safety net, if policy list is empty, force DROP-ALL.
	
	// Safety Net: Ensure DROP-ALL is always present and last
	safePolicies := []*gobgpapi.Policy{}
	for _, p := range assignedPolicies {
		safePolicies = append(safePolicies, p)
	}
	// Explicitly append DROP-ALL at the end
	safePolicies = append(safePolicies, &gobgpapi.Policy{Name: "DROP-ALL"})
	
	// Create Import Policy (Strictly Drop All Inbound Routes)
	// RTBH Server should NEVER accept routes from clients.
	importPolicies := []*gobgpapi.Policy{
		{Name: "DROP-ALL"},
	}
	
	// If for some reason assignedPolicies only has DROP-ALL (e.g. invalid type), that's fine (deny all).
	// If it has RTBH-DYNAMIC, we assume it exists because Start() would fail otherwise.

	policyNames := []string{}
	for _, pol := range safePolicies {
		policyNames = append(policyNames, pol.Name)
	}
	log.Printf("Assigning policies to %s: Export=%v, Import=[DROP-ALL]", p.Address, policyNames)

	// Add Peer with embedded policy to avoid "non-rs-client" errors
	err := m.server.AddPeer(context.Background(), &gobgpapi.AddPeerRequest{
		Peer: &gobgpapi.Peer{
			Conf: &gobgpapi.PeerConf{
				NeighborAddress: p.Address,
				PeerAsn:         p.ASN,
			},
			AfiSafis: []*gobgpapi.AfiSafi{
				{
					Config: &gobgpapi.AfiSafiConfig{
						Family: &gobgpapi.Family{
							Afi:  gobgpapi.Family_AFI_IP,
							Safi: gobgpapi.Family_SAFI_UNICAST,
						},
						Enabled: true,
					},
				},
			},
			ApplyPolicy: &gobgpapi.ApplyPolicy{
				ExportPolicy: &gobgpapi.PolicyAssignment{
					DefaultAction: gobgpapi.RouteAction_REJECT,
					Policies:      safePolicies,
				},
				ImportPolicy: &gobgpapi.PolicyAssignment{
					DefaultAction: gobgpapi.RouteAction_REJECT,
					Policies:      importPolicies,
				},
			},
		},
	})
	if err != nil {
		return err
	}

	return nil
}

func normalizeRouteTypes(routeTypes []string) []string {
	result := make([]string, 0, 3)
	seen := map[string]bool{}
	for _, t := range routeTypes {
		normalized := strings.ToLower(strings.TrimSpace(t))
		if normalized != "static" && normalized != "dynamic" && normalized != "all" {
			continue
		}
		if normalized == "all" {
			return []string{"all"}
		}
		if !seen[normalized] {
			seen[normalized] = true
			result = append(result, normalized)
		}
	}
	return result
}

func (m *BGPManager) removeBGPPeer(address string) error {
	// Try to remove policy assignment if it exists (cleanup legacy state)
	// We ignore error here because if it doesn't exist, it's fine
	_ = m.server.DeletePolicyAssignment(context.Background(), &gobgpapi.DeletePolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:      address,
			Direction: gobgpapi.PolicyDirection_EXPORT,
		},
	})

	return m.server.DeletePeer(context.Background(), &gobgpapi.DeletePeerRequest{
		Address: address,
	})
}

func (m *BGPManager) getPeerStats() map[string]PeerStats {
	stats := make(map[string]PeerStats)
	err := m.server.ListPeer(context.Background(), &gobgpapi.ListPeerRequest{}, func(peer *gobgpapi.Peer) {
		if peer == nil || peer.Conf == nil {
			return
		}
		
		s := PeerStats{
			SessionState: "IDLE",
			Uptime:       "-",
			Downtime:     "-",
			RouterID:     "-",
		}

		if peer.State != nil {
			s.SessionState = peer.State.SessionState.String()
			s.RouterID = peer.State.RouterId
			
			if peer.State.SessionState == gobgpapi.PeerState_ESTABLISHED {
				if peer.Timers != nil && peer.Timers.State != nil && peer.Timers.State.Uptime != nil {
					t := time.Unix(peer.Timers.State.Uptime.Seconds, 0)
					s.Uptime = time.Since(t).Round(time.Second).String()
				}
			} else {
				if peer.Timers != nil && peer.Timers.State != nil && peer.Timers.State.Downtime != nil {
					t := time.Unix(peer.Timers.State.Downtime.Seconds, 0)
					s.Downtime = time.Since(t).Round(time.Second).String()
				}
			}
		}

		// NOTE: ADJ_OUT in GoBGP API typically shows paths eligible for advertisement (Pre-Policy or Post-Policy depends on config)
		// But in many versions, ADJ_OUT shows what is sent.
		// However, if SoftReset is not enabled, ADJ_OUT might not be populated accurately or might show everything.
		// Let's rely on LOCAL table filtering if ADJ_OUT is misleading, but usually ADJ_OUT is correct if policies are applied.
		// If the user sees FULL table count, it means either:
		// 1. Policy is NOT rejecting routes (ACCEPT all)
		// 2. ADJ_OUT contains filtered routes but marked as withdrawn? No.
		
		// Let's check ADJ_IN (Received)
		s.Received = m.countPeerPrefixes(peer.Conf.NeighborAddress, gobgpapi.TableType_ADJ_IN)
		
		// For Advertised, let's use a smarter count.
		// If we use ADJ_OUT and it shows full table, it means we are advertising full table?
		// Or maybe we are just calculating it wrong.
		s.Advertised = m.countPeerPrefixes(peer.Conf.NeighborAddress, gobgpapi.TableType_ADJ_OUT)

		stats[peer.Conf.NeighborAddress] = s
	})
	if err != nil {
		log.Printf("Failed to list BGP peers: %v", err)
	}
	return stats
}

func (m *BGPManager) countPeerPrefixes(address string, tableType gobgpapi.TableType) uint32 {
	var count uint32
	// For ADJ_OUT, we want only accepted routes (not withdrawn, not rejected)
	// But ListPath(ADJ_OUT) returns everything sent, including withdrawals?
	// Actually, ADJ_OUT should reflect RIB-OUT.
	
	err := m.server.ListPath(context.Background(), &gobgpapi.ListPathRequest{
		TableType: tableType,
		Name:      address,
		Family: &gobgpapi.Family{
			Afi:  gobgpapi.Family_AFI_IP,
			Safi: gobgpapi.Family_SAFI_UNICAST,
		},
	}, func(dst *gobgpapi.Destination) {
		if dst == nil {
			return
		}
		// In ADJ_OUT, paths that are filtered out by policy should NOT appear or appear as withdrawn?
		// If policy rejects, it shouldn't be in ADJ_OUT.
		// However, let's verify if paths are active.
		for _, path := range dst.Paths {
			if !path.IsWithdraw {
				count++
			}
		}
	})
	if err != nil {
		// log.Printf("Failed to list %s for peer %s: %v", tableType.String(), address, err)
		// Ignore error (e.g. if table not ready)
	}
	return count
}

func (m *BGPManager) countAdvertisedByRouteTypes(routeTypes []string) uint32 {
	m.mu.RLock()
	total := len(m.blacklisted)
	m.mu.RUnlock()

	m.dynamicMu.RLock()
	dynamic := len(m.dynamicRoutes)
	m.dynamicMu.RUnlock()

	staticCount := total - dynamic
	if staticCount < 0 {
		staticCount = 0
	}

	if len(routeTypes) == 0 {
		return uint32(total)
	}

	includeAll := false
	includeStatic := false
	includeDynamic := false
	for _, rt := range routeTypes {
		switch strings.ToLower(strings.TrimSpace(rt)) {
		case "all":
			includeAll = true
		case "static":
			includeStatic = true
		case "dynamic":
			includeDynamic = true
		}
	}

	if includeAll {
		return uint32(total)
	}

	count := 0
	if includeStatic {
		count += staticCount
	}
	if includeDynamic {
		count += dynamic
	}
	return uint32(count)
}

// Stop stops the BGP server and fetcher
func (m *BGPManager) Stop() {
	close(m.stopChan)
	m.server.Stop()
}

// announceBlackhole injects a route with next-hop 192.0.2.1 (RFC 5735 TEST-NET-1) or discard community
func (m *BGPManager) announceBlackhole(cidr string, routeType string) error {
	m.mu.Lock()
	if m.blacklisted[cidr] {
		m.mu.Unlock()
		return nil
	}
	m.blacklisted[cidr] = true
	m.mu.Unlock()

	// Parse CIDR properly to separate IP and Mask
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Rollback map
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("invalid cidr %s: %v", cidr, err)
	}
	ones, _ := ipNet.Mask.Size()

	// Create Communities Attribute
	// Base Blackhole: 65535:666
	// Type Tag: 65535:100 (Static), 65535:200 (Dynamic)
	communities := []uint32{
		(65535 << 16) | 666,
	}
	if routeType == "static" {
		communities = append(communities, (65535<<16)|100)
	} else if routeType == "dynamic" {
		communities = append(communities, (65535<<16)|200)
	}

	// Create NLRI (IP Prefix)
	nlri, err := anypb.New(&gobgpapi.IPAddressPrefix{
		Prefix:    ip.String(), // Use clean IP string
		PrefixLen: uint32(ones),
	})
	if err != nil {
		return err
	}

	// Create NextHop Attribute
	// Use 0.0.0.0 (Self) for local injection so GoBGP considers it valid and best path.
	// When advertising to eBGP peer, GoBGP will automatically set NextHop to its own IP
	// or we can use policy to set it to 192.0.2.1 if strictly needed by MikroTik.
	// But usually MikroTik RTBH needs a route to the NextHop.
	// Let's try 0.0.0.0 first to get it into the RIB.
	nh, _ := anypb.New(&gobgpapi.NextHopAttribute{
		NextHop: "0.0.0.0",
	})

	// Create Origin Attribute (IGP)
	origin, _ := anypb.New(&gobgpapi.OriginAttribute{
		Origin: 0,
	})

	// log.Printf("[GoBGP] Announcing blackhole: %s", cidr)
	if routeType == "dynamic" {
		log.Printf("[GoBGP] Announcing dynamic blackhole: %s (Comm: %v)", cidr, communities)
	}

	commAttr, _ := anypb.New(&gobgpapi.CommunitiesAttribute{
		Communities: communities,
	})

	attrs := []*anypb.Any{nh, origin, commAttr}

	_, err = m.server.AddPath(context.Background(), &gobgpapi.AddPathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
			Pattrs: attrs,
		},
	})
	
	if err != nil {
		log.Printf("[GoBGP] ERROR: AddPath failed, rolling back blackhole %s: %v", cidr, err)
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
	}
	return err
}

// withdrawBlackhole removes the route
func (m *BGPManager) withdrawBlackhole(cidr string) error {
	m.mu.Lock()
	if !m.blacklisted[cidr] {
		m.mu.Unlock()
		return nil
	}
	delete(m.blacklisted, cidr)
	m.mu.Unlock()

	log.Printf("[GoBGP] Withdrawing blackhole: %s", cidr)

	nlri, err := anypb.New(&gobgpapi.IPAddressPrefix{
		Prefix:    cidr,
		PrefixLen: getPrefixLen(cidr),
	})
	if err != nil {
		return err
	}

	err = m.server.DeletePath(context.Background(), &gobgpapi.DeletePathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
		},
	})
	return err
}

func getPrefixLen(cidr string) uint32 {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 32
	}
	ones, _ := ipNet.Mask.Size()
	return uint32(ones)
}

func (m *BGPManager) shouldAdvertiseStatic() bool {
	// Always return true to load into memory/RIB, but export policy controls advertisement
	return true
}

// Periodic Fetcher Logic
func (m *BGPManager) startPeriodicFetcher() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	// Initial fetch
	m.syncBlacklist()

	for {
		select {
		case <-ticker.C:
			m.syncBlacklist()
		case <-m.stopChan:
			return
		}
	}
}

func (m *BGPManager) syncBlacklist() {
	fetched := make(map[string]bool)
	var gotIP, gotCIDR bool
	advertiseStatic := m.shouldAdvertiseStatic()

	// Fetch IPs
	ips, err := m.fetchSyslogBlacklist("ip")
	if err != nil {
		log.Printf("[GoBGP] Failed to fetch IP blacklist: %v", err)
		m.addLog(fmt.Sprintf("Failed to sync IP blacklist: %v", err), "error")
	} else {
		gotIP = true
		for _, ip := range ips {
			if ip != "" && !strings.Contains(ip, "/") {
				cidr := ip + "/32"
				// Validate IP before announcing
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					log.Printf("[Fetcher-Warning] Invalid IP format skipped: %s", ip)
					continue
				}
				if advertiseStatic {
					fetched[cidr] = true
					if err := m.announceBlackhole(cidr, "static"); err != nil {
						log.Printf("[GoBGP-Error] Failed to announce %s: %v", cidr, err)
					}
				}
			}
		}
	}

	// Fetch CIDRs
	cidrs, err := m.fetchSyslogBlacklist("cidr")
	if err != nil {
		log.Printf("[GoBGP] Failed to fetch CIDR blacklist: %v", err)
		m.addLog(fmt.Sprintf("Failed to sync CIDR blacklist: %v", err), "error")
	} else {
		gotCIDR = true
		for _, cidr := range cidrs {
			if cidr != "" {
				// Validate CIDR before announcing
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					log.Printf("[Fetcher-Warning] Invalid CIDR format skipped: %s", cidr)
					continue
				}
				if advertiseStatic {
					fetched[cidr] = true
					if err := m.announceBlackhole(cidr, "static"); err != nil {
						log.Printf("[GoBGP-Error] Failed to announce %s: %v", cidr, err)
					}
				}
			}
		}
	}

	// If both fetches failed, skip cleanup to avoid withdrawing valid routes during outage
	if !gotIP || !gotCIDR {
		log.Printf("[GoBGP] Partial/Full fetch failure (IP: %v, CIDR: %v). Skipping cleanup to preserve existing routes.", !gotIP, !gotCIDR)
		
		m.syslogMu.Lock()
		m.syslogStats.LastStatus = "warning"
		m.syslogStats.ErrorMsg = "Partial fetch failure - Cleanup skipped"
		m.syslogStats.LastSync = time.Now()
		m.syslogMu.Unlock()
		return
	}

	// Safety Valve: Empty List Protection
	// If we have existing routes (>100) and suddenly receive 0 (or very few <10), it's highly suspicious.
	// This prevents massive accidental withdrawal (route flapping/looping) if API returns empty list due to backend error.
	currentCount := len(m.blacklisted)
	newCount := len(fetched)
	
	if currentCount > 100 && newCount < 10 {
		log.Printf("[GoBGP] CRITICAL SAFETY VALVE: Suspicious drop in routes (From %d to %d). Aborting cleanup to prevent massive withdrawal.", currentCount, newCount)
		
		m.syslogMu.Lock()
		m.syslogStats.LastStatus = "warning"
		m.syslogStats.ErrorMsg = fmt.Sprintf("Safety Valve Triggered: %d -> %d routes", currentCount, newCount)
		m.syslogStats.LastSync = time.Now()
		m.syslogMu.Unlock()
		return
	}

	// Cleanup stale blackholes
	m.mu.Lock()
	var toWithdraw []string
	for cidr := range m.blacklisted {
		// Skip if it's a dynamic route
		m.dynamicMu.RLock()
		_, isDynamic := m.dynamicRoutes[cidr]
		m.dynamicMu.RUnlock()
		
		if isDynamic {
			continue
		}

		if !fetched[cidr] {
			toWithdraw = append(toWithdraw, cidr)
		}
	}
	m.mu.Unlock()

	for _, cidr := range toWithdraw {
		m.withdrawBlackhole(cidr)
	}

	m.addLog(fmt.Sprintf("Synced blacklist: %d IPs/CIDRs active", len(fetched)), "info")
	
	m.syslogMu.Lock()
	m.syslogStats = SyslogStats{
		Count:      len(fetched),
		LastSync:   time.Now(),
		LastStatus: "success",
	}
	m.syslogMu.Unlock()
}

// fetchSyslogBlacklist fetches data from /api/v1/blacklist?type={type}&all=1&format=txt
func (m *BGPManager) fetchSyslogBlacklist(listType string) ([]string, error) {
	// Construct URL: endpoint already contains base path, just add query params
	// BUT user provided full URL "https://dpi.apps.avatar.net.id/api/v1/blacklist"
	// So we need to append params correctly.
	
	baseURL := m.config.SyslogEndpoint
	// Simple check if params already exist (unlikely for base config but good for safety)
	separator := "?"
	if strings.Contains(baseURL, "?") {
		separator = "&"
	}
	
	url := fmt.Sprintf("%s%stype=%s&all=1&format=txt", baseURL, separator, listType)
	log.Printf("[Fetcher] Requesting: %s", url)

	// Create client with timeout
	client := http.Client{Timeout: 10 * time.Second}

	const maxAttempts = 5
	baseDelay := 500 * time.Millisecond
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := client.Get(url)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					lastErr = err
				} else {
					log.Printf("[Fetcher] Success %s: %d bytes", listType, len(body))
					lines := strings.Split(string(body), "\n")
					var result []string
					
					// Debug: Log first 5 lines
					// for i := 0; i < len(lines) && i < 5; i++ {
					// 	log.Printf("[Fetcher-Debug] Line %d: %q", i, lines[i])
					// }
					
					for _, line := range lines {
						trimmed := strings.TrimSpace(line)
						if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
							result = append(result, trimmed)
						}
					}
					log.Printf("[Fetcher] Parsed %d items from %s", len(result), listType)
					return result, nil
				}
			} else {
				lastErr = fmt.Errorf("bad status: %s", resp.Status)
			}
		} else if err != nil {
			lastErr = err
		}

		// Backoff before retrying (exponential with jitter)
		if attempt < maxAttempts {
			jitter := time.Duration(rand.Intn(250)) * time.Millisecond
			sleep := baseDelay*time.Duration(1<<uint(attempt-1)) + jitter
			time.Sleep(sleep)
		}
	}

	return nil, fmt.Errorf("fetch failed after %d attempts for %s: %w", maxAttempts, url, lastErr)
}

// StartHTTP starts the web server
func (m *BGPManager) StartHTTP() {
	webFS, err := fs.Sub(content, "web")
	if err != nil {
		log.Printf("[HTTP] Failed to sub web fs: %v", err)
		return
	}

	mux := http.NewServeMux()
	
	// Protected Routes (UI & Config)
	mux.Handle("/", basicAuthMiddleware(http.FileServer(http.FS(webFS))))
	mux.Handle("/api/status", basicAuthMiddleware(http.HandlerFunc(m.handleStatus)))
	mux.Handle("/api/logs", basicAuthMiddleware(http.HandlerFunc(m.handleLogs)))
	mux.Handle("/api/config", basicAuthMiddleware(http.HandlerFunc(m.handleConfig)))
	mux.Handle("/api/routes", basicAuthMiddleware(http.HandlerFunc(m.handleRoutes)))
	mux.Handle("/api/peers", basicAuthMiddleware(http.HandlerFunc(m.handlePeers)))

	// Public/Internal Routes (No Auth for Webhooks)
	mux.HandleFunc("/api/alert", m.handleAlert)

	addr := fmt.Sprintf(":%d", m.config.HTTPPort)
	log.Printf("[HTTP] Starting UI server on %s", addr)
	// ListenAndServe with default mux (which now has mix of auth/no-auth handlers)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Printf("[HTTP] Server failed: %v", err)
	}
}

func basicAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		validUser := subtle.ConstantTimeCompare([]byte(user), []byte(authUser)) == 1
		validPass := subtle.ConstantTimeCompare([]byte(pass), []byte(authPass)) == 1
		if !ok || !validUser || !validPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="NextBGP RTBH"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// AlertPayload represents the JSON payload from syslog webhook
type AlertPayload struct {
	Event       string      `json:"event"`
	SrcIP       string      `json:"srcIP"`
	DstIP       string      `json:"dstIP"`
	ThreatScore int         `json:"threatScore"`
	Threats     interface{} `json:"threats"` // e.g. "Botnet/Spam" or ["Botnet/Spam"]
}

func (m *BGPManager) handleAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var alert AlertPayload
	if err := json.NewDecoder(r.Body).Decode(&alert); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Normalize Threats to string for logic check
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

	// Validate Threat Score (Dynamic Config)
	minScore := m.configStore.Global.MinThreatScore
	if minScore <= 0 {
		minScore = 40 // Default
	}

	if alert.ThreatScore < minScore {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "Ignored (Score %d < Threshold %d)", alert.ThreatScore, minScore)
		return
	}

	// Decide what to block
	ipsToBlock := []string{}
	
	// Always check DstIP
	if alert.DstIP != "" {
		ipsToBlock = append(ipsToBlock, alert.DstIP)
	}
	
	// If threats contain "Botnet/Spam", also block SrcIP
	if strings.Contains(threatsStr, "Botnet/Spam") && alert.SrcIP != "" {
		ipsToBlock = append(ipsToBlock, alert.SrcIP)
	}

	if len(ipsToBlock) == 0 {
		http.Error(w, "Missing both srcIP and dstIP", http.StatusBadRequest)
		return
	}

	duration := m.configStore.Global.DynamicDuration
	if duration <= 0 {
		duration = 5 // Default
	}

	for _, rawIP := range ipsToBlock {
		// Prepare CIDR
		cidr := rawIP
		if !strings.Contains(cidr, "/") {
			cidr += "/32"
		}

		// Validate CIDR
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			log.Printf("[Alert-Warning] Skipping invalid IP: %s", rawIP)
			continue
		}

		log.Printf("[Alert] Threat detected: %s (Score: %d, Type: %s). Blackholing for %d minutes.", cidr, alert.ThreatScore, threatsStr, duration)

		// Announce Blackhole
		if err := m.announceBlackhole(cidr, "dynamic"); err != nil {
			log.Printf("[Alert] Failed to announce %s: %v", cidr, err)
			continue
		}
		
		m.addLog(fmt.Sprintf("Threat detected: %s (Score: %d). Blackholed.", cidr, alert.ThreatScore), "danger")

		// Register Dynamic Route
		m.dynamicMu.Lock()
		m.dynamicRoutes[cidr] = time.Now().Add(time.Duration(duration) * time.Minute)
		m.dynamicMu.Unlock()
		m.saveDynamicRoutes()

		// Schedule Withdrawal
		go func(c string, d int) {
			time.Sleep(time.Duration(d) * time.Minute)
			log.Printf("[Alert] Timeout reached. Removing blackhole for %s", c)
			if err := m.withdrawBlackhole(c); err != nil {
				log.Printf("[Alert] Failed to withdraw %s: %v", c, err)
			}
			m.removeDynamicRoute(c)
			m.addLog(fmt.Sprintf("Blackhole expired for %s", c), "info")
		}(cidr, duration)
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("Processed"))
}

func (m *BGPManager) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	
	m.peerStore.mu.RLock()
	peerCount := len(m.peerStore.Peers)
	m.peerStore.mu.RUnlock()

	m.dynamicMu.RLock()
	dynamicCount := len(m.dynamicRoutes)
	m.dynamicMu.RUnlock()

	m.mu.RLock()
	routeCount := len(m.blacklisted)
	m.mu.RUnlock()

	m.syslogMu.RLock()
	syslogStats := m.syslogStats
	m.syslogMu.RUnlock()

	sessionStats := m.getPeerStats()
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
		"local_as":             m.config.LocalAS,
		"router_id":            m.config.RouterID,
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

func (m *BGPManager) handleLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	m.logsMu.RLock()
	defer m.logsMu.RUnlock()
	json.NewEncoder(w).Encode(m.activityLogs)
}

func (m *BGPManager) handleConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodGet {
		// Return current config
		json.NewEncoder(w).Encode(map[string]interface{}{
			"local_as":         m.config.LocalAS,
			"router_id":        m.config.RouterID,
			"dynamic_duration": m.configStore.Global.DynamicDuration,
			"min_threat_score": m.configStore.Global.MinThreatScore,
		})
		return
	}

	if r.Method == http.MethodPost {
		var cfg GlobalConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		if cfg.LocalAS == 0 || cfg.RouterID == "" {
			http.Error(w, "local_as and router_id required", http.StatusBadRequest)
			return
		}

		// Save config
		if err := m.configStore.Save(cfg); err != nil {
			http.Error(w, "Failed to save config: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Update in-memory config for future reference (though restart is needed)
		m.config.LocalAS = cfg.LocalAS
		m.config.RouterID = cfg.RouterID

		// Trigger restart (simplified: exit, let docker/supervisor restart)
		// Or we could implement graceful restart of GoBGP instance here.
		// For robustness in this setup, crashing/exiting and letting Docker restart is safest to ensure clean state.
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

// RouteInfo represents a single route entry
type RouteInfo struct {
	Prefix    string    `json:"prefix"`
	Source    string    `json:"source"`     // "dynamic" or "static"
	ExpiresAt time.Time `json:"expires_at,omitempty"` // For dynamic routes
}

func (m *BGPManager) handleRoutes(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	
	if r.Method == http.MethodPost {
		var req struct {
			Prefix string `json:"prefix"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		
		if req.Prefix == "" {
			http.Error(w, "prefix required", http.StatusBadRequest)
			return
		}

		// Validate CIDR
		_, _, err := net.ParseCIDR(req.Prefix)
		if err == nil {
			// It is a valid CIDR
		} else {
			// Try adding /32 if just IP
			if ip := net.ParseIP(req.Prefix); ip != nil {
				req.Prefix = req.Prefix + "/32"
			} else {
				http.Error(w, "invalid prefix or IP", http.StatusBadRequest)
				return
			}
		}

		// Add as Dynamic Route (Manual)
		duration := m.configStore.Global.DynamicDuration
		if duration < 60 {
			duration = 60 // Minimum 1 hour for manual
		}
		
		m.dynamicMu.Lock()
		m.dynamicRoutes[req.Prefix] = time.Now().Add(time.Duration(duration) * time.Minute)
		m.dynamicMu.Unlock()
		m.saveDynamicRoutes()

		if err := m.announceBlackhole(req.Prefix, "dynamic"); err != nil {
			m.addLog(fmt.Sprintf("Failed to blackhole %s: %v", req.Prefix, err), "error")
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		
		m.addLog(fmt.Sprintf("Manually blackholed %s for %d min", req.Prefix, duration), "warning")
		w.WriteHeader(http.StatusOK)
		return
	}

	m.mu.RLock()
	// Create a copy of blacklisted routes to avoid holding lock too long
	// though iteration is fast enough usually.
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

	result := make([]RouteInfo, 0, len(currentRoutes))
	for _, prefix := range currentRoutes {
		info := RouteInfo{
			Prefix: prefix,
			Source: "static", // Default to static/list
		}
		
		if expireTime, ok := dynamicMap[prefix]; ok {
			info.Source = "dynamic"
			info.ExpiresAt = expireTime
		}
		
		result = append(result, info)
	}
	
	json.NewEncoder(w).Encode(map[string]interface{}{
		"count":  len(result),
		"routes": result,
	})
}

func (m *BGPManager) handlePeers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == http.MethodGet {
		m.peerStore.mu.RLock()
		peers := make([]PeerConfig, len(m.peerStore.Peers))
		copy(peers, m.peerStore.Peers)
		m.peerStore.mu.RUnlock()

		sessionStats := m.getPeerStats()
		result := make([]PeerResponse, 0, len(peers))
		for _, p := range peers {
			stat, ok := sessionStats[p.Address]
			if !ok {
				stat = PeerStats{
					SessionState: "IDLE",
					Uptime:       "-",
					Downtime:     "-",
				}
			}
			stat.Advertised = m.countAdvertisedByRouteTypes(p.RouteTypes)
			result = append(result, PeerResponse{
				ASN:          p.ASN,
				Address:      p.Address,
				TenantName:   p.TenantName,
				SessionState: stat.SessionState,
				Connected:    strings.Contains(strings.ToUpper(stat.SessionState), "ESTABLISHED"),
				Stats:        stat,
				RouteTypes:   p.RouteTypes,
			})
		}

		json.NewEncoder(w).Encode(result)
		return
	}

	if r.Method == http.MethodPost {
		var p PeerConfig
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if net.ParseIP(p.Address) == nil || p.ASN == 0 {
			http.Error(w, "address and asn required", http.StatusBadRequest)
			return
		}
		p.RouteTypes = normalizeRouteTypes(p.RouteTypes)
		
		if err := m.peerStore.AddPeer(p); err != nil {
			if err == os.ErrExist {
				http.Error(w, "peer address already exists", http.StatusConflict)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if err := m.addBGPPeer(p); err != nil {
			_ = m.peerStore.RemovePeer(p.Address)
			http.Error(w, "failed to apply peer policy to BGP runtime", http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(p)
		return
	}

	if r.Method == http.MethodPut {
		var req PeerUpdateRequest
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
		req.RouteTypes = normalizeRouteTypes(req.RouteTypes)

		var previous PeerConfig
		foundPrevious := false
		m.peerStore.mu.RLock()
		for _, existing := range m.peerStore.Peers {
			if existing.Address == req.OldAddress {
				previous = existing
				foundPrevious = true
				break
			}
		}
		m.peerStore.mu.RUnlock()
		if !foundPrevious {
			http.Error(w, "peer not found", http.StatusNotFound)
			return
		}

		updated := PeerConfig{
			ASN:        req.ASN,
			Address:    req.Address,
			TenantName: req.TenantName,
			RouteTypes: req.RouteTypes,
		}

		if err := m.peerStore.UpdatePeer(req.OldAddress, updated); err != nil {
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

		if err := m.removeBGPPeer(req.OldAddress); err != nil {
			_ = m.peerStore.UpdatePeer(updated.Address, previous)
			http.Error(w, "failed to remove old peer from BGP runtime", http.StatusInternalServerError)
			return
		}
		if err := m.addBGPPeer(updated); err != nil {
			_ = m.peerStore.UpdatePeer(updated.Address, previous)
			_ = m.addBGPPeer(previous)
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

		if err := m.peerStore.RemovePeer(address); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if err := m.removeBGPPeer(address); err != nil {
			log.Printf("Failed to remove BGP peer: %v", err)
		}

		w.WriteHeader(http.StatusOK)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func main() {
	cfg := loadConfig()
	// Validation relaxed here because LoadConfig/NewBGPManager might load from store
	// We check after manager creation if still missing? 
	// Actually loadConfig reads env. NewBGPManager reads store and OVERRIDES cfg.
	// So we should check validity inside NewBGPManager or after it.
	
	// BUT, main() calls NewBGPManager. So let's just warn here or move validation.
	// Let's defer validation to BGP Start.

	log.Printf("Initializing GoBGP RTBH Service...")
	log.Printf("Fetching blacklist from: %s", cfg.SyslogEndpoint)

	manager := NewBGPManager(cfg)
	
	// Now validate effective config
	if manager.config.LocalAS == 0 || manager.config.RouterID == "" {
		log.Fatal("BGP_LOCAL_AS and BGP_ROUTER_ID are required (via ENV or Config Store)")
	}
	
	log.Printf("Effective Config: AS%d, RouterID: %s", manager.config.LocalAS, manager.config.RouterID)

	if err := manager.Start(); err != nil {
		log.Fatalf("Failed to start BGP Manager: %v", err)
	}

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down...")
	manager.Stop()
	log.Println("Shutdown complete")
}
