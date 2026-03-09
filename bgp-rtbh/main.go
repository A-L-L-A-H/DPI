package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/server"
	"github.com/joho/godotenv"
	"google.golang.org/protobuf/types/known/anypb"
)

// BGPConfig holds configuration for the BGP server
type BGPConfig struct {
	LocalAS        uint32
	RouterID       string
	ListenPort     int32
	PeerAS         uint32
	PeerAddress    string
	SyslogEndpoint string
}

// BGPManager handles BGP session and route injection
type BGPManager struct {
	config      BGPConfig
	server      *gobgp.BgpServer
	blacklisted map[string]bool // Local cache of blacklisted prefixes
	mu          sync.RWMutex
	stopChan    chan struct{}
}

func loadConfig() BGPConfig {
	_ = godotenv.Load() // Load .env file if it exists

	localAS, _ := strconv.ParseUint(os.Getenv("BGP_LOCAL_AS"), 10, 32)
	peerAS, _ := strconv.ParseUint(os.Getenv("BGP_PEER_AS"), 10, 32)
	listenPort, _ := strconv.ParseInt(os.Getenv("BGP_PORT"), 10, 32)
	if listenPort == 0 {
		listenPort = 179
	}

	return BGPConfig{
		LocalAS:        uint32(localAS),
		RouterID:       os.Getenv("BGP_ROUTER_ID"),
		ListenPort:     int32(listenPort),
		PeerAS:         uint32(peerAS),
		PeerAddress:    os.Getenv("BGP_PEER_ADDR"),
		SyslogEndpoint: os.Getenv("SYSLOG_ENDPOINT"), // e.g., http://localhost:3000/api/v1/blacklist
	}
}

// NewBGPManager creates a new BGP manager instance
func NewBGPManager(cfg BGPConfig) *BGPManager {
	return &BGPManager{
		config:      cfg,
		server:      gobgp.NewBgpServer(),
		blacklisted: make(map[string]bool),
		stopChan:    make(chan struct{}),
	}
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

	// Add Peer
	if m.config.PeerAddress != "" {
		if err := m.server.AddPeer(context.Background(), &gobgpapi.AddPeerRequest{
			Peer: &gobgpapi.Peer{
				Conf: &gobgpapi.PeerConf{
					NeighborAddress: m.config.PeerAddress,
					PeerAsn:         m.config.PeerAS,
				},
			},
		}); err != nil {
			return fmt.Errorf("failed to add peer: %v", err)
		}
		log.Printf("[GoBGP] Peer added: %s (AS%d)", m.config.PeerAddress, m.config.PeerAS)
	}

	// Start periodic fetcher if endpoint is configured
	if m.config.SyslogEndpoint != "" {
		go m.startPeriodicFetcher()
	}

	return nil
}

// Stop stops the BGP server and fetcher
func (m *BGPManager) Stop() {
	close(m.stopChan)
	m.server.Stop()
}

// announceBlackhole injects a route with next-hop 192.0.2.1 (RFC 5735 TEST-NET-1) or discard community
func (m *BGPManager) announceBlackhole(cidr string) error {
	m.mu.Lock()
	if m.blacklisted[cidr] {
		m.mu.Unlock()
		return nil
	}
	m.blacklisted[cidr] = true
	m.mu.Unlock()

	log.Printf("[GoBGP] Announcing blackhole: %s", cidr)

	// Create NLRI (IP Prefix)
	nlri, err := anypb.New(&gobgpapi.IPAddressPrefix{
		Prefix:    cidr,
		PrefixLen: getPrefixLen(cidr),
	})
	if err != nil {
		return err
	}

	// Create NextHop Attribute (192.0.2.1 is commonly used for blackhole trigger)
	nh, _ := anypb.New(&gobgpapi.NextHopAttribute{
		NextHop: "192.0.2.1",
	})

	// Create Origin Attribute (IGP)
	origin, _ := anypb.New(&gobgpapi.OriginAttribute{
		Origin: 0,
	})

	attrs := []*anypb.Any{nh, origin}

	_, err = m.server.AddPath(context.Background(), &gobgpapi.AddPathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
			Pattrs: attrs,
		},
	})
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

	_, err = m.server.DeletePath(context.Background(), &gobgpapi.DeletePathRequest{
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

	// Fetch IPs
	ips, err := m.fetchSyslogBlacklist("ip")
	if err != nil {
		log.Printf("[GoBGP] Failed to fetch IP blacklist: %v", err)
	} else {
		for _, ip := range ips {
			if ip != "" && !strings.Contains(ip, "/") {
				cidr := ip + "/32"
				fetched[cidr] = true
				m.announceBlackhole(cidr)
			}
		}
	}

	// Fetch CIDRs
	cidrs, err := m.fetchSyslogBlacklist("cidr")
	if err != nil {
		log.Printf("[GoBGP] Failed to fetch CIDR blacklist: %v", err)
	} else {
		for _, cidr := range cidrs {
			if cidr != "" {
				fetched[cidr] = true
				m.announceBlackhole(cidr)
			}
		}
	}

	// Cleanup stale blackholes
	m.mu.Lock()
	var toWithdraw []string
	for cidr := range m.blacklisted {
		if !fetched[cidr] {
			toWithdraw = append(toWithdraw, cidr)
		}
	}
	m.mu.Unlock()

	for _, cidr := range toWithdraw {
		m.withdrawBlackhole(cidr)
	}
}

// fetchSyslogBlacklist fetches data from /api/v1/blacklist?type={type}&all=1&format=txt
func (m *BGPManager) fetchSyslogBlacklist(listType string) ([]string, error) {
	// Ensure format=txt is used as per user requirement
	url := fmt.Sprintf("%s?type=%s&all=1&format=txt", m.config.SyslogEndpoint, listType)
	client := http.Client{Timeout: 10 * time.Second}
	
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bad status: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(body), "\n")
	var result []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			result = append(result, trimmed)
		}
	}
	return result, nil
}

func main() {
	cfg := loadConfig()
	if cfg.LocalAS == 0 || cfg.RouterID == "" {
		log.Fatal("BGP_LOCAL_AS and BGP_ROUTER_ID environment variables are required")
	}

	log.Printf("Starting GoBGP RTBH Service (AS%d, RouterID: %s)", cfg.LocalAS, cfg.RouterID)
	log.Printf("Fetching blacklist from: %s", cfg.SyslogEndpoint)

	manager := NewBGPManager(cfg)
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
