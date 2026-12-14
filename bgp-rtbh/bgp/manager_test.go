package bgp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v3/api"

	"bgp-rtbh/config"
	"bgp-rtbh/feeds"
)

func TestLoadDynamicRoutesDoesNotDeadlock(t *testing.T) {
	dir := t.TempDir()
	routes := map[string]time.Time{
		"198.51.100.44/32": time.Now().Add(15 * time.Minute),
	}
	raw, err := json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	dynFile := filepath.Join(dir, "dynamic_routes.json")
	if err := os.WriteFile(dynFile, raw, 0644); err != nil {
		t.Fatal(err)
	}

	m := &BGPManager{
		dynamicRoutes:     make(map[string]time.Time),
		dynamicFile:       dynFile,
		stopChan:          make(chan struct{}),
		withdrawalCancels: make(map[string]context.CancelFunc),
	}
	t.Cleanup(func() {
		close(m.stopChan)
	})

	done := make(chan struct{})
	go func() {
		m.loadDynamicRoutes()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("loadDynamicRoutes deadlocked")
	}

	if got := m.DynamicRouteCount(); got != 1 {
		t.Fatalf("expected 1 restored dynamic route, got %d", got)
	}
}

func TestWithdrawFeedRoutesPreservesOverlappingBlackholeAndOtherFeed(t *testing.T) {
	dir := t.TempDir()
	m := NewBGPManager(config.BGPConfig{
		DataDir:    dir,
		LocalAS:    65001,
		RouterID:   "1.1.1.1",
		ListenPort: -1,
	})
	if err := m.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() {
		m.Stop()
	})

	if err := m.AnnounceBlackhole("198.51.100.10/32", "static"); err != nil {
		t.Fatalf("AnnounceBlackhole failed: %v", err)
	}

	feed1 := feeds.Feed{
		ID:       "feed-1",
		Name:     "Feed One",
		Prefixes: []string{"198.51.100.10/32", "203.0.113.0/24"},
		Active:   true,
	}
	feed2 := feeds.Feed{
		ID:       "feed-2",
		Name:     "Feed Two",
		Prefixes: []string{"203.0.113.0/24"},
		Active:   true,
	}
	if err := m.AnnounceFeedRoutes(feed1); err != nil {
		t.Fatalf("AnnounceFeedRoutes feed1 failed: %v", err)
	}
	if err := m.AnnounceFeedRoutes(feed2); err != nil {
		t.Fatalf("AnnounceFeedRoutes feed2 failed: %v", err)
	}

	if err := m.WithdrawFeedRoutes(feed1); err != nil {
		t.Fatalf("WithdrawFeedRoutes failed: %v", err)
	}

	present := make(map[string]bool)
	err := m.server.ListPath(context.Background(), &gobgpapi.ListPathRequest{
		TableType: gobgpapi.TableType_GLOBAL,
		Family:    &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
	}, func(d *gobgpapi.Destination) {
		present[d.Prefix] = true
	})
	if err != nil {
		t.Fatalf("ListPath failed: %v", err)
	}

	if !present["198.51.100.10/32"] {
		t.Fatalf("WithdrawFeedRoutes deleted active blacklisted prefix 198.51.100.10/32 from RIB (present=%v)", present)
	}
	if !present["203.0.113.0/24"] {
		t.Fatalf("WithdrawFeedRoutes deleted prefix 203.0.113.0/24 still used by feed-2 from RIB (present=%v)", present)
	}
}

func TestIsWhitelistedCoversSubnetsAndSyncBlacklistSkipsWhitelisted(t *testing.T) {
	dir := t.TempDir()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("type") {
		case "ip":
			_, _ = w.Write([]byte("192.0.2.50\n203.0.113.9\n"))
		case "cidr":
			_, _ = w.Write([]byte("192.0.2.0/24\n198.51.100.0/24\n"))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	m := NewBGPManager(config.BGPConfig{
		DataDir:        dir,
		LocalAS:        65001,
		RouterID:       "1.1.1.1",
		ListenPort:     -1,
		SyslogEndpoint: srv.URL + "/api/v1/blacklist",
	})
	if err := m.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() {
		m.Stop()
	})

	global := m.ConfigStore.GetGlobal()
	global.Whitelist = []string{"192.0.2.50", "10.99.0.128/25"}
	if err := m.ConfigStore.Save(global); err != nil {
		t.Fatalf("Save whitelist failed: %v", err)
	}

	if !m.IsWhitelisted("192.0.2.0/24") {
		t.Fatal("expected IsWhitelisted(192.0.2.0/24) to be true when 192.0.2.50 is whitelisted")
	}
	if !m.IsWhitelisted("10.99.0.0/24") {
		t.Fatal("expected IsWhitelisted(10.99.0.0/24) to be true when 10.99.0.128/25 is whitelisted")
	}
	if m.IsWhitelisted("203.0.113.0/24") {
		t.Fatal("did not expect 203.0.113.0/24 to be whitelisted")
	}

	m.syncBlacklist()

	if m.IsBlacklisted("192.0.2.50/32") {
		t.Fatal("syncBlacklist announced whitelisted IP 192.0.2.50/32")
	}
	if m.IsBlacklisted("192.0.2.0/24") {
		t.Fatal("syncBlacklist announced CIDR 192.0.2.0/24 containing whitelisted 192.0.2.50")
	}
	if !m.IsBlacklisted("203.0.113.9/32") || !m.IsBlacklisted("198.51.100.0/24") {
		t.Fatalf("expected non-whitelisted prefixes announced, got routes=%v", m.GetRoutes())
	}
}
