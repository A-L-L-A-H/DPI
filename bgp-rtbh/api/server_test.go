package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"bgp-rtbh/bgp"
	"bgp-rtbh/config"
)

func newTestBGPServer(t *testing.T, alertAPIKey string) (*Server, *bgp.BGPManager) {
	t.Helper()
	cfg := config.BGPConfig{
		LocalAS:      65001,
		RouterID:     "1.1.1.1",
		ListenPort:   -1,
		DataDir:      t.TempDir(),
		AuthUser:     "admin",
		AuthPassword: "ch_6f8e2Aq9vT1p",
		AlertAPIKey:  alertAPIKey,
	}
	mgr := bgp.NewBGPManager(cfg)
	if err := mgr.Start(); err != nil {
		t.Fatalf("mgr.Start failed: %v", err)
	}
	t.Cleanup(mgr.Stop)
	return NewServer(mgr, fstest.MapFS{"index.html": {Data: []byte("<html>BGP</html>")}}), mgr
}

func TestAlertEndpointEnforcesAPIKeyWhenConfigured(t *testing.T) {
	srv, _ := newTestBGPServer(t, "secret-alert-key")
	h := srv.Handler()

	// Missing X-API-Key must be rejected with 403 Forbidden
	req := httptest.NewRequest(http.MethodPost, "/api/alert", bytes.NewBufferString(`{"dstIP":"203.0.113.50","threatScore":80,"threats":"Malware"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden without X-API-Key, got %d %s", rec.Code, rec.Body.String())
	}

	// Valid X-API-Key must succeed
	req = httptest.NewRequest(http.MethodPost, "/api/alert", bytes.NewBufferString(`{"dstIP":"203.0.113.50","threatScore":80,"threats":"Malware"}`))
	req.Header.Set("X-API-Key", "secret-alert-key")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with valid X-API-Key, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestPostRoutesHonorsCustomDurationAndOmitsZeroExpiresAt(t *testing.T) {
	srv, mgr := newTestBGPServer(t, "")
	h := srv.Handler()

	// Static route should omit expires_at instead of emitting 0001-01-01T00:00:00Z
	if err := mgr.AnnounceBlackhole("198.51.100.10/32", "static"); err != nil {
		t.Fatalf("AnnounceBlackhole static failed: %v", err)
	}

	// Manual dynamic route with duration=15 minutes should honor 15 min, not force 3600 min
	req := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewBufferString(`{"prefix":"203.0.113.77/32","duration":15}`))
	req.SetBasicAuth("admin", "ch_6f8e2Aq9vT1p")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/routes failed: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/routes", nil)
	req.SetBasicAuth("admin", "ch_6f8e2Aq9vT1p")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/routes failed: %d", rec.Code)
	}

	if strings.Contains(rec.Body.String(), "0001-01-01") {
		t.Fatalf("static/feed route serialized zero time 0001-01-01: %s", rec.Body.String())
	}

	var resp struct {
		Routes []struct {
			Prefix    string     `json:"prefix"`
			Source    string     `json:"source"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode /api/routes: %v", err)
	}

	for _, r := range resp.Routes {
		if r.Prefix == "203.0.113.77/32" {
			if r.ExpiresAt == nil {
				t.Fatal("expected expires_at on dynamic route")
			}
			rem := time.Until(*r.ExpiresAt)
			if rem > 20*time.Minute || rem < 10*time.Minute {
				t.Fatalf("expected ~15m duration on manual route, got %v remaining", rem)
			}
		}
	}
}
