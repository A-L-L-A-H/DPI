package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"syslog-engine/config"
	"syslog-engine/engine"
)

func newTestServer(bgpURL, logixyURL string) *Server {
	bl := engine.NewBlocklistStore()
	bl.AddCIDR("Malware", "203.0.113.0/24")
	st := engine.NewState("", bl)
	st.IngestLine(`dnsmasq[1]: query[A] evil.test from 203.0.113.9`, "10.10.10.5")
	cfg := config.Config{BGPAPIURL: bgpURL, LogixyAPIURL: logixyURL}
	web := fstest.MapFS{
		"index.html":    {Data: []byte("<html><body><div id=\"root\"></div>DPI</body></html>")},
		"assets/app.js": {Data: []byte("console.log('dpi-vite');")},
	}
	return NewServer(cfg, st, web)
}

func TestDashboardAndHealth(t *testing.T) {
	srv := newTestServer("http://127.0.0.1:0", "http://127.0.0.1:0")

	for _, p := range []string{"/", "/stats"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "DPI") {
			t.Fatalf("expected 200 HTML for %s, got %d %q", p, rec.Code, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dpi-vite") {
		t.Fatalf("expected 200 embedded Vite asset, got %d %q", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /health: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStatsSendersAndBlacklist(t *testing.T) {
	srv := newTestServer("http://127.0.0.1:0", "http://127.0.0.1:0")

	// Stats
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/stats failed: %d", rec.Code)
	}
	var stats map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("invalid stats json: %v", err)
	}
	ov := stats["overview"].(map[string]any)
	if int(ov["totalQueries"].(float64)) != 1 {
		t.Fatalf("expected 1 query, got %v", ov["totalQueries"])
	}

	// Add sender
	body := bytes.NewBufferString(`{"senderIP":"10.10.10.99","hostname":"core-gw","permit":true}`)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/senders/hosts", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST sender failed: %d %s", rec.Code, rec.Body.String())
	}

	// Blacklist JSON + txt (for bgp-rtbh)
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/blacklist", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "203.0.113.0/24") {
		t.Fatalf("expected blocklist entry in /api/v1/blacklist: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBgpProxyForwardsAuthChallenge(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/status" {
			t.Fatalf("unexpected upstream path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="bgp"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"running","local_as":65001}`))
	}))
	defer upstream.Close()

	srv := newTestServer(upstream.URL, "http://127.0.0.1:0")

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/bgp/status", nil))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("expected 401 + WWW-Authenticate, got %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/bgp/status", nil)
	req.Header.Set("Authorization", "Basic dGVzdDp0ZXN0")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "65001") {
		t.Fatalf("expected 200 with 65001, got %d %s", rec.Code, rec.Body.String())
	}
}
