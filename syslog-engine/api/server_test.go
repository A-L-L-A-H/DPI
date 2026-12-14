package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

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

func TestWebhookTestInvalidURLReturns400NoPanic(t *testing.T) {
	srv := newTestServer("http://127.0.0.1:0", "http://127.0.0.1:0")

	body := bytes.NewBufferString(`{"name":"bad-url","type":"url","enabled":true,"url":{"endpoint":"://bad-url"}}`)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", body))
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("create webhook failed: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Webhook struct {
			ID string `json:"id"`
		} `json:"webhook"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode webhook: %v", err)
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/"+created.Webhook.ID+"/test", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for malformed webhook URL, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestAnalyticsCSVExportHonorsLimitAbove100(t *testing.T) {
	bl := engine.NewBlocklistStore()
	st := engine.NewState("", bl)
	for i := 0; i < 130; i++ {
		st.IngestLine(fmt.Sprintf(`dnsmasq[1]: query[A] host%d.example.com from 192.168.1.5`, i), "10.10.10.1")
	}
	srv := NewServer(config.Config{}, st, fstest.MapFS{"index.html": {Data: []byte("<html></html>")}})

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/analytics?window=all&format=csv&limit=500", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("csv export failed: %d", rec.Code)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 131 {
		t.Fatalf("expected 131 CSV lines (header + 130 events), got %d", len(lines))
	}
}

func TestIntelligenceEndpointsReturnComputedStats(t *testing.T) {
	bl := engine.NewBlocklistStore()
	bl.AddCIDR("Malware", "203.0.113.0/24")
	st := engine.NewState("", bl)
	st.UpsertDomainRule(engine.DomainRule{Domain: "c2.evil.ru", Category: "Malware", Type: "Threats"})
	st.IngestLine(`dnsmasq[1]: query[A] c2.evil.ru from 203.0.113.9`, "10.10.10.5")
	st.IngestLine(`dnsmasq[1]: query[A] c2.evil.ru from 203.0.113.10`, "10.10.10.5")
	st.IngestLine(`dnsmasq[1]: query[A] qx9k2m7z4p8w1v3n.xyz from 8.8.8.8`, "10.10.10.5")

	srv := NewServer(config.Config{}, st, fstest.MapFS{"index.html": {Data: []byte("<html></html>")}})

	// 1. /api/v1/category/Malware/domains
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/category/Malware/domains", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "c2.evil.ru") {
		t.Fatalf("expected c2.evil.ru in /category/Malware/domains, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. /api/v1/dataset/domain
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/dataset/domain", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "c2.evil.ru") {
		t.Fatalf("expected c2.evil.ru in /dataset/domain, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. /api/v1/collective-patterns
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/collective-patterns", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"total":0`) {
		t.Fatalf("expected non-empty collective patterns, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. /api/v1/unmapped-asns
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/unmapped-asns", nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"total":0`) {
		t.Fatalf("expected non-empty unmapped-asns telemetry, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestTelegramWebhookTestAndLiveThreatDispatchCooldown(t *testing.T) {
	var hits atomic.Int32
	var lastPayload string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/botTESTTOKEN/sendMessage") {
			t.Fatalf("unexpected telegram path: %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		lastPayload = string(b)
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	bl := engine.NewBlocklistStore()
	bl.AddIP("Malware", "203.0.113.9")
	st := engine.NewState("", bl)
	srv := NewServer(config.Config{}, st, fstest.MapFS{"index.html": {Data: []byte("<html></html>")}})
	srv.SetTelegramAPIBase(tgSrv.URL)

	body := bytes.NewBufferString(`{
		"name":"soc-tg",
		"type":"telegram",
		"enabled":true,
		"cooldownMs":60000,
		"telegram":{"botToken":"TESTTOKEN","chatId":"-100999"},
		"triggers":{"onThreat":true,"threatCategories":["Malware"]}
	}`)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", body))
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("create telegram webhook failed: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Webhook struct {
			ID string `json:"id"`
		} `json:"webhook"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode webhook: %v", err)
	}

	// Test endpoint hits Telegram mock API
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/"+created.Webhook.ID+"/test", nil))
	if rec.Code != http.StatusOK || hits.Load() != 1 || !strings.Contains(lastPayload, "-100999") {
		t.Fatalf("telegram test failed: code=%d hits=%d payload=%s", rec.Code, hits.Load(), lastPayload)
	}

	// Live threat ingestion twice inside cooldownMs should dispatch once, suppress second
	st.IngestLine(`dnsmasq[1]: query[A] beacon.evil.ru from 203.0.113.9`, "10.10.10.1")
	st.IngestLine(`dnsmasq[1]: query[A] beacon.evil.ru from 203.0.113.9`, "10.10.10.1")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hits.Load() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected total 2 Telegram calls (1 test + 1 threat after cooldown), got %d", got)
	}
	if !strings.Contains(lastPayload, "beacon.evil.ru") {
		t.Fatalf("expected live threat domain in Telegram payload, got %s", lastPayload)
	}
}
