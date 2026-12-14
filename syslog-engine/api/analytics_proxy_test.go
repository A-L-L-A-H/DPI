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

func TestAnalyticsFiltersBlocklistSearchAndNetflowProxy(t *testing.T) {
	nfUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stats":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"returned":2,"total_active_sources":2,"stats":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nfUpstream.Close()

	dir := t.TempDir()
	bl := engine.NewBlocklistStore()
	bl.AddCIDR("Malware", "203.0.113.0/24")
	bl.AddIP("Phishing", "198.51.100.77")
	st := engine.NewState(dir, bl)
	t.Cleanup(func() { _ = st.Close() })

	st.IngestLine(`dnsmasq[1]: query[A] payload.evil.ru from 203.0.113.9`, "10.10.10.1")
	st.IngestLine(`dnsmasq[1]: query[A] ok.example.com from 192.168.1.20`, "10.10.10.1")

	cfg := config.Config{
		BGPAPIURL:     "http://127.0.0.1:0",
		LogixyAPIURL:  "http://127.0.0.1:0",
		NetflowAPIURL: nfUpstream.URL,
	}
	srv := NewServer(cfg, st, fstest.MapFS{"index.html": {Data: []byte("<html>DPI</html>")}})

	// 1. Analytics JSON & CSV
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/analytics?window=1h&groupBy=tld&threatOnly=true", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/analytics failed: %d %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid analytics json: %v", err)
	}
	summary := payload["summary"].(map[string]any)
	if int(summary["matchedEvents"].(float64)) != 1 {
		t.Fatalf("expected 1 matched threat event, got %v", summary["matchedEvents"])
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/analytics?format=csv", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/csv") || !strings.Contains(rec.Body.String(), "payload.evil.ru") {
		t.Fatalf("expected CSV analytics export with payload.evil.ru, got %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// 2. Saved filter presets (SQLite)
	rec = httptest.NewRecorder()
	body := bytes.NewBufferString(`{"name":"Malware TLD","engine":"syslog","query":{"window":"1h","groupBy":"tld","threatOnly":true}}`)
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/filters", body))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Malware TLD") {
		t.Fatalf("POST /api/v1/filters failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/filters", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Malware TLD") {
		t.Fatalf("GET /api/v1/filters failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Domain rules CRUD & Ignored domain delete
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/domain-threats/rules", bytes.NewBufferString(`{"domain":"bad.test","category":"Phishing"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST domain rule failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/domain-threats/rules/bad.test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE domain rule failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Blocklist search
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/blocklists/search?q=203.0.113", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "203.0.113.0/24") {
		t.Fatalf("GET /api/v1/blocklists/search failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. NetFlow proxy
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/netflow/stats", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "total_active_sources") {
		t.Fatalf("GET /api/netflow/stats proxy failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Check?domain= and sender-scoped stats + sliced blacklist pagination
	srv.Handler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/domain-threats/rules", bytes.NewBufferString(`{"domain":"evilcheck.test","category":"Malware"}`)))
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/check?domain=sub.evilcheck.test", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"threat":true`) || !strings.Contains(rec.Body.String(), "domain-rule") {
		t.Fatalf("GET /api/v1/check?domain= failed: %d %s", rec.Code, rec.Body.String())
	}

	st.IngestLine(`dnsmasq[1]: query[A] clean.example.org from 192.168.1.99`, "10.10.10.2")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/stats/10.10.10.2", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"totalQueries":1`) {
		t.Fatalf("expected sender-scoped totalQueries:1 for 10.10.10.2, got %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/blacklist?page=1&limit=1", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":2`) {
		t.Fatalf("GET /api/v1/blacklist?page=1&limit=1 failed: %d %s", rec.Code, rec.Body.String())
	}
}
