package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"netflow-engine/analyzer"
	"netflow-engine/detector"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"netflow-engine/mitigation"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func setupTestServer(t *testing.T, rateLimit int) *Server {
	gin.SetMode(gin.TestMode)
	a := analyzer.NewAnalyzer()
	m := mitigation.NewManager(1 * time.Minute)
	t.Cleanup(func() {
		m.Stop()
	})
	d := detector.NewDetectionEngine(a, nil, m, nil)
	return newServerWithRateLimit(a, d, m, rateLimit, time.Minute)
}

func TestGetStatsBySenderInvalidIP(t *testing.T) {
	s := setupTestServer(t, 100)

	req := httptest.NewRequest(http.MethodGet, "/stats/not-an-ip", nil)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed decode json: %v", err)
	}
	if body["success"] != false {
		t.Fatalf("expected success=false, got %v", body["success"])
	}
}

func TestGetStatsBySenderFound(t *testing.T) {
	s := setupTestServer(t, 100)
	ip := "1.2.3.4"
	ipInt := utils.ParseIP(ip)
	s.analyzer.ProcessFlow(types.FlowRecord{
		SrcIP:    ipInt,
		DstIP:    utils.ParseIP("5.6.7.8"),
		Packets:  10,
		Bytes:    1000,
		Protocol: 17,
	})

	req := httptest.NewRequest(http.MethodGet, "/stats/"+ip, nil)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed decode json: %v", err)
	}
	if body["success"] != true {
		t.Fatalf("expected success=true, got %v", body["success"])
	}
}

func TestAnalyzeIPv6NotFound(t *testing.T) {
	s := setupTestServer(t, 100)
	ipv6 := url.PathEscape("2001:db8::1")
	req := httptest.NewRequest(http.MethodGet, "/analyze/"+ipv6, nil)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	// IPv6 is rejected during validation (400 Bad Request), not data lookup.
	// IsValidPublicIPv4 returns ErrIPv6NotSupported which maps to 400.
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestRateLimitApplied(t *testing.T) {
	s := setupTestServer(t, 1)
	req1 := httptest.NewRequest(http.MethodGet, "/stats/1.1.1.1", nil)
	rec1 := httptest.NewRecorder()
	s.router.ServeHTTP(rec1, req1)

	req2 := httptest.NewRequest(http.MethodGet, "/stats/1.1.1.1", nil)
	rec2 := httptest.NewRecorder()
	s.router.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec2.Code)
	}
}

func TestGetAttacksEmptyReturnsJSONArrayNotNull(t *testing.T) {
	s := setupTestServer(t, 100)
	req := httptest.NewRequest(http.MethodGet, "/attacks", nil)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Body.String(); got != "[]" {
		t.Fatalf("expected empty JSON array [], got %s", got)
	}
}

func TestGetBatchBlockScriptRouteReachable(t *testing.T) {
	s := setupTestServer(t, 100)
	req := httptest.NewRequest(http.MethodGet, "/mitigation/script/batch", nil)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":0`) {
		t.Fatalf("expected 200 with batch count:0 for /mitigation/script/batch, got %d %s", rec.Code, rec.Body.String())
	}
}
