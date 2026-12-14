package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockStorage struct {
	mu           sync.Mutex
	logs         []LogEntry
	hosts        []string
	stats        ClickHouseStats
	cleanupCalls []int
	inserted     []LogEntry
	lastFilter   LogFilter
	queryErr     error
	cleanupErr   error
}

func (m *mockStorage) QueryLogs(filter LogFilter) ([]LogEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastFilter = filter
	if m.queryErr != nil {
		return nil, m.queryErr
	}
	out := make([]LogEntry, 0, len(m.logs))
	for _, l := range m.logs {
		if matchesFilter(l, filter) {
			out = append(out, l)
		}
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

func (m *mockStorage) GetStats(since string) (ClickHouseStats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stats, nil
}

func (m *mockStorage) GetHostnames() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hosts == nil {
		return []string{}, nil
	}
	return append([]string(nil), m.hosts...), nil
}

func (m *mockStorage) CleanupOldLogs(days int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupCalls = append(m.cleanupCalls, days)
	return m.cleanupErr
}

func (m *mockStorage) InsertAsync(entry LogEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inserted = append(m.inserted, entry)
}

func newTestServer(t *testing.T) (*RingBuffer, *SSEHub, *mockStorage, http.Handler) {
	t.Helper()
	cfg := Config{
		SyslogHost:         "0.0.0.0",
		SyslogPort:         5150,
		MaxStoredLogs:      10000,
		APIHost:            "0.0.0.0",
		APIPort:            3001,
		ClickHouseURL:      "http://localhost:8123",
		ClickHouseUser:     "default",
		ClickHouseDatabase: "default",
		ClickHouseTable:    "syslog_logs",
		RetentionDays:      90,
	}
	rb := NewRingBuffer(cfg.MaxStoredLogs)
	hub := NewSSEHub()
	store := &mockStorage{
		hosts: []string{"router1", "web-01"},
		stats: ClickHouseStats{
			Total:      5,
			BySeverity: map[string]int{"3": 2, "6": 3},
			ByHostname: map[string]int{"router1": 5},
		},
	}
	h := NewAPIHandler(cfg, rb, hub, store, time.Now().Add(-10*time.Second), 50*time.Millisecond)
	return rb, hub, store, h
}

func TestAPI_HealthAndCORS(t *testing.T) {
	_, _, _, h := newTestServer(t)

	req := httptest.NewRequest(http.MethodOptions, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS /health = %d, want 204", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("missing CORS Allow-Origin header")
	}

	req = httptest.NewRequest(http.MethodGet, "/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health = %d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" {
		t.Fatalf("status = %v, want ok", body["status"])
	}
	if _, ok := body["uptime"].(float64); !ok {
		t.Fatalf("expected numeric uptime, got %T", body["uptime"])
	}
}

func TestAPI_LogsEndpointsAndFiltering(t *testing.T) {
	rb, _, store, h := newTestServer(t)

	rb.Add(LogEntry{ID: "cache-1", Timestamp: "2026-12-14T10:00:00.000Z", Hostname: "web-01", Facility: 1, Severity: 3, Message: "cache error"})
	store.logs = []LogEntry{
		{ID: "cache-1", Timestamp: "2026-12-14T10:00:00.000Z", Hostname: "web-01", Facility: 1, Severity: 3, Message: "cache error"},
		{ID: "ch-2", Timestamp: "2026-12-14T09:00:00.000Z", Hostname: "router1", Facility: 4, Severity: 6, Message: "link up"},
	}

	// source=all deduplicates cache-1 and ch-2
	req := httptest.NewRequest(http.MethodGet, "/api/logs?source=all", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs = %d", rec.Code)
	}
	var listResp struct {
		Success bool       `json:"success"`
		Count   int        `json:"count"`
		Data    []LogEntry `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if !listResp.Success || listResp.Count != 2 {
		t.Fatalf("unexpected /api/logs response: %+v", listResp)
	}

	// source=cache with severity filter
	req = httptest.NewRequest(http.MethodGet, "/api/logs?source=cache&severity=3", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 || listResp.Data[0].ID != "cache-1" {
		t.Fatalf("unexpected cache filter response: %+v", listResp)
	}

	// /api/logs/live
	req = httptest.NewRequest(http.MethodGet, "/api/logs/live?search=cache", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs/live = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 {
		t.Fatalf("expected 1 live log, got %d", listResp.Count)
	}

	// /api/logs/{id} found & not found
	req = httptest.NewRequest(http.MethodGet, "/api/logs/cache-1", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs/cache-1 = %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/logs/missing", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /api/logs/missing = %d, want 404", rec.Code)
	}
}

func TestAPI_StatsHostsInfoAndDeletes(t *testing.T) {
	rb, _, store, h := newTestServer(t)
	rb.Add(LogEntry{ID: "1", Hostname: "web-01", Severity: 3, Facility: 1, Message: "hi"})

	// /api/stats
	req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/stats = %d", rec.Code)
	}
	var statsResp struct {
		Success bool `json:"success"`
		Data    struct {
			Cache      CacheStats      `json:"cache"`
			ClickHouse ClickHouseStats `json:"clickhouse"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statsResp); err != nil {
		t.Fatal(err)
	}
	if statsResp.Data.Cache.Count != 1 || statsResp.Data.ClickHouse.Total != 5 {
		t.Fatalf("unexpected stats: %+v", statsResp)
	}

	// /api/hosts
	req = httptest.NewRequest(http.MethodGet, "/api/hosts", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "router1") {
		t.Fatalf("GET /api/hosts = %d body=%s", rec.Code, rec.Body.String())
	}

	// /api/hosts when ClickHouse has no hosts should still include cached hostnames
	store.hosts = nil
	req = httptest.NewRequest(http.MethodGet, "/api/hosts", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "web-01") {
		t.Fatalf("expected /api/hosts to include cached web-01 when ClickHouse empty, got %d body=%s", rec.Code, rec.Body.String())
	}

	// /api/info
	req = httptest.NewRequest(http.MethodGet, "/api/info", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Logixy Syslog Server") {
		t.Fatalf("GET /api/info = %d body=%s", rec.Code, rec.Body.String())
	}

	// DELETE /api/cache
	req = httptest.NewRequest(http.MethodDelete, "/api/cache", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(rb.GetAll()) != 0 {
		t.Fatalf("DELETE /api/cache failed: code=%d len=%d", rec.Code, len(rb.GetAll()))
	}

	// DELETE /api/logs
	rb.Add(LogEntry{ID: "2", Hostname: "web-01"})
	req = httptest.NewRequest(http.MethodDelete, "/api/logs", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(rb.GetAll()) != 0 {
		t.Fatalf("DELETE /api/logs failed: code=%d len=%d", rec.Code, len(rb.GetAll()))
	}

	// DELETE /api/cleanup?days=14
	req = httptest.NewRequest(http.MethodDelete, "/api/cleanup?days=14", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(store.cleanupCalls) != 1 || store.cleanupCalls[0] != 14 {
		t.Fatalf("DELETE /api/cleanup failed: code=%d calls=%v", rec.Code, store.cleanupCalls)
	}
}

func TestAPI_SSEStream(t *testing.T) {
	_, hub, _, h := newTestServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/logs/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}

	reader := bufio.NewReader(resp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line1, `"type":"connected"`) || !strings.Contains(line1, `"clientId"`) {
		t.Fatalf("unexpected initial SSE line: %q", line1)
	}

	// Broadcast a live log entry and check we receive it + heartbeat
	hub.Broadcast(LogEntry{ID: "sse-1", Hostname: "edge1", Message: "live event"})

	gotLog := false
	gotHeartbeat := false
	for !(gotLog && gotHeartbeat) {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("read error before receiving log(%v) and heartbeat(%v): %v", gotLog, gotHeartbeat, err)
		}
		if strings.Contains(line, `"id":"sse-1"`) {
			gotLog = true
		}
		if strings.HasPrefix(line, ": heartbeat") {
			gotHeartbeat = true
		}
	}
	if !gotLog || !gotHeartbeat {
		t.Fatalf("missing SSE events: gotLog=%v gotHeartbeat=%v", gotLog, gotHeartbeat)
	}
}

func TestClickHouseClient_HTTP(t *testing.T) {
	var mu sync.Mutex
	var queries []string

	chSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Ok.\n"))
			return
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		q := r.URL.Query().Get("query")
		if q == "" {
			q = string(bodyBytes)
		}
		mu.Lock()
		queries = append(queries, q)
		mu.Unlock()

		switch {
		case strings.Contains(q, "CREATE TABLE"):
			w.WriteHeader(http.StatusOK)
		case strings.Contains(q, "INSERT INTO"):
			w.WriteHeader(http.StatusOK)
		case strings.Contains(q, "SELECT DISTINCT hostname"):
			_, _ = w.Write([]byte(`{"data":[{"hostname":"router1"}]}`))
		case strings.Contains(q, "SELECT count()"):
			_, _ = w.Write([]byte(`{"data":[{"total":"3"}]}`))
		case strings.Contains(q, "GROUP BY severity"):
			_, _ = w.Write([]byte(`{"data":[{"severity":6,"count":"3"}]}`))
		case strings.Contains(q, "GROUP BY hostname"):
			_, _ = w.Write([]byte(`{"data":[{"hostname":"router1","count":"3"}]}`))
		case strings.Contains(q, "SELECT * FROM"):
			_, _ = w.Write([]byte("{\"id\":\"ch1\",\"timestamp\":\"2026-12-14T10:00:00.000Z\",\"hostname\":\"router1\",\"facility\":1,\"severity\":6,\"priority\":14,\"message\":\"ok\",\"sourceIP\":\"1.2.3.4\",\"sourcePort\":514,\"receivedAt\":\"2026-12-14T10:00:00.000Z\"}\n"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer chSrv.Close()

	client := NewClickHouseClient(Config{
		ClickHouseURL:      chSrv.URL,
		ClickHouseUser:     "default",
		ClickHouseDatabase: "default",
		ClickHouseTable:    "syslog_logs",
		RetentionDays:      90,
	})
	if err := client.Init(context.Background()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer client.Close()

	client.InsertAsync(LogEntry{
		ID:         "id-1",
		Timestamp:  "2026-12-14T10:00:00.000Z",
		Hostname:   "router1",
		Message:    "hello",
		ReceivedAt: "2026-12-14T10:00:00.000Z",
	})
	// Wait briefly for async flush
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(queries)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	logs, err := client.QueryLogs(LogFilter{Hostname: "router1", Limit: 10})
	if err != nil || len(logs) != 1 || logs[0].ID != "ch1" {
		t.Fatalf("QueryLogs = %+v, err=%v", logs, err)
	}
	hosts, err := client.GetHostnames()
	if err != nil || len(hosts) != 1 || hosts[0] != "router1" {
		t.Fatalf("GetHostnames = %v, err=%v", hosts, err)
	}
	stats, err := client.GetStats("")
	if err != nil || stats.Total != 3 || stats.BySeverity["6"] != 3 {
		t.Fatalf("GetStats = %+v, err=%v", stats, err)
	}
}

func TestAPI_LogsValidationDefaultLimitAndErrorPropagation(t *testing.T) {
	_, _, store, h := newTestServer(t)

	// 1. Omitted limit must default > 0 (1000) so ClickHouse queries are bounded
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/logs?source=clickhouse", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/logs?source=clickhouse = %d", rec.Code)
	}
	store.mu.Lock()
	gotLimit := store.lastFilter.Limit
	store.mu.Unlock()
	if gotLimit <= 0 {
		t.Fatalf("expected positive default filter.Limit for /api/logs, got %d", gotLimit)
	}

	// 2. Malformed startTime must return 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/logs?startTime=not-a-timestamp", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed startTime, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. ClickHouse query error with source=clickhouse must propagate 502
	store.mu.Lock()
	store.queryErr = io.ErrUnexpectedEOF
	store.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/logs?source=clickhouse", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on ClickHouse query failure, got %d %s", rec.Code, rec.Body.String())
	}
	store.mu.Lock()
	store.queryErr = nil
	store.mu.Unlock()

	// 4. ClickHouse cleanup error must propagate 502
	store.mu.Lock()
	store.cleanupErr = io.ErrUnexpectedEOF
	store.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/cleanup?days=14", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on ClickHouse cleanup failure, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestClickHouseClient_InsertAsyncCloseNoPanic(t *testing.T) {
	chSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			_, _ = w.Write([]byte("Ok.\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer chSrv.Close()

	client := NewClickHouseClient(Config{
		ClickHouseURL:   chSrv.URL,
		ClickHouseTable: "syslog_logs",
	})
	if err := client.Init(context.Background()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				client.InsertAsync(LogEntry{ID: "x", Hostname: "h", Message: "m"})
			}
		}()
	}
	time.Sleep(2 * time.Millisecond)
	client.Close()
	wg.Wait()
}
