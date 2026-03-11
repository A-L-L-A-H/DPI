package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"netflow-engine/analyzer"
	"netflow-engine/detector"
	"netflow-engine/internal/types"
	"netflow-engine/mitigation"
	"netflow-engine/parser"
	"testing"
	"time"
	"encoding/binary"
)

func TestEndToEndPipeline(t *testing.T) {
	// 1. Setup components
	a := analyzer.NewAnalyzer()
	m := mitigation.NewManager(1 * time.Minute)
	defer m.Stop()
	d := detector.NewDetectionEngine(a, nil, m, nil)
	s := newServerWithRateLimit(a, d, m, 1000, time.Minute)

	// 2. Simulate raw NetFlow v5 packet ingestion
	// Header: version 5, count 1, sys_uptime, unix_secs, ...
	packet := make([]byte, 24+48) // v5 header (24) + 1 record (48)
	binary.BigEndian.PutUint16(packet[0:2], 5)
	binary.BigEndian.PutUint16(packet[2:4], 1)
	binary.BigEndian.PutUint32(packet[8:12], 1700000000)

	// Record: src 1.2.3.4 (0x01020304), dst 5.6.7.8 (0x05060708), pkts 10, bytes 1000, proto 6 (TCP), ports 80->12345
	record := packet[24:]
	binary.BigEndian.PutUint32(record[0:4], 0x01020304)
	binary.BigEndian.PutUint32(record[4:8], 0x05060708)
	binary.BigEndian.PutUint32(record[16:20], 10)
	binary.BigEndian.PutUint32(record[20:24], 1000)
	binary.BigEndian.PutUint16(record[32:34], 80)
	binary.BigEndian.PutUint16(record[34:36], 12345)
	record[38] = 6 // TCP

	// Pipeline Step A: Parser
	flows, err := parser.ParsePacket(packet)
	if err != nil {
		t.Fatalf("Parser failed: %v", err)
	}

	// Pipeline Step B: Analyzer
	for _, flow := range flows {
		a.ProcessFlow(flow)
	}

	// 3. Verify via API
	// Route: GET /stats
	req := httptest.NewRequest(http.MethodGet, "/stats", nil)
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("API /stats failed with status %d", rec.Code)
	}

	var statsBody struct {
		Stats []types.TrafficStats `json:"stats"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statsBody); err != nil {
		t.Fatalf("Failed to decode /stats response: %v", err)
	}

	found := false
	for _, st := range statsBody.Stats {
		if st.SrcIP == 0x01020304 {
			found = true
			if st.PPS != 10 {
				t.Errorf("Expected 10 packets for 1.2.3.4, got %d", st.PPS)
			}
			if st.BPS != 1000 {
				t.Errorf("Expected 1000 bytes for 1.2.3.4, got %d", st.BPS)
			}
		}
	}
	if !found {
		t.Errorf("Stats for 1.2.3.4 not found in API response")
	}

	// Route: GET /top/ports
	req = httptest.NewRequest(http.MethodGet, "/top/ports", nil)
	rec = httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)

	var portsBody []map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &portsBody); err != nil {
		t.Fatalf("Failed to decode /top/ports response: %v", err)
	}

	portFound := false
	for _, p := range portsBody {
		if port, ok := p["port"].(float64); ok && uint16(port) == 12345 {
			portFound = true
			if count, ok := p["count"].(float64); ok && uint64(count) != 10 {
				t.Errorf("Expected port 12345 count 10, got %v", count)
			}
		}
	}
	if !portFound {
		t.Errorf("Port 12345 (dst port) not found in top ports")
	}
}
