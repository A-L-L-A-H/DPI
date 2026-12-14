package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"

	"syslog-engine/config"
	"syslog-engine/engine"
)

func TestGeoMapAndGeoIPAPI(t *testing.T) {
	nfUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/flows":
			// 8.8.8.8 (134744072) -> 10.0.0.10 (167772170)
			_, _ = w.Write([]byte(`{"flows":[{"SrcIP":134744072,"DstIP":167772170,"SrcPort":51000,"DstPort":443,"Protocol":6,"Packets":4200,"Bytes":2100000,"Timestamp":1797219600}],"returned":1}`))
		case "/attacks":
			_, _ = w.Write([]byte(`[{"source_ip":"8.8.8.8","target_ip":"10.0.0.10","attack_type":"SYN Flood","pps":4200,"bps":2100000,"timestamp":1797219600}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nfUpstream.Close()

	dir := t.TempDir()
	bl := engine.NewBlocklistStore()
	bl.AddIP("Malware", "1.1.1.1")
	st := engine.NewState(dir, bl)
	t.Cleanup(func() { _ = st.Close() })

	st.IngestLine(`dnsmasq[1]: query[A] bad.example from 1.1.1.1`, "10.10.10.1")

	cfg := config.Config{
		BGPAPIURL:      "http://127.0.0.1:0",
		LogixyAPIURL:   "http://127.0.0.1:0",
		NetflowAPIURL:  nfUpstream.URL,
		GeoIPDir:       filepath.Join("..", "..", "_archive", "syslog-js", "src", "database"),
		GeoHomeCountry: "ID",
		GeoHomeName:    "Indonesia",
		GeoHomeCity:    "Jakarta (Local)",
		GeoHomeLat:     -6.2088,
		GeoHomeLon:     106.8456,
	}
	srv := NewServer(cfg, st, fstest.MapFS{"index.html": {Data: []byte("<html>DPI</html>")}})

	// Single IP GeoIP endpoint
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/geoip/8.8.8.8", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/geoip/8.8.8.8 failed: %d %s", rec.Code, rec.Body.String())
	}
	var gp engine.GeoPoint
	if err := json.Unmarshal(rec.Body.Bytes(), &gp); err != nil || gp.CountryCode != "US" {
		t.Fatalf("expected US GeoPoint for 8.8.8.8, got %+v (err=%v)", gp, err)
	}

	// Combined Syslog + NetFlow War Map endpoint
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/geomap?window=1h&source=all", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/geomap failed: %d %s", rec.Code, rec.Body.String())
	}
	var gm engine.GeoMapResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &gm); err != nil {
		t.Fatalf("invalid geomap json: %v", err)
	}
	if gm.Summary.TotalArcs < 2 || gm.Summary.ThreatArcs < 2 {
		t.Fatalf("expected >=2 arcs & >=2 threat arcs (netflow + syslog), got %+v", gm.Summary)
	}
}
