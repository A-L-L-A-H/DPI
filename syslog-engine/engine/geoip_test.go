package engine

import (
	"path/filepath"
	"testing"
	"time"
)

func TestGeoIPResolverRealMMDBAndPrivateHome(t *testing.T) {
	mmdbDir := filepath.Join("..", "..", "_archive", "syslog-js", "src", "database")
	r := NewGeoIPResolver(GeoIPConfig{
		Dir:         mmdbDir,
		HomeCountry: "ID",
		HomeName:    "Indonesia",
		HomeCity:    "Jakarta (Local)",
		HomeLat:     -6.2088,
		HomeLon:     106.8456,
	})
	defer func() { _ = r.Close() }()

	st := r.Status()
	if loaded, _ := st["loaded"].(bool); !loaded {
		t.Fatalf("expected GeoIP MMDB to load from %s, status=%+v", mmdbDir, st)
	}

	// Private RFC1918 IP maps to Home node
	priv := r.Lookup("192.168.10.45")
	if !priv.IsPrivate || priv.CountryCode != "ID" || priv.Lat == 0 {
		t.Fatalf("expected private IP -> ID home node, got %+v", priv)
	}

	// Well-known public IP (8.8.8.8 -> US, Google ASN)
	pub := r.Lookup("8.8.8.8")
	if pub.IsPrivate || pub.CountryCode != "US" || pub.ASN == 0 {
		t.Fatalf("expected 8.8.8.8 -> US with non-zero ASN, got %+v", pub)
	}
	if pub.Lat == 0 && pub.Lon == 0 {
		t.Fatalf("expected non-zero coordinates for 8.8.8.8, got %+v", pub)
	}
}

func TestBuildGeoMapAggregatesCorridorsAndFiltersCountry(t *testing.T) {
	mmdbDir := filepath.Join("..", "..", "_archive", "syslog-js", "src", "database")
	r := NewGeoIPResolver(GeoIPConfig{
		Dir:         mmdbDir,
		HomeCountry: "ID",
		HomeName:    "Indonesia",
		HomeCity:    "Jakarta (Local)",
		HomeLat:     -6.2088,
		HomeLon:     106.8456,
	})
	defer func() { _ = r.Close() }()

	now := time.Now().UTC()
	inputs := []GeoFlowInput{
		{Engine: "netflow", SrcIP: "8.8.8.8", DstIP: "10.0.0.10", Count: 1, Packets: 5000, Bytes: 3200000, Threat: true, Category: "SYN Flood", Protocol: "TCP:443", Time: now},
		{Engine: "netflow", SrcIP: "8.8.8.8", DstIP: "10.0.0.10", Count: 1, Packets: 2000, Bytes: 1000000, Threat: true, Category: "SYN Flood", Protocol: "TCP:443", Time: now},
		{Engine: "syslog", SrcIP: "1.1.1.1", DstIP: "192.168.1.1", Count: 1, Threat: false, Category: "DNS", Protocol: "DNS", Time: now},
	}

	res := BuildGeoMap(r, inputs, "", false, 50)
	if res.Summary.TotalArcs != 2 {
		t.Fatalf("expected 2 merged arcs, got %d (%+v)", res.Summary.TotalArcs, res.Arcs)
	}
	if res.Arcs[0].Packets != 7000 || !res.Arcs[0].Threat {
		t.Fatalf("expected threat arc merged to 7000 packets first, got %+v", res.Arcs[0])
	}
	if len(res.TopCorridors) == 0 || res.TopCorridors[0].Key != "US -> ID" {
		t.Fatalf("expected US -> ID corridor first, got %+v", res.TopCorridors)
	}

	// Filter threatOnly=true
	onlyThreats := BuildGeoMap(r, inputs, "US", true, 50)
	if onlyThreats.Summary.TotalArcs != 1 || onlyThreats.Summary.ThreatArcs != 1 {
		t.Fatalf("expected 1 US threat arc, got %+v", onlyThreats.Summary)
	}
}
