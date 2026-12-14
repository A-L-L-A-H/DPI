package engine

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

type GeoIPConfig struct {
	Dir         string
	HomeCountry string
	HomeName    string
	HomeCity    string
	HomeLat     float64
	HomeLon     float64
}

type GeoPoint struct {
	IP          string  `json:"ip"`
	CountryCode string  `json:"countryCode"`
	CountryName string  `json:"countryName"`
	City        string  `json:"city,omitempty"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	ASN         uint    `json:"asn,omitempty"`
	Org         string  `json:"org,omitempty"`
	IsPrivate   bool    `json:"isPrivate,omitempty"`
}

type GeoFlowInput struct {
	Engine   string
	SrcIP    string
	DstIP    string
	Count    int64
	Packets  uint64
	Bytes    uint64
	Threat   bool
	Category string
	Protocol string
	Time     time.Time
}

type GeoArc struct {
	ID       string   `json:"id"`
	Engine   string   `json:"engine"`
	SrcIP    string   `json:"srcIP"`
	DstIP    string   `json:"dstIP"`
	Src      GeoPoint `json:"src"`
	Dst      GeoPoint `json:"dst"`
	Count    int64    `json:"count"`
	Packets  uint64   `json:"packets"`
	Bytes    uint64   `json:"bytes"`
	Threat   bool     `json:"threat"`
	Category string   `json:"category"`
	Protocol string   `json:"protocol,omitempty"`
	LastSeen string   `json:"lastSeen"`
}

type GeoCountryAgg struct {
	Code    string  `json:"code"`
	Name    string  `json:"name"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	Count   int64   `json:"count"`
	Threats int64   `json:"threats"`
	Packets uint64  `json:"packets"`
	Bytes   uint64  `json:"bytes"`
}

type GeoCorridorAgg struct {
	Key     string `json:"key"`
	SrcCode string `json:"srcCode"`
	SrcName string `json:"srcName"`
	DstCode string `json:"dstCode"`
	DstName string `json:"dstName"`
	Count   int64  `json:"count"`
	Threats int64  `json:"threats"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type GeoMapSummary struct {
	TotalArcs    int    `json:"totalArcs"`
	ThreatArcs   int    `json:"threatArcs"`
	TotalEvents  int64  `json:"totalEvents"`
	TotalPackets uint64 `json:"totalPackets"`
	TotalBytes   uint64 `json:"totalBytes"`
	SrcCountries int    `json:"srcCountries"`
	DstCountries int    `json:"dstCountries"`
}

type GeoMapResponse struct {
	GeoIP              map[string]any   `json:"geoip"`
	Summary            GeoMapSummary    `json:"summary"`
	Arcs               []GeoArc         `json:"arcs"`
	TopSourceCountries []GeoCountryAgg  `json:"topSourceCountries"`
	TopDestCountries   []GeoCountryAgg  `json:"topDestCountries"`
	TopCorridors       []GeoCorridorAgg `json:"topCorridors"`
}

type mmdbCityRecord struct {
	Country struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"registered_country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  float64 `maxminddb:"latitude"`
		Longitude float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

type mmdbASNRecord struct {
	ASN uint   `maxminddb:"autonomous_system_number"`
	Org string `maxminddb:"autonomous_system_organization"`
}

type GeoIPResolver struct {
	dir       string
	home      GeoPoint
	cityDB    *maxminddb.Reader
	countryDB *maxminddb.Reader
	asnDB     *maxminddb.Reader

	mu    sync.RWMutex
	cache map[string]GeoPoint
}

func NewGeoIPResolver(cfg GeoIPConfig) *GeoIPResolver {
	home := GeoPoint{
		CountryCode: defaultStr(cfg.HomeCountry, "ID"),
		CountryName: defaultStr(cfg.HomeName, "Indonesia"),
		City:        defaultStr(cfg.HomeCity, "Jakarta (Local)"),
		Lat:         cfg.HomeLat,
		Lon:         cfg.HomeLon,
		IsPrivate:   true,
	}
	if home.Lat == 0 && home.Lon == 0 {
		home.Lat = -6.2088
		home.Lon = 106.8456
	}

	r := &GeoIPResolver{
		home:  home,
		cache: make(map[string]GeoPoint, 1024),
	}

	candidates := []string{}
	if strings.TrimSpace(cfg.Dir) != "" {
		candidates = append(candidates, cfg.Dir)
	}
	candidates = append(candidates,
		filepath.Join(".", "geoip"),
		filepath.Join(".", "database"),
		filepath.Join("..", "_archive", "syslog-js", "src", "database"),
	)

	for _, dir := range candidates {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		cityPath := filepath.Join(dir, "GeoLite2-City.mmdb")
		countryPath := filepath.Join(dir, "GeoLite2-Country.mmdb")
		asnPath := filepath.Join(dir, "GeoLite2-ASN.mmdb")

		if db, err := maxminddb.Open(cityPath); err == nil {
			r.cityDB = db
			r.dir = dir
		}
		if r.cityDB == nil {
			if db, err := maxminddb.Open(countryPath); err == nil {
				r.countryDB = db
				r.dir = dir
			}
		}
		if db, err := maxminddb.Open(asnPath); err == nil {
			r.asnDB = db
			if r.dir == "" {
				r.dir = dir
			}
		}
		if r.cityDB != nil || r.countryDB != nil {
			break
		}
	}

	return r
}

func (r *GeoIPResolver) Close() error {
	if r == nil {
		return nil
	}
	if r.cityDB != nil {
		_ = r.cityDB.Close()
	}
	if r.countryDB != nil {
		_ = r.countryDB.Close()
	}
	if r.asnDB != nil {
		_ = r.asnDB.Close()
	}
	return nil
}

func (r *GeoIPResolver) Status() map[string]any {
	if r == nil {
		return map[string]any{"loaded": false}
	}
	return map[string]any{
		"loaded":    r.cityDB != nil || r.countryDB != nil,
		"cityDb":    r.cityDB != nil,
		"countryDb": r.countryDB != nil,
		"asnDb":     r.asnDB != nil,
		"home":      r.home,
	}
}

func (r *GeoIPResolver) Lookup(rawIP string) GeoPoint {
	ipStr := strings.TrimSpace(rawIP)
	if ipStr == "" {
		p := r.home
		p.IP = "local"
		return p
	}

	r.mu.RLock()
	if cached, ok := r.cache[ipStr]; ok {
		r.mu.RUnlock()
		return cached
	}
	r.mu.RUnlock()

	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		p := r.home
		p.IP = ipStr
		return p
	}
	addr = addr.Unmap()

	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() {
		p := r.home
		p.IP = addr.String()
		p.IsPrivate = true
		r.cachePut(ipStr, p)
		return p
	}

	ip := net.IP(addr.AsSlice())
	p := GeoPoint{
		IP:          addr.String(),
		CountryCode: "ZZ",
		CountryName: "Unknown",
	}

	var rec mmdbCityRecord
	if r.cityDB != nil {
		_ = r.cityDB.Lookup(ip, &rec)
	} else if r.countryDB != nil {
		_ = r.countryDB.Lookup(ip, &rec)
	}

	code := rec.Country.ISOCode
	name := rec.Country.Names["en"]
	if code == "" {
		code = rec.RegisteredCountry.ISOCode
		name = rec.RegisteredCountry.Names["en"]
	}
	if code != "" {
		p.CountryCode = code
		p.CountryName = defaultStr(name, code)
	}
	p.City = rec.City.Names["en"]
	p.Lat = rec.Location.Latitude
	p.Lon = rec.Location.Longitude
	if p.Lat == 0 && p.Lon == 0 {
		if ll, ok := countryCentroids[p.CountryCode]; ok {
			p.Lat, p.Lon = ll[0], ll[1]
		}
	}

	if r.asnDB != nil {
		var asnRec mmdbASNRecord
		if r.asnDB.Lookup(ip, &asnRec) == nil {
			p.ASN = asnRec.ASN
			p.Org = asnRec.Org
		}
	}

	r.cachePut(ipStr, p)
	return p
}

func (r *GeoIPResolver) cachePut(ip string, p GeoPoint) {
	r.mu.Lock()
	if len(r.cache) >= 50000 {
		r.cache = make(map[string]GeoPoint, 1024)
	}
	r.cache[ip] = p
	r.mu.Unlock()
}

func BuildGeoMap(resolver *GeoIPResolver, inputs []GeoFlowInput, filterCountry string, threatOnly bool, limit int) GeoMapResponse {
	if limit <= 0 || limit > 300 {
		limit = 120
	}
	countryFilter := strings.ToUpper(strings.TrimSpace(filterCountry))

	type arcKey struct {
		engine   string
		srcIP    string
		dstIP    string
		category string
		threat   bool
	}
	arcMap := make(map[arcKey]*GeoArc, len(inputs))
	srcCountryMap := make(map[string]*GeoCountryAgg)
	dstCountryMap := make(map[string]*GeoCountryAgg)
	corridorMap := make(map[string]*GeoCorridorAgg)

	var totalEvents int64
	var totalPackets uint64
	var totalBytes uint64

	for _, in := range inputs {
		if threatOnly && !in.Threat {
			continue
		}
		src := resolver.Lookup(in.SrcIP)
		dst := resolver.Lookup(in.DstIP)
		if countryFilter != "" &&
			!strings.EqualFold(src.CountryCode, countryFilter) &&
			!strings.EqualFold(dst.CountryCode, countryFilter) {
			continue
		}

		cnt := in.Count
		if cnt <= 0 {
			cnt = 1
		}
		cat := defaultStr(in.Category, "Traffic")
		ts := in.Time
		if ts.IsZero() {
			ts = time.Now().UTC()
		}

		totalEvents += cnt
		totalPackets += in.Packets
		totalBytes += in.Bytes

		k := arcKey{engine: in.Engine, srcIP: src.IP, dstIP: dst.IP, category: cat, threat: in.Threat}
		a, ok := arcMap[k]
		if !ok {
			a = &GeoArc{
				ID:       fmt.Sprintf("%s|%s|%s|%s|%t", in.Engine, src.IP, dst.IP, cat, in.Threat),
				Engine:   in.Engine,
				SrcIP:    src.IP,
				DstIP:    dst.IP,
				Src:      src,
				Dst:      dst,
				Threat:   in.Threat,
				Category: cat,
				Protocol: in.Protocol,
				LastSeen: ts.UTC().Format(time.RFC3339),
			}
			arcMap[k] = a
		}
		a.Count += cnt
		a.Packets += in.Packets
		a.Bytes += in.Bytes
		if iso := ts.UTC().Format(time.RFC3339); iso > a.LastSeen {
			a.LastSeen = iso
		}

		addCountryAgg(srcCountryMap, src, cnt, in.Threat, in.Packets, in.Bytes)
		addCountryAgg(dstCountryMap, dst, cnt, in.Threat, in.Packets, in.Bytes)

		ck := src.CountryCode + " -> " + dst.CountryCode
		corr, ok := corridorMap[ck]
		if !ok {
			corr = &GeoCorridorAgg{
				Key:     ck,
				SrcCode: src.CountryCode,
				SrcName: src.CountryName,
				DstCode: dst.CountryCode,
				DstName: dst.CountryName,
			}
			corridorMap[ck] = corr
		}
		corr.Count += cnt
		if in.Threat {
			corr.Threats += cnt
		}
		corr.Packets += in.Packets
		corr.Bytes += in.Bytes
	}

	arcs := make([]GeoArc, 0, len(arcMap))
	threatArcs := 0
	for _, a := range arcMap {
		if a.Threat {
			threatArcs++
		}
		arcs = append(arcs, *a)
	}
	sort.Slice(arcs, func(i, j int) bool {
		if arcs[i].Threat != arcs[j].Threat {
			return arcs[i].Threat
		}
		si := arcs[i].Packets + uint64(arcs[i].Count)
		sj := arcs[j].Packets + uint64(arcs[j].Count)
		if si != sj {
			return si > sj
		}
		return arcs[i].Bytes > arcs[j].Bytes
	})
	if len(arcs) > limit {
		arcs = arcs[:limit]
	}

	topSrc := sortCountryAggs(srcCountryMap, 15)
	topDst := sortCountryAggs(dstCountryMap, 15)
	topCorr := make([]GeoCorridorAgg, 0, len(corridorMap))
	for _, c := range corridorMap {
		topCorr = append(topCorr, *c)
	}
	sort.Slice(topCorr, func(i, j int) bool {
		if topCorr[i].Threats != topCorr[j].Threats {
			return topCorr[i].Threats > topCorr[j].Threats
		}
		if topCorr[i].Packets != topCorr[j].Packets {
			return topCorr[i].Packets > topCorr[j].Packets
		}
		return topCorr[i].Count > topCorr[j].Count
	})
	if len(topCorr) > 15 {
		topCorr = topCorr[:15]
	}

	return GeoMapResponse{
		GeoIP: resolver.Status(),
		Summary: GeoMapSummary{
			TotalArcs:    len(arcs),
			ThreatArcs:   threatArcs,
			TotalEvents:  totalEvents,
			TotalPackets: totalPackets,
			TotalBytes:   totalBytes,
			SrcCountries: len(srcCountryMap),
			DstCountries: len(dstCountryMap),
		},
		Arcs:               arcs,
		TopSourceCountries: topSrc,
		TopDestCountries:   topDst,
		TopCorridors:       topCorr,
	}
}

func addCountryAgg(m map[string]*GeoCountryAgg, gp GeoPoint, cnt int64, threat bool, pkts, bytes uint64) {
	c, ok := m[gp.CountryCode]
	if !ok {
		c = &GeoCountryAgg{Code: gp.CountryCode, Name: gp.CountryName, Lat: gp.Lat, Lon: gp.Lon}
		m[gp.CountryCode] = c
	}
	c.Count += cnt
	if threat {
		c.Threats += cnt
	}
	c.Packets += pkts
	c.Bytes += bytes
}

func sortCountryAggs(m map[string]*GeoCountryAgg, limit int) []GeoCountryAgg {
	out := make([]GeoCountryAgg, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Threats != out[j].Threats {
			return out[i].Threats > out[j].Threats
		}
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// Fallback country centroids when only Country MMDB is loaded or City coordinates are absent.
var countryCentroids = map[string][2]float64{
	"ID": {-2.5, 118.0}, "SG": {1.35, 103.82}, "MY": {4.21, 101.98}, "TH": {15.87, 100.99},
	"VN": {14.06, 108.28}, "PH": {12.88, 121.77}, "JP": {36.2, 138.25}, "KR": {35.91, 127.77},
	"CN": {35.86, 104.2}, "HK": {22.32, 114.17}, "TW": {23.7, 121.0}, "IN": {20.59, 78.96},
	"AU": {-25.27, 133.78}, "NZ": {-40.9, 174.89}, "US": {39.8, -98.58}, "CA": {56.13, -106.35},
	"MX": {23.63, -102.55}, "BR": {-14.24, -51.93}, "AR": {-38.42, -63.62}, "CL": {-35.68, -71.54},
	"CO": {4.57, -74.3}, "GB": {55.38, -3.44}, "DE": {51.17, 10.45}, "FR": {46.23, 2.21},
	"NL": {52.13, 5.29}, "IT": {41.87, 12.57}, "ES": {40.46, -3.75}, "SE": {60.13, 18.64},
	"NO": {60.47, 8.47}, "FI": {61.92, 25.75}, "PL": {51.92, 19.15}, "UA": {48.38, 31.17},
	"RU": {61.52, 105.32}, "TR": {38.96, 35.24}, "CH": {46.82, 8.23}, "AT": {47.52, 14.55},
	"BE": {50.5, 4.47}, "CZ": {49.82, 15.47}, "RO": {45.94, 24.97}, "BG": {42.73, 25.49},
	"IE": {53.41, -8.24}, "PT": {39.4, -8.22}, "GR": {39.07, 21.82}, "AE": {23.42, 53.85},
	"SA": {23.89, 45.08}, "IL": {31.05, 34.85}, "IR": {32.43, 53.69}, "PK": {30.38, 69.35},
	"BD": {23.68, 90.36}, "ZA": {-30.56, 22.94}, "EG": {26.82, 30.8}, "NG": {9.08, 8.68},
	"KE": {-0.02, 37.91}, "MA": {31.79, -7.09}, "KP": {40.34, 127.51}, "BY": {53.71, 27.95},
	"KZ": {48.02, 66.92}, "LT": {55.17, 23.88}, "LV": {56.88, 24.6}, "EE": {58.6, 25.01},
}
