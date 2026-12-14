package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"syslog-engine/engine"
)

func (s *Server) handleGeoIP(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PathValue("ip"))
	if ip == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ip required"})
		return
	}
	writeJSON(w, http.StatusOK, s.geo.Lookup(ip))
}

func (s *Server) handleGeoMap(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	window := q.Get("window")
	if window == "" {
		window = "1h"
	}
	source := strings.ToLower(strings.TrimSpace(q.Get("source")))
	if source == "" {
		source = "all"
	}
	country := q.Get("country")
	threatOnly := q.Get("threatOnly") == "true" || q.Get("threatOnly") == "1"
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 300 {
		limit = 120
	}

	inputs := make([]engine.GeoFlowInput, 0, 256)

	// 1. Syslog DPI events (ClientIP -> SenderIP / Home)
	if source == "all" || source == "syslog" {
		analytics := s.state.BuildAnalytics(engine.AnalyticsQuery{
			Window:     window,
			ThreatOnly: threatOnly,
			Limit:      200,
		})
		for _, ev := range analytics.RecentEvents {
			if ev.ClientIP == "" {
				continue
			}
			cat := ev.Category
			if cat == "" {
				cat = "DNS Query"
			}
			inputs = append(inputs, engine.GeoFlowInput{
				Engine:   "syslog",
				SrcIP:    ev.ClientIP,
				DstIP:    ev.SenderIP,
				Count:    1,
				Threat:   ev.Threat,
				Category: cat,
				Protocol: "DNS",
				Time:     ev.Time,
			})
		}
	}

	// 2. NetFlow live flows + attacks (SrcIP -> DstIP)
	if source == "all" || source == "netflow" {
		inputs = append(inputs, s.fetchNetflowGeoInputs(r.Context())...)
	}

	res := engine.BuildGeoMap(s.geo, inputs, country, threatOnly, limit)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) fetchNetflowGeoInputs(ctx context.Context) []engine.GeoFlowInput {
	base := strings.TrimRight(strings.TrimSpace(s.cfg.NetflowAPIURL), "/")
	if base == "" || strings.HasSuffix(base, ":0") {
		return nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()

	out := make([]engine.GeoFlowInput, 0, 128)
	attackPairs := make(map[string]string)

	// Attacks first so matching flows are also tagged with attack type
	if req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/attacks", nil); err == nil {
		if resp, err := s.client.Do(req); err == nil {
			if resp.StatusCode == http.StatusOK {
				var attacks []struct {
					SourceIP   string `json:"source_ip"`
					TargetIP   string `json:"target_ip"`
					AttackType string `json:"attack_type"`
					PPS        uint64 `json:"pps"`
					BPS        uint64 `json:"bps"`
					Timestamp  int64  `json:"timestamp"`
				}
				if json.NewDecoder(resp.Body).Decode(&attacks) == nil {
					for _, a := range attacks {
						if a.SourceIP == "" {
							continue
						}
						dst := a.TargetIP
						key := a.SourceIP + "->" + dst
						attackPairs[key] = a.AttackType
						ts := time.Now().UTC()
						if a.Timestamp > 0 {
							ts = time.Unix(a.Timestamp, 0).UTC()
						}
						out = append(out, engine.GeoFlowInput{
							Engine:   "netflow",
							SrcIP:    a.SourceIP,
							DstIP:    dst,
							Count:    1,
							Packets:  a.PPS,
							Bytes:    a.BPS,
							Threat:   true,
							Category: a.AttackType,
							Protocol: "DDoS",
							Time:     ts,
						})
					}
				}
			}
			_ = resp.Body.Close()
		}
	}

	if req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/flows?limit=250", nil); err == nil {
		if resp, err := s.client.Do(req); err == nil {
			if resp.StatusCode == http.StatusOK {
				var payload struct {
					Flows []struct {
						SrcIP     uint32 `json:"SrcIP"`
						DstIP     uint32 `json:"DstIP"`
						DstPort   uint16 `json:"DstPort"`
						Protocol  uint8  `json:"Protocol"`
						Packets   uint32 `json:"Packets"`
						Bytes     uint32 `json:"Bytes"`
						Timestamp int64  `json:"Timestamp"`
					} `json:"flows"`
				}
				if json.NewDecoder(resp.Body).Decode(&payload) == nil {
					for _, f := range payload.Flows {
						srcIP := uint32ToIPv4(f.SrcIP)
						dstIP := uint32ToIPv4(f.DstIP)
						if srcIP == "" && dstIP == "" {
							continue
						}
						cat := protoLabel(f.Protocol, f.DstPort)
						threat := false
						if atk, ok := attackPairs[srcIP+"->"+dstIP]; ok {
							threat = true
							cat = atk
						}
						if !threat {
							if blCat, hit := s.state.Blocklists.MatchIP(srcIP); hit {
								threat = true
								cat = blCat
							} else if blCat, hit := s.state.Blocklists.MatchIP(dstIP); hit {
								threat = true
								cat = blCat
							}
						}
						ts := time.Now().UTC()
						if f.Timestamp > 0 {
							ts = time.Unix(f.Timestamp, 0).UTC()
						}
						out = append(out, engine.GeoFlowInput{
							Engine:   "netflow",
							SrcIP:    srcIP,
							DstIP:    dstIP,
							Count:    1,
							Packets:  uint64(f.Packets),
							Bytes:    uint64(f.Bytes),
							Threat:   threat,
							Category: cat,
							Protocol: protoLabel(f.Protocol, f.DstPort),
							Time:     ts,
						})
					}
				}
			}
			_ = resp.Body.Close()
		}
	}

	return out
}

func uint32ToIPv4(n uint32) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", (n>>24)&255, (n>>16)&255, (n>>8)&255, n&255)
}

func protoLabel(proto uint8, dstPort uint16) string {
	name := strconv.Itoa(int(proto))
	switch proto {
	case 1:
		return "ICMP"
	case 6:
		name = "TCP"
	case 17:
		name = "UDP"
	}
	if dstPort > 0 {
		return fmt.Sprintf("%s:%d", name, dstPort)
	}
	return name
}
