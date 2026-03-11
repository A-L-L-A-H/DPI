package api

import (
	"net"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"strings"
	"time"
)

func parseIPParam(value string) (net.IP, error) {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return nil, utils.ErrInvalidIPFormat
	}
	_, err := utils.IsValidPublicIPv4(value)
	if err != nil {
		return nil, err
	}
	return ip, nil
}

func classifyIP(ip net.IP) string {
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsPrivate() {
		return "private"
	}
	if ip.IsMulticast() {
		return "multicast"
	}
	if ip.IsUnspecified() {
		return "unspecified"
	}
	return "public"
}

func buildActivityPattern(stat types.TrafficStats) map[string]interface{} {
	total := stat.UDPPackets + stat.TCPPackets + stat.ICMPPackets
	udpRatio := 0.0
	tcpRatio := 0.0
	icmpRatio := 0.0
	if total > 0 {
		udpRatio = float64(stat.UDPPackets) / float64(total)
		tcpRatio = float64(stat.TCPPackets) / float64(total)
		icmpRatio = float64(stat.ICMPPackets) / float64(total)
	}
	return map[string]interface{}{
		"dominant_protocol": dominantProtocol(stat),
		"udp_ratio":         udpRatio,
		"tcp_ratio":         tcpRatio,
		"icmp_ratio":        icmpRatio,
		"syn_packets":       stat.SYNPackets,
		"dns_packets":       stat.DNSPackets,
		"ntp_packets":       stat.NTPPackets,
	}
}

func dominantProtocol(stat types.TrafficStats) string {
	if stat.UDPPackets >= stat.TCPPackets && stat.UDPPackets >= stat.ICMPPackets {
		return "udp"
	}
	if stat.TCPPackets >= stat.UDPPackets && stat.TCPPackets >= stat.ICMPPackets {
		return "tcp"
	}
	return "icmp"
}

func buildStatsPayload(ip net.IP, stat types.TrafficStats, attackCount int) map[string]interface{} {
	ipType := classifyIP(ip)
	location := map[string]interface{}{
		"country": "unknown",
		"city":    "unknown",
		"region":  "unknown",
	}
	network := map[string]interface{}{
		"isp": "unknown",
		"asn": "unknown",
	}
	return map[string]interface{}{
		"ip":                 ip.String(),
		"ip_type":            ipType,
		"request_count":      stat.Flows,
		"packet_count":       stat.PPS,
		"byte_count":         stat.BPS,
		"attack_count":       attackCount,
		"flow_version":       stat.FlowVersion,
		"exporter_vendor":    stat.ExporterVendor,
		"exporter_domain_id": stat.ExporterDomainID,
		"last_seen_unix":     stat.LastSeen,
		"last_seen":          time.Unix(stat.LastSeen, 0).UTC().Format(time.RFC3339),
		"location":           location,
		"network":            network,
		"activity_pattern":   buildActivityPattern(stat),
	}
}

func ipv4ToUint32(ip net.IP) (uint32, bool) {
	val, err := utils.IsValidPublicIPv4(ip.String())
	if err != nil {
		return 0, false
	}
	return val, true
}
