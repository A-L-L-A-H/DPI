package models

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// BGP Community Constants
const (
	CommunityBlackhole uint32 = (65535 << 16) | 666
	CommunityStatic    uint32 = (65535 << 16) | 100
	CommunityDynamic   uint32 = (65535 << 16) | 200
)

// Network Constants
const (
	BlackholeNextHop = "192.0.2.1"
	LocalNextHop     = "0.0.0.0"
)

// Default Values
const (
	DefaultHTTPPort          = 8082
	DefaultBGPPort           = 179
	DefaultDynamicDuration   = 5 // minutes
	DefaultMinThreatScore    = 40
	DefaultManualMinDuration = 3600 // minutes
	DefaultDataDir           = "./data"
)

// Safety & Operational Constants
const (
	SafetyValveMinRoutes = 100
	SafetyValveMaxDrop   = 10
	MaxActivityLogs      = 50
	MaxRetryAttempts     = 5
	SyncInterval         = 30 * time.Second
	RetryBaseDelay       = 500 * time.Millisecond
	PeerAddDelay         = 100 * time.Millisecond
)

// ActivityLog represents an activity entry
type ActivityLog struct {
	Timestamp time.Time `json:"timestamp"`
	Message   string    `json:"message"`
	Type      string    `json:"type"`
}

// SyslogStats tracks syslog synchronization status
type SyslogStats struct {
	Count      int       `json:"count"`
	LastSync   time.Time `json:"last_sync"`
	LastStatus string    `json:"last_status"`
	ErrorMsg   string    `json:"error_msg"`
}

// PeerStats holds BGP peer session statistics
type PeerStats struct {
	SessionState string `json:"session_state"`
	Uptime       string `json:"uptime"`
	Downtime     string `json:"downtime"`
	RouterID     string `json:"router_id"`
	Advertised   uint32 `json:"advertised"`
	Received     uint32 `json:"received"`
}

// PeerResponse is the API response for peer information
type PeerResponse struct {
	ASN           uint32    `json:"asn"`
	Address       string    `json:"address"`
	TenantName    string    `json:"tenant_name"`
	SessionState  string    `json:"session_state"`
	Connected     bool      `json:"connected"`
	Stats         PeerStats `json:"stats"`
	RouteTypes    []string  `json:"route_types"`
	Subscriptions []string  `json:"subscriptions"`
}

// PeerUpdateRequest is the API request for updating a peer
type PeerUpdateRequest struct {
	OldAddress    string   `json:"old_address"`
	ASN           uint32   `json:"asn"`
	Address       string   `json:"address"`
	TenantName    string   `json:"tenant_name"`
	RouteTypes    []string `json:"route_types"`
	Subscriptions []string `json:"subscriptions"`
}

// RouteInfo represents a single route entry in the API
type RouteInfo struct {
	Prefix    string     `json:"prefix"`
	Source    string     `json:"source"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// AlertPayload represents the JSON payload from syslog webhook
type AlertPayload struct {
	Event       string      `json:"event"`
	SrcIP       string      `json:"srcIP"`
	DstIP       string      `json:"dstIP"`
	ThreatScore int         `json:"threatScore"`
	Threats     interface{} `json:"threats"`
}

// NetflowAttackEvent represents the payload from the netflow engine API
type NetflowAttackEvent struct {
	SourceIP   string `json:"source_ip"`
	TargetIP   string `json:"target_ip"` // Destination IP when volumetric flood is detected
	AttackType string `json:"attack_type"`
	PPS        uint64 `json:"pps"`
	BPS        uint64 `json:"bps"`
	Timestamp  int64  `json:"timestamp"`
	Details    struct {
		Score           int      `json:"score"`
		MatchedPatterns []string `json:"matched_patterns"`
	} `json:"details"`
}

// NormalizeCIDR ensures input is a valid CIDR notation.
// If input is a plain IP, appends /32.
func NormalizeCIDR(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("empty input")
	}

	if strings.Contains(input, "/") {
		_, _, err := net.ParseCIDR(input)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %s: %v", input, err)
		}
		return input, nil
	}

	if ip := net.ParseIP(input); ip != nil {
		return input + "/32", nil
	}
	return "", fmt.Errorf("invalid IP or CIDR: %s", input)
}

// NormalizeRouteTypes validates and deduplicates route types
func NormalizeRouteTypes(routeTypes []string) []string {
	result := make([]string, 0, 3)
	seen := map[string]bool{}
	for _, t := range routeTypes {
		normalized := strings.ToLower(strings.TrimSpace(t))
		if normalized != "static" && normalized != "dynamic" && normalized != "all" {
			continue
		}
		if normalized == "all" {
			return []string{"all"}
		}
		if !seen[normalized] {
			seen[normalized] = true
			result = append(result, normalized)
		}
	}
	return result
}

// ParseCommunity converts a community string like "65001:100" to uint32
func ParseCommunity(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty community")
	}
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid community format: %s", s)
	}
	high, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid community high value: %s", parts[0])
	}
	low, err := strconv.ParseUint(parts[1], 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid community low value: %s", parts[1])
	}
	return uint32(high<<16) | uint32(low), nil
}
