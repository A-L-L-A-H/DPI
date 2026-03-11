package types

// FlowRecord represents a single flow record
type FlowRecord struct {
	SrcIP      uint32
	DstIP      uint32
	SrcPort    uint16
	DstPort    uint16
	FlowVersion uint16
	ExporterDomainID uint32
	ExporterVendor   string
	Protocol   uint8
	Packets    uint32
	Bytes      uint32
	Timestamp  int64
	TCPFlags   uint8 // Added TCP Flags
}

// TrafficStats represents aggregated traffic statistics for an IP
type TrafficStats struct {
	SrcIP    uint32
	PPS      uint64 // Total Packets (Accumulated)
	BPS      uint64 // Total Bytes (Accumulated)
	Flows    uint64
	FlowVersion uint16
	ExporterDomainID uint32
	ExporterVendor   string
	LastSeen int64 // Unix timestamp of last update
	
	// Extended metrics for DDoS detection
	UDPPackets  uint64
	TCPPackets  uint64
	ICMPPackets uint64
	SYNPackets  uint64
	RSTPackets  uint64 // TCP RST flood
	ACKPackets  uint64 // TCP ACK flood
	FINPackets  uint64 // TCP FIN flood
	DNSPackets  uint64
	NTPPackets  uint64
	SSDPPackets uint64   // SSDP amplification (UDP 1900)
	SNMPPackets uint64   // SNMP amplification (UDP 161/162)
	MemcachedPkts uint64 // Memcached amplification (UDP/TCP 11211)
	ChargenPkts uint64   // Chargen amplification (UDP 19)
	HTTPPackets uint64   // HTTP/HTTPS flood (TCP 80/443)
	SmallPackets uint64  // Packets < 64 bytes (common in SYN/ACK floods)
}

// AttackEvent represents a detected attack
type AttackEvent struct {
	IP         uint32                 `json:"-"` // Internal use
	SourceIP   string                 `json:"source_ip"`
	TargetIP   string                 `json:"target_ip,omitempty"` // Destination IP if applicable
	AttackType string                 `json:"attack_type"`
	PPS        uint64                 `json:"pps"` // Current PPS when attack detected
	BPS        uint64                 `json:"bps"` // Current BPS when attack detected
	Timestamp  int64                  `json:"timestamp"`
	Details    map[string]interface{} `json:"details"` // Extra details about the attack
}
