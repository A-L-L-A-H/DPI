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
	DNSPackets  uint64
	NTPPackets  uint64
}

// AttackEvent represents a detected attack
type AttackEvent struct {
	IP         uint32
	AttackType string
	PPS        uint64 // Current PPS when attack detected
	BPS        uint64 // Current BPS when attack detected
	Timestamp  int64
	Details    map[string]interface{} // Extra details about the attack
}
