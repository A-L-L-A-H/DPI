package types

// FlowRecord represents a single flow record
type FlowRecord struct {
	SrcIP      uint32
	DstIP      uint32
	SrcPort    uint16
	DstPort    uint16
	Protocol   uint8
	Packets    uint32
	Bytes      uint32
	Timestamp  int64
}

// TrafficStats represents aggregated traffic statistics for an IP
type TrafficStats struct {
	SrcIP    uint32
	PPS      uint64 // Total Packets (Accumulated)
	BPS      uint64 // Total Bytes (Accumulated)
	Flows    uint64
	LastSeen int64  // Unix timestamp of last update
}

// AttackEvent represents a detected attack
type AttackEvent struct {
	IP         uint32
	AttackType string
	PPS        uint64
	Timestamp  int64
}
