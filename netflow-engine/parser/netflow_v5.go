package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"sync"
)

// NetFlowV5HeaderSize is the size of the NetFlow v5 header in bytes
const NetFlowV5HeaderSize = 24

// NetFlowV5RecordSize is the size of a single NetFlow v5 record in bytes
const NetFlowV5RecordSize = 48

// Max records in a single V5 packet is 30
const NetFlowV5MaxRecords = 30

// flowSlicePool reuses slices of FlowRecords to reduce allocations
var flowSlicePool = sync.Pool{
	New: func() interface{} {
		// Pre-allocate a slice with sufficient capacity for max possible records
		// to avoid growslice during append
		return make([]types.FlowRecord, 0, NetFlowV5MaxRecords)
	},
}

// ParseNetFlowV5 parses a NetFlow v5 packet
func ParseNetFlowV5(packet []byte) ([]types.FlowRecord, error) {
	if len(packet) < NetFlowV5HeaderSize {
		return nil, fmt.Errorf("packet too short for NetFlow v5 header")
	}

	// Bounds check elimination hint
	_ = packet[NetFlowV5HeaderSize-1]

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 5 {
		return nil, fmt.Errorf("unsupported NetFlow version: %d", version)
	}

	count := binary.BigEndian.Uint16(packet[2:4])
	
	// Safety check: count shouldn't exceed max possible records in a UDP packet
	// Max UDP payload ~65507, record size 48 -> max ~1364 records
	// But V5 spec says max 30. We'll be generous but safe.
	if count > 1500 {
		return nil, fmt.Errorf("invalid record count: %d", count)
	}

	unixSecs := binary.BigEndian.Uint32(packet[8:12])
	timestamp := int64(unixSecs)

	expectedSize := NetFlowV5HeaderSize + int(count)*NetFlowV5RecordSize
	if len(packet) < expectedSize {
		return nil, fmt.Errorf("packet too short for %d NetFlow v5 records", count)
	}

	// Use pool for records slice
	records := flowSlicePool.Get().([]types.FlowRecord)
	
	// Reset length but keep capacity
	// If capacity is insufficient (rare case if pool was somehow corrupted or reused incorrectly), 
	// make new one to be safe
	if cap(records) < int(count) {
		records = make([]types.FlowRecord, 0, count)
	} else {
		records = records[:0]
	}

	offset := NetFlowV5HeaderSize
	for i := 0; i < int(count); i++ {
		// Manual bounds check elimination for the record
		// Using direct indexing is safe because we checked expectedSize above
		
		srcIP := binary.BigEndian.Uint32(packet[offset : offset+4])
		dstIP := binary.BigEndian.Uint32(packet[offset+4 : offset+8])
		packets := binary.BigEndian.Uint32(packet[offset+16 : offset+20])
		bytes := binary.BigEndian.Uint32(packet[offset+20 : offset+24])
		srcPort := binary.BigEndian.Uint16(packet[offset+32 : offset+34])
		dstPort := binary.BigEndian.Uint16(packet[offset+34 : offset+36])
		tcpFlags := packet[offset+37]
		protocol := packet[offset+38]

		flow := types.FlowRecord{
			SrcIP:     srcIP,
			DstIP:     dstIP,
			SrcPort:   srcPort,
			DstPort:   dstPort,
			FlowVersion: 5,
			Protocol:  protocol,
			Packets:   packets,
			Bytes:     bytes,
			Timestamp: timestamp,
			TCPFlags:  tcpFlags,
		}
		records = append(records, flow)

		offset += NetFlowV5RecordSize
	}

	return records, nil
}

// ReturnFlowsToPool returns a slice to the pool
func ReturnFlowsToPool(flows []types.FlowRecord) {
	// Only put back if it hasn't grown wildly beyond standard size
	if cap(flows) <= NetFlowV5MaxRecords*2 {
		flowSlicePool.Put(flows)
	}
}
