package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"time"
)

// NetFlowV5HeaderSize is the size of the NetFlow v5 header in bytes
const NetFlowV5HeaderSize = 24

// NetFlowV5RecordSize is the size of a single NetFlow v5 record in bytes
const NetFlowV5RecordSize = 48

// ParseNetFlowV5 parses a NetFlow v5 packet
func ParseNetFlowV5(packet []byte) ([]types.FlowRecord, error) {
	if len(packet) < NetFlowV5HeaderSize {
		return nil, fmt.Errorf("packet too short for NetFlow v5 header")
	}

	count := binary.BigEndian.Uint16(packet[2:4])
	unixSecs := binary.BigEndian.Uint32(packet[8:12])
	unixNsecs := binary.BigEndian.Uint32(packet[12:16])
	
	// Convert timestamp to unix milliseconds or seconds as needed. 
	// The blueprint uses int64 for timestamp. Let's use Unix timestamp in seconds.
	timestamp := int64(unixSecs)

	expectedSize := NetFlowV5HeaderSize + int(count)*NetFlowV5RecordSize
	if len(packet) < expectedSize {
		return nil, fmt.Errorf("packet too short for %d NetFlow v5 records", count)
	}

	records := make([]types.FlowRecord, 0, count)

	offset := NetFlowV5HeaderSize
	for i := 0; i < int(count); i++ {
		record := packet[offset : offset+NetFlowV5RecordSize]

		srcIP := binary.BigEndian.Uint32(record[0:4])
		dstIP := binary.BigEndian.Uint32(record[4:8])
		// NextHop 8-12
		// Input 12-14
		// Output 14-16
		packets := binary.BigEndian.Uint32(record[16:20])
		bytes := binary.BigEndian.Uint32(record[20:24])
		// First 24-28
		// Last 28-32
		srcPort := binary.BigEndian.Uint16(record[32:34])
		dstPort := binary.BigEndian.Uint16(record[34:36])
		// Pad1 36-37
		// TCP Flags 37-38
		protocol := record[38]
		// ToS 39-40
		// SrcAS 40-42
		// DstAS 42-44
		// SrcMask 44-45
		// DstMask 45-46
		// Pad2 46-48

		flow := types.FlowRecord{
			SrcIP:     srcIP,
			DstIP:     dstIP,
			SrcPort:   srcPort,
			DstPort:   dstPort,
			Protocol:  protocol,
			Packets:   packets,
			Bytes:     bytes,
			Timestamp: timestamp,
		}
		records = append(records, flow)

		offset += NetFlowV5RecordSize
	}

	return records, nil
}
