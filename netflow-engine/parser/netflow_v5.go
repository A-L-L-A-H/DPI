package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"sync/atomic"
)

const (
	netflowV5HeaderSize = 24
	netflowV5RecordSize = 48
)

var (
	netflowV5PacketsTotal   uint64
	netflowV5PacketsInvalid uint64
	netflowV5RecordsDecoded uint64
)

func ParseNetFlowV5(packet []byte) ([]types.FlowRecord, error) {
	atomic.AddUint64(&netflowV5PacketsTotal, 1)
	if len(packet) < netflowV5HeaderSize {
		atomic.AddUint64(&netflowV5PacketsInvalid, 1)
		return nil, fmt.Errorf("packet too short for NetFlow v5 header")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 5 {
		atomic.AddUint64(&netflowV5PacketsInvalid, 1)
		return nil, fmt.Errorf("invalid NetFlow v5 version: %d", version)
	}

	count := int(binary.BigEndian.Uint16(packet[2:4]))
	unixSecs := binary.BigEndian.Uint32(packet[8:12])
	expectedLen := netflowV5HeaderSize + count*netflowV5RecordSize
	if count <= 0 || expectedLen > len(packet) {
		atomic.AddUint64(&netflowV5PacketsInvalid, 1)
		return nil, fmt.Errorf("invalid NetFlow v5 payload length: count=%d packet_len=%d", count, len(packet))
	}

	records := make([]types.FlowRecord, 0, count)
	offset := netflowV5HeaderSize
	for i := 0; i < count; i++ {
		record := packet[offset : offset+netflowV5RecordSize]
		offset += netflowV5RecordSize

		srcIP := binary.BigEndian.Uint32(record[0:4])
		dstIP := binary.BigEndian.Uint32(record[4:8])
		if srcIP == 0 && dstIP == 0 {
			continue
		}

		flow := types.FlowRecord{
			SrcIP:            srcIP,
			DstIP:            dstIP,
			SrcPort:          binary.BigEndian.Uint16(record[32:34]),
			DstPort:          binary.BigEndian.Uint16(record[34:36]),
			FlowVersion:      5,
			ExporterDomainID: 0,
			ExporterVendor:   "unknown",
			Protocol:         record[38],
			Packets:          binary.BigEndian.Uint32(record[16:20]),
			Bytes:            binary.BigEndian.Uint32(record[20:24]),
			Timestamp:        int64(unixSecs),
			TCPFlags:         record[37],
		}
		records = append(records, flow)
		atomic.AddUint64(&netflowV5RecordsDecoded, 1)
	}

	return records, nil
}

func GetNetFlowV5Diagnostics() map[string]interface{} {
	return map[string]interface{}{
		"packets_total":   atomic.LoadUint64(&netflowV5PacketsTotal),
		"packets_invalid": atomic.LoadUint64(&netflowV5PacketsInvalid),
		"records_decoded": atomic.LoadUint64(&netflowV5RecordsDecoded),
	}
}
