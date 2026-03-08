package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"sync/atomic"
)

var (
	packetsReceived     uint64
	packetsTooShort     uint64
	packetsUnsupported  uint64
	parseErrors         uint64
	flowBatchesEnqueued uint64
	flowRecordsEnqueued uint64
	flowBatchesDropped  uint64
	flowRecordsDropped  uint64
)

// ParsePacket only accepts IPFIX (version 10)
func ParsePacket(packet []byte) ([]types.FlowRecord, error) {
	atomic.AddUint64(&packetsReceived, 1)
	if len(packet) < 2 {
		atomic.AddUint64(&packetsTooShort, 1)
		atomic.AddUint64(&parseErrors, 1)
		return nil, fmt.Errorf("packet too short")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 10 {
		atomic.AddUint64(&packetsUnsupported, 1)
		atomic.AddUint64(&parseErrors, 1)
		return nil, fmt.Errorf("unsupported flow version: %d (IPFIX v10 only)", version)
	}
	flows, err := ParseIPFIX(packet)
	if err != nil {
		atomic.AddUint64(&parseErrors, 1)
		return nil, err
	}
	return flows, nil
}

func RecordFlowBatchEnqueued(records int) {
	if records <= 0 {
		return
	}
	atomic.AddUint64(&flowBatchesEnqueued, 1)
	atomic.AddUint64(&flowRecordsEnqueued, uint64(records))
}

func RecordFlowBatchDropped(records int) {
	if records <= 0 {
		return
	}
	atomic.AddUint64(&flowBatchesDropped, 1)
	atomic.AddUint64(&flowRecordsDropped, uint64(records))
}

func GetParserDiagnostics() map[string]interface{} {
	return map[string]interface{}{
		"packets_received":      atomic.LoadUint64(&packetsReceived),
		"packets_too_short":     atomic.LoadUint64(&packetsTooShort),
		"packets_unsupported":   atomic.LoadUint64(&packetsUnsupported),
		"parse_errors":          atomic.LoadUint64(&parseErrors),
		"flow_batches_enqueued": atomic.LoadUint64(&flowBatchesEnqueued),
		"flow_records_enqueued": atomic.LoadUint64(&flowRecordsEnqueued),
		"flow_batches_dropped":  atomic.LoadUint64(&flowBatchesDropped),
		"flow_records_dropped":  atomic.LoadUint64(&flowRecordsDropped),
	}
}
