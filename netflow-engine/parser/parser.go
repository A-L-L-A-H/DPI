package parser

import (
	"encoding/binary"
	"fmt"
	"log"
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
	packetsV5Parsed     uint64
	packetsV9Parsed     uint64
	packetsV10Parsed    uint64
)

func ParsePacket(packet []byte) ([]types.FlowRecord, error) {
	atomic.AddUint64(&packetsReceived, 1)
	if len(packet) < 2 {
		atomic.AddUint64(&packetsTooShort, 1)
		atomic.AddUint64(&parseErrors, 1)
		err := fmt.Errorf("packet too short")
		logParserError("packet_too_short", err)
		return nil, err
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	flows, err := parseByVersion(version, packet)
	if err != nil {
		if version != 5 && version != 9 && version != 10 {
			atomic.AddUint64(&packetsUnsupported, 1)
		}
		atomic.AddUint64(&parseErrors, 1)
		logParserError("parse_failed", fmt.Errorf("version=%d: %w", version, err))
		return nil, err
	}
	versionCount := recordVersionParsed(version)
	logParserSuccess(version, versionCount, len(flows))
	return flows, nil
}

func parseByVersion(version uint16, packet []byte) ([]types.FlowRecord, error) {
	switch version {
	case 5:
		return ParseNetFlowV5(packet)
	case 9:
		return ParseNetFlowV9(packet)
	case 10:
		return ParseIPFIX(packet)
	default:
		return nil, fmt.Errorf("unsupported flow version: %d", version)
	}
}

func recordVersionParsed(version uint16) uint64 {
	switch version {
	case 5:
		return atomic.AddUint64(&packetsV5Parsed, 1)
	case 9:
		return atomic.AddUint64(&packetsV9Parsed, 1)
	case 10:
		return atomic.AddUint64(&packetsV10Parsed, 1)
	}
	return 0
}

func logParserError(kind string, err error) {
	current := atomic.LoadUint64(&parseErrors)
	if current <= 5 || current%100 == 0 {
		log.Printf("parser_error kind=%s count=%d err=%v", kind, current, err)
	}
}

func logParserSuccess(version uint16, count uint64, flowCount int) {
	if count <= 3 || count%1000 == 0 {
		log.Printf("parser_success version=%d packet_count=%d flow_count=%d", version, count, flowCount)
	}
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
		"packets_v5_parsed":     atomic.LoadUint64(&packetsV5Parsed),
		"packets_v9_parsed":     atomic.LoadUint64(&packetsV9Parsed),
		"packets_v10_parsed":    atomic.LoadUint64(&packetsV10Parsed),
	}
}

var flowQueueForMetrics chan []types.FlowRecord

func SetFlowQueueForMetrics(q chan []types.FlowRecord) {
	flowQueueForMetrics = q
}

func GetFlowQueueMetrics() map[string]interface{} {
	if flowQueueForMetrics == nil {
		return nil
	}
	return map[string]interface{}{
		"queue_len":      len(flowQueueForMetrics),
		"queue_capacity": cap(flowQueueForMetrics),
		"queue_fill_pct": float64(len(flowQueueForMetrics)) / float64(cap(flowQueueForMetrics)) * 100,
	}
}
