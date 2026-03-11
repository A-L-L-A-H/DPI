package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"sync"
	"sync/atomic"
	"time"
)

const (
	netflowV9HeaderSize = 20

	netflowV9TemplateFlowSetID = 0
	netflowV9OptionsFlowSetID  = 1

	netflowV9TypeInBytes      = 1
	netflowV9TypeInPkts       = 2
	netflowV9TypeProtocol     = 4
	netflowV9TypeTCPFlags     = 6
	netflowV9TypeL4SrcPort    = 7
	netflowV9TypeIPv4SrcAddr  = 8
	netflowV9TypeL4DstPort    = 11
	netflowV9TypeIPv4DstAddr  = 12
	netflowV9TypeFirstSwitched = 22
	netflowV9TypeLastSwitched  = 21
)

type netflowV9TemplateField struct {
	FieldType uint16
	FieldLen  uint16
}

type netflowV9Template struct {
	Fields    []netflowV9TemplateField
	RecordLen int
	LastSeen  int64
}

var (
	netflowV9Templates   = make(map[uint64]netflowV9Template)
	netflowV9TemplatesMu sync.RWMutex

	netflowV9PacketsTotal    uint64
	netflowV9PacketsInvalid  uint64
	netflowV9TemplateSets    uint64
	netflowV9DataSets        uint64
	netflowV9TemplateMisses  uint64
	netflowV9RecordsDecoded  uint64
)

func netflowV9TemplateKey(sourceID uint32, templateID uint16) uint64 {
	return (uint64(sourceID) << 16) | uint64(templateID)
}

func parseNetFlowV9TemplateSet(sourceID uint32, data []byte) {
	atomic.AddUint64(&netflowV9TemplateSets, 1)
	offset := 0
	for offset+4 <= len(data) {
		templateID := binary.BigEndian.Uint16(data[offset : offset+2])
		fieldCount := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4
		if fieldCount <= 0 {
			return
		}

		fields := make([]netflowV9TemplateField, 0, fieldCount)
		recordLen := 0
		for i := 0; i < fieldCount; i++ {
			if offset+4 > len(data) {
				return
			}
			fieldType := binary.BigEndian.Uint16(data[offset : offset+2])
			fieldLen := binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4
			fields = append(fields, netflowV9TemplateField{
				FieldType: fieldType,
				FieldLen:  fieldLen,
			})
			recordLen += int(fieldLen)
		}

		if templateID < 256 || recordLen <= 0 {
			continue
		}

		netflowV9TemplatesMu.Lock()
		netflowV9Templates[netflowV9TemplateKey(sourceID, templateID)] = netflowV9Template{
			Fields:    fields,
			RecordLen: recordLen,
			LastSeen:  time.Now().Unix(),
		}
		netflowV9TemplatesMu.Unlock()
	}
}

func parseNetFlowV9DataSet(sourceID uint32, templateID uint16, unixSecs uint32, data []byte) []types.FlowRecord {
	atomic.AddUint64(&netflowV9DataSets, 1)
	key := netflowV9TemplateKey(sourceID, templateID)

	netflowV9TemplatesMu.Lock()
	tmpl, ok := netflowV9Templates[key]
	if ok && tmpl.RecordLen > 0 {
		tmpl.LastSeen = time.Now().Unix()
		netflowV9Templates[key] = tmpl
	}
	netflowV9TemplatesMu.Unlock()

	if !ok || tmpl.RecordLen <= 0 {
		atomic.AddUint64(&netflowV9TemplateMisses, 1)
		return nil
	}

	flows := make([]types.FlowRecord, 0, len(data)/tmpl.RecordLen)
	offset := 0
	for offset+tmpl.RecordLen <= len(data) {
		record := data[offset : offset+tmpl.RecordLen]
		offset += tmpl.RecordLen

		flow := types.FlowRecord{
			FlowVersion:      9,
			ExporterDomainID: sourceID,
			ExporterVendor:   "unknown",
			Timestamp:        int64(unixSecs),
		}

		fieldOffset := 0
		for _, field := range tmpl.Fields {
			nextOffset := fieldOffset + int(field.FieldLen)
			if nextOffset > len(record) {
				break
			}
			value := record[fieldOffset:nextOffset]
			switch field.FieldType {
			case netflowV9TypeIPv4SrcAddr:
				if len(value) == 4 {
					flow.SrcIP = binary.BigEndian.Uint32(value)
				}
			case netflowV9TypeIPv4DstAddr:
				if len(value) == 4 {
					flow.DstIP = binary.BigEndian.Uint32(value)
				}
			case netflowV9TypeL4SrcPort:
				if len(value) == 2 {
					flow.SrcPort = binary.BigEndian.Uint16(value)
				}
			case netflowV9TypeL4DstPort:
				if len(value) == 2 {
					flow.DstPort = binary.BigEndian.Uint16(value)
				}
			case netflowV9TypeProtocol:
				if len(value) > 0 {
					flow.Protocol = value[0]
				}
			case netflowV9TypeTCPFlags:
				if len(value) > 0 {
					flow.TCPFlags = value[0]
				}
			case netflowV9TypeInPkts:
				if len(value) == 4 {
					flow.Packets = binary.BigEndian.Uint32(value)
				}
			case netflowV9TypeInBytes:
				if len(value) == 4 {
					flow.Bytes = binary.BigEndian.Uint32(value)
				}
			case netflowV9TypeFirstSwitched:
				if len(value) == 4 && flow.Timestamp == int64(unixSecs) {
					flow.Timestamp = int64(binary.BigEndian.Uint32(value))
				}
			case netflowV9TypeLastSwitched:
				if len(value) == 4 && flow.Timestamp == int64(unixSecs) {
					flow.Timestamp = int64(binary.BigEndian.Uint32(value))
				}
			}
			fieldOffset = nextOffset
		}

		if flow.SrcIP == 0 && flow.DstIP == 0 {
			continue
		}
		flows = append(flows, flow)
		atomic.AddUint64(&netflowV9RecordsDecoded, 1)
	}
	return flows
}

func ParseNetFlowV9(packet []byte) ([]types.FlowRecord, error) {
	atomic.AddUint64(&netflowV9PacketsTotal, 1)
	if len(packet) < netflowV9HeaderSize {
		atomic.AddUint64(&netflowV9PacketsInvalid, 1)
		return nil, fmt.Errorf("packet too short for NetFlow v9 header")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 9 {
		atomic.AddUint64(&netflowV9PacketsInvalid, 1)
		return nil, fmt.Errorf("invalid NetFlow v9 version: %d", version)
	}

	unixSecs := binary.BigEndian.Uint32(packet[8:12])
	sourceID := binary.BigEndian.Uint32(packet[16:20])

	flows := make([]types.FlowRecord, 0)
	offset := netflowV9HeaderSize
	for offset+4 <= len(packet) {
		flowSetID := binary.BigEndian.Uint16(packet[offset : offset+2])
		flowSetLen := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		if flowSetLen < 4 || offset+flowSetLen > len(packet) {
			atomic.AddUint64(&netflowV9PacketsInvalid, 1)
			return nil, fmt.Errorf("invalid NetFlow v9 flowset length: id=%d len=%d packet_len=%d", flowSetID, flowSetLen, len(packet))
		}

		data := packet[offset+4 : offset+flowSetLen]
		switch flowSetID {
		case netflowV9TemplateFlowSetID:
			parseNetFlowV9TemplateSet(sourceID, data)
		case netflowV9OptionsFlowSetID:
		default:
			if flowSetID >= 256 {
				parsed := parseNetFlowV9DataSet(sourceID, flowSetID, unixSecs, data)
				if len(parsed) > 0 {
					flows = append(flows, parsed...)
				}
			}
		}

		offset += flowSetLen
	}

	return flows, nil
}

func GetNetFlowV9Diagnostics() map[string]interface{} {
	netflowV9TemplatesMu.RLock()
	templateCount := len(netflowV9Templates)
	netflowV9TemplatesMu.RUnlock()
	return map[string]interface{}{
		"packets_total":      atomic.LoadUint64(&netflowV9PacketsTotal),
		"packets_invalid":    atomic.LoadUint64(&netflowV9PacketsInvalid),
		"template_sets_total": atomic.LoadUint64(&netflowV9TemplateSets),
		"data_sets_total":    atomic.LoadUint64(&netflowV9DataSets),
		"template_misses":    atomic.LoadUint64(&netflowV9TemplateMisses),
		"records_decoded":    atomic.LoadUint64(&netflowV9RecordsDecoded),
		"template_count":     templateCount,
	}
}

func CleanupV9Templates(ttl time.Duration) {
	threshold := time.Now().Add(-ttl).Unix()
	netflowV9TemplatesMu.Lock()
	defer netflowV9TemplatesMu.Unlock()
	for key, tmpl := range netflowV9Templates {
		if tmpl.LastSeen < threshold {
			delete(netflowV9Templates, key)
		}
	}
}

func StartV9Cleanup(interval time.Duration, ttl time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			CleanupV9Templates(ttl)
		}
	}()
}
