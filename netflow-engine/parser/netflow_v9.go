package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"sync"
)

type v9TemplateField struct {
	FieldType uint16
	FieldLen  uint16
}

type v9Template struct {
	Fields    []v9TemplateField
	RecordLen int
}

var (
	v9Templates   = make(map[uint64]v9Template)
	v9TemplatesMu sync.RWMutex
)

const (
	v9HeaderSize = 20

	v9FlowSetTemplateID       = 0
	v9FlowSetOptionsTemplateID = 1

	v9TypeInBytes     = 1
	v9TypeInPkts      = 2
	v9TypeProtocol    = 4
	v9TypeTCPFlags    = 6
	v9TypeL4SrcPort   = 7
	v9TypeIPv4SrcAddr = 8
	v9TypeL4DstPort   = 11
	v9TypeIPv4DstAddr = 12
)

func v9TemplateKey(sourceID uint32, templateID uint16) uint64 {
	return (uint64(sourceID) << 16) | uint64(templateID)
}

func parseV9TemplateFlowSet(sourceID uint32, data []byte) {
	offset := 0
	for offset+4 <= len(data) {
		templateID := binary.BigEndian.Uint16(data[offset : offset+2])
		fieldCount := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4

		if fieldCount <= 0 || offset+fieldCount*4 > len(data) {
			return
		}

		fields := make([]v9TemplateField, 0, fieldCount)
		recordLen := 0
		for i := 0; i < fieldCount; i++ {
			fieldType := binary.BigEndian.Uint16(data[offset : offset+2])
			fieldLen := binary.BigEndian.Uint16(data[offset+2 : offset+4])
			fields = append(fields, v9TemplateField{
				FieldType: fieldType,
				FieldLen:  fieldLen,
			})
			recordLen += int(fieldLen)
			offset += 4
		}

		if templateID < 256 || recordLen <= 0 {
			continue
		}

		v9TemplatesMu.Lock()
		v9Templates[v9TemplateKey(sourceID, templateID)] = v9Template{
			Fields:    fields,
			RecordLen: recordLen,
		}
		v9TemplatesMu.Unlock()
	}
}

func parseV9DataFlowSet(sourceID uint32, templateID uint16, unixSecs uint32, data []byte) []types.FlowRecord {
	key := v9TemplateKey(sourceID, templateID)

	v9TemplatesMu.RLock()
	tmpl, ok := v9Templates[key]
	v9TemplatesMu.RUnlock()
	if !ok || tmpl.RecordLen <= 0 {
		return nil
	}

	records := make([]types.FlowRecord, 0, len(data)/tmpl.RecordLen)
	offset := 0
	for offset+tmpl.RecordLen <= len(data) {
		recordData := data[offset : offset+tmpl.RecordLen]
		offset += tmpl.RecordLen

		fieldOffset := 0
		flow := types.FlowRecord{
			FlowVersion: 9,
			Timestamp: int64(unixSecs),
		}

		for _, field := range tmpl.Fields {
			if fieldOffset+int(field.FieldLen) > len(recordData) {
				break
			}
			value := recordData[fieldOffset : fieldOffset+int(field.FieldLen)]

			switch field.FieldType {
			case v9TypeIPv4SrcAddr:
				if len(value) == 4 {
					flow.SrcIP = binary.BigEndian.Uint32(value)
				}
			case v9TypeIPv4DstAddr:
				if len(value) == 4 {
					flow.DstIP = binary.BigEndian.Uint32(value)
				}
			case v9TypeL4SrcPort:
				if len(value) == 2 {
					flow.SrcPort = binary.BigEndian.Uint16(value)
				}
			case v9TypeL4DstPort:
				if len(value) == 2 {
					flow.DstPort = binary.BigEndian.Uint16(value)
				}
			case v9TypeProtocol:
				if len(value) >= 1 {
					flow.Protocol = value[0]
				}
			case v9TypeTCPFlags:
				if len(value) >= 1 {
					flow.TCPFlags = value[0]
				}
			case v9TypeInPkts:
				if len(value) == 4 {
					flow.Packets = binary.BigEndian.Uint32(value)
				} else if len(value) == 8 {
					v := binary.BigEndian.Uint64(value)
					if v > uint64(^uint32(0)) {
						flow.Packets = ^uint32(0)
					} else {
						flow.Packets = uint32(v)
					}
				}
			case v9TypeInBytes:
				if len(value) == 4 {
					flow.Bytes = binary.BigEndian.Uint32(value)
				} else if len(value) == 8 {
					v := binary.BigEndian.Uint64(value)
					if v > uint64(^uint32(0)) {
						flow.Bytes = ^uint32(0)
					} else {
						flow.Bytes = uint32(v)
					}
				}
			}

			fieldOffset += int(field.FieldLen)
		}

		if flow.SrcIP == 0 && flow.DstIP == 0 {
			continue
		}
		records = append(records, flow)
	}

	return records
}

// ParseNetFlowV9 parses a NetFlow v9 packet and returns flow records.
// Template-only packets return an empty slice.
func ParseNetFlowV9(packet []byte) ([]types.FlowRecord, error) {
	if len(packet) < v9HeaderSize {
		return nil, fmt.Errorf("packet too short for NetFlow v9 header")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 9 {
		return nil, fmt.Errorf("unsupported NetFlow version: %d", version)
	}

	unixSecs := binary.BigEndian.Uint32(packet[8:12])
	sourceID := binary.BigEndian.Uint32(packet[16:20])

	var flows []types.FlowRecord
	offset := v9HeaderSize
	for offset+4 <= len(packet) {
		flowSetID := binary.BigEndian.Uint16(packet[offset : offset+2])
		flowSetLen := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		if flowSetLen < 4 || offset+flowSetLen > len(packet) {
			break
		}

		flowSetData := packet[offset+4 : offset+flowSetLen]
		switch flowSetID {
		case v9FlowSetTemplateID:
			parseV9TemplateFlowSet(sourceID, flowSetData)
		case v9FlowSetOptionsTemplateID:
		default:
			if flowSetID >= 256 {
				parsed := parseV9DataFlowSet(sourceID, flowSetID, unixSecs, flowSetData)
				if len(parsed) > 0 {
					flows = append(flows, parsed...)
				}
			}
		}

		offset += flowSetLen
	}

	return flows, nil
}
