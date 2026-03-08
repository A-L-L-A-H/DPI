package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"sync"
)

type ipfixTemplateField struct {
	FieldType uint16
	FieldLen  uint16
}

type ipfixTemplate struct {
	Fields    []ipfixTemplateField
	RecordLen int
}

var (
	ipfixTemplates   = make(map[uint64]ipfixTemplate)
	ipfixTemplatesMu sync.RWMutex
)

const (
	ipfixHeaderSize = 16

	ipfixSetTemplateID       = 2
	ipfixSetOptionsTemplateID = 3

	ipfixTypeOctetDeltaCount     = 1
	ipfixTypePacketDeltaCount    = 2
	ipfixTypeProtocolIdentifier  = 4
	ipfixTypeTCPControlBits      = 6
	ipfixTypeSourceTransportPort = 7
	ipfixTypeSourceIPv4Address   = 8
	ipfixTypeDestinationTransportPort = 11
	ipfixTypeDestinationIPv4Address   = 12
)

func ipfixTemplateKey(observationDomainID uint32, templateID uint16) uint64 {
	return (uint64(observationDomainID) << 16) | uint64(templateID)
}

func parseIPFIXTemplateSet(observationDomainID uint32, data []byte) {
	offset := 0
	for offset+4 <= len(data) {
		templateID := binary.BigEndian.Uint16(data[offset : offset+2])
		fieldCount := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4
		if fieldCount <= 0 {
			return
		}

		fields := make([]ipfixTemplateField, 0, fieldCount)
		recordLen := 0
		for i := 0; i < fieldCount; i++ {
			if offset+4 > len(data) {
				return
			}
			rawFieldType := binary.BigEndian.Uint16(data[offset : offset+2])
			fieldLen := binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4

			fieldType := rawFieldType & 0x7fff
			if rawFieldType&0x8000 != 0 {
				if offset+4 > len(data) {
					return
				}
				offset += 4
			}

			fields = append(fields, ipfixTemplateField{
				FieldType: fieldType,
				FieldLen:  fieldLen,
			})
			recordLen += int(fieldLen)
		}

		if templateID < 256 || recordLen <= 0 {
			continue
		}

		ipfixTemplatesMu.Lock()
		ipfixTemplates[ipfixTemplateKey(observationDomainID, templateID)] = ipfixTemplate{
			Fields:    fields,
			RecordLen: recordLen,
		}
		ipfixTemplatesMu.Unlock()
	}
}

func parseIPFIXOptionsTemplateSet(observationDomainID uint32, data []byte) {
	_ = observationDomainID
	_ = data
}

func parseUnsignedBE(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v
}

func parseIPFIXDataSet(observationDomainID uint32, setID uint16, exportTime uint32, data []byte) []types.FlowRecord {
	key := ipfixTemplateKey(observationDomainID, setID)
	ipfixTemplatesMu.RLock()
	tmpl, ok := ipfixTemplates[key]
	ipfixTemplatesMu.RUnlock()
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
			FlowVersion: 10,
			Timestamp:   int64(exportTime),
		}

		for _, field := range tmpl.Fields {
			if fieldOffset+int(field.FieldLen) > len(recordData) {
				break
			}
			value := recordData[fieldOffset : fieldOffset+int(field.FieldLen)]

			switch field.FieldType {
			case ipfixTypeSourceIPv4Address:
				if len(value) == 4 {
					flow.SrcIP = binary.BigEndian.Uint32(value)
				}
			case ipfixTypeDestinationIPv4Address:
				if len(value) == 4 {
					flow.DstIP = binary.BigEndian.Uint32(value)
				}
			case ipfixTypeSourceTransportPort:
				if len(value) == 2 {
					flow.SrcPort = binary.BigEndian.Uint16(value)
				}
			case ipfixTypeDestinationTransportPort:
				if len(value) == 2 {
					flow.DstPort = binary.BigEndian.Uint16(value)
				}
			case ipfixTypeProtocolIdentifier:
				if len(value) > 0 {
					flow.Protocol = value[0]
				}
			case ipfixTypeTCPControlBits:
				if len(value) > 0 {
					flow.TCPFlags = value[len(value)-1]
				}
			case ipfixTypePacketDeltaCount:
				v := parseUnsignedBE(value)
				if v > uint64(^uint32(0)) {
					flow.Packets = ^uint32(0)
				} else {
					flow.Packets = uint32(v)
				}
			case ipfixTypeOctetDeltaCount:
				v := parseUnsignedBE(value)
				if v > uint64(^uint32(0)) {
					flow.Bytes = ^uint32(0)
				} else {
					flow.Bytes = uint32(v)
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

func ParseIPFIX(packet []byte) ([]types.FlowRecord, error) {
	if len(packet) < ipfixHeaderSize {
		return nil, fmt.Errorf("packet too short for IPFIX header")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 10 {
		return nil, fmt.Errorf("unsupported IPFIX version: %d", version)
	}

	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ipfixHeaderSize || totalLen > len(packet) {
		return nil, fmt.Errorf("invalid IPFIX length: %d", totalLen)
	}

	exportTime := binary.BigEndian.Uint32(packet[4:8])
	observationDomainID := binary.BigEndian.Uint32(packet[12:16])

	flows := make([]types.FlowRecord, 0)
	offset := ipfixHeaderSize
	for offset+4 <= totalLen {
		setID := binary.BigEndian.Uint16(packet[offset : offset+2])
		setLen := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		if setLen < 4 || offset+setLen > totalLen {
			break
		}

		setData := packet[offset+4 : offset+setLen]
		switch setID {
		case ipfixSetTemplateID:
			parseIPFIXTemplateSet(observationDomainID, setData)
		case ipfixSetOptionsTemplateID:
			parseIPFIXOptionsTemplateSet(observationDomainID, setData)
		default:
			if setID >= 256 {
				parsed := parseIPFIXDataSet(observationDomainID, setID, exportTime, setData)
				if len(parsed) > 0 {
					flows = append(flows, parsed...)
				}
			}
		}
		offset += setLen
	}

	return flows, nil
}
