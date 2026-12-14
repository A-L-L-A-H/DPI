package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ipfixTemplateField struct {
	FieldType    uint16
	FieldLen     uint16
	EnterpriseID uint32
}

type ipfixTemplate struct {
	Fields    []ipfixTemplateField
	RecordLen int
	LastSeen  int64
}

var (
	ipfixTemplates         = make(map[uint64]ipfixTemplate)
	ipfixTemplatesMu       sync.RWMutex
	ipfixExporterVendors   = make(map[uint32]string)
	ipfixVendorHints       = make(map[uint32]string)
	ipfixGlobalVendorHint  string
	ipfixPacketsTotal      uint64
	ipfixPacketsInvalid    uint64
	ipfixTemplateSetsTotal uint64
	ipfixDataSetsTotal     uint64
	ipfixTemplateMisses    uint64
	ipfixRecordsDecoded    uint64
)

const (
	ipfixHeaderSize = 16

	ipfixSetTemplateID        = 2
	ipfixSetOptionsTemplateID = 3

	ipfixTypeOctetDeltaCount                  = 1
	ipfixTypePacketDeltaCount                 = 2
	ipfixTypeProtocolIdentifier               = 4
	ipfixTypeTCPControlBits                   = 6
	ipfixTypeSourceTransportPort              = 7
	ipfixTypeIngressInterface                 = 10
	ipfixTypeSourceIPv4Address                = 8
	ipfixTypeDestinationTransportPort         = 11
	ipfixTypeEgressInterface                  = 14
	ipfixTypeDestinationIPv4Address           = 12
	ipfixTypeIPClassOfService                 = 5
	ipfixTypeFlowStartSeconds                 = 150
	ipfixTypeFlowEndSeconds                   = 151
	ipfixTypeFlowStartMilliseconds            = 152
	ipfixTypeFlowEndMilliseconds              = 153
	ipfixTypeICMPTypeCodeIPv4                 = 32
	ipfixTypePostNATSourceIPv4Address         = 225
	ipfixTypePostNATDestinationIPv4Address    = 226
	ipfixTypePostNAPTSourceTransportPort      = 227
	ipfixTypePostNAPTDestinationTransportPort = 228
	ipfixTypeNATEvent                         = 230
	ipfixMikroTikEnterpriseID                 = 14988
)

func ipfixTemplateKey(observationDomainID uint32, templateID uint16) uint64 {
	return (uint64(observationDomainID) << 16) | uint64(templateID)
}

func normalizeVendor(v string) string {
	x := strings.TrimSpace(v)
	if x == "" {
		return ""
	}
	l := strings.ToLower(x)
	if l == "mikrotik" || l == "routeros" {
		return "MikroTik"
	}
	return x
}

func ConfigureIPFIXVendorHints(globalHint, domainHints string) {
	ipfixTemplatesMu.Lock()
	defer ipfixTemplatesMu.Unlock()
	ipfixGlobalVendorHint = normalizeVendor(globalHint)
	ipfixVendorHints = make(map[uint32]string)
	parts := strings.Split(domainHints, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			continue
		}
		domainStr := strings.TrimSpace(kv[0])
		vendor := normalizeVendor(kv[1])
		if vendor == "" {
			continue
		}
		domain, err := strconv.ParseUint(domainStr, 10, 32)
		if err != nil {
			continue
		}
		ipfixVendorHints[uint32(domain)] = vendor
	}
}

func resolveIPFIXVendor(observationDomainID uint32, detected string) string {
	ipfixTemplatesMu.RLock()
	defer ipfixTemplatesMu.RUnlock()
	if v, ok := ipfixVendorHints[observationDomainID]; ok && v != "" {
		return v
	}
	if ipfixGlobalVendorHint != "" {
		return ipfixGlobalVendorHint
	}
	if detected != "" {
		return detected
	}
	if v, ok := ipfixExporterVendors[observationDomainID]; ok && v != "" {
		return v
	}
	return "unknown"
}

func detectIPFIXVendorFromTemplate(fields []ipfixTemplateField) string {
	hasMikroTikEnterprise := false
	natSignals := 0
	trafficCore := 0
	for _, field := range fields {
		if field.EnterpriseID == ipfixMikroTikEnterpriseID {
			hasMikroTikEnterprise = true
		}
		switch field.FieldType {
		case ipfixTypeNATEvent, ipfixTypePostNATSourceIPv4Address, ipfixTypePostNATDestinationIPv4Address, ipfixTypePostNAPTSourceTransportPort, ipfixTypePostNAPTDestinationTransportPort:
			natSignals++
		case ipfixTypeSourceIPv4Address, ipfixTypeDestinationIPv4Address, ipfixTypeSourceTransportPort, ipfixTypeDestinationTransportPort, ipfixTypeProtocolIdentifier, ipfixTypePacketDeltaCount, ipfixTypeOctetDeltaCount, ipfixTypeTCPControlBits, ipfixTypeIngressInterface, ipfixTypeEgressInterface:
			trafficCore++
		}
	}
	if hasMikroTikEnterprise {
		return "MikroTik"
	}
	if natSignals >= 2 && trafficCore >= 6 {
		return "MikroTik (heuristic)"
	}
	return ""
}

func parseIPFIXTemplateSet(observationDomainID uint32, data []byte) {
	atomic.AddUint64(&ipfixTemplateSetsTotal, 1)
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
		unsupported := false
		for i := 0; i < fieldCount; i++ {
			if offset+4 > len(data) {
				return
			}
			rawFieldType := binary.BigEndian.Uint16(data[offset : offset+2])
			fieldLen := binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4

			fieldType := rawFieldType & 0x7fff
			var enterpriseID uint32
			if rawFieldType&0x8000 != 0 {
				if offset+4 > len(data) {
					return
				}
				enterpriseID = binary.BigEndian.Uint32(data[offset : offset+4])
				offset += 4
			}

			if fieldLen == 0 || fieldLen == 0xFFFF {
				unsupported = true
			}
			fields = append(fields, ipfixTemplateField{
				FieldType:    fieldType,
				FieldLen:     fieldLen,
				EnterpriseID: enterpriseID,
			})
			recordLen += int(fieldLen)
		}

		if unsupported || templateID < 256 || recordLen <= 0 {
			continue
		}

		detectedVendor := detectIPFIXVendorFromTemplate(fields)
		ipfixTemplatesMu.Lock()
		ipfixTemplates[ipfixTemplateKey(observationDomainID, templateID)] = ipfixTemplate{
			Fields:    fields,
			RecordLen: recordLen,
			LastSeen:  time.Now().Unix(),
		}
		if detectedVendor != "" {
			ipfixExporterVendors[observationDomainID] = detectedVendor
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
	atomic.AddUint64(&ipfixDataSetsTotal, 1)
	key := ipfixTemplateKey(observationDomainID, setID)

	ipfixTemplatesMu.Lock()
	tmpl, ok := ipfixTemplates[key]
	if ok && tmpl.RecordLen > 0 {
		tmpl.LastSeen = time.Now().Unix()
		ipfixTemplates[key] = tmpl
	}
	ipfixTemplatesMu.Unlock()

	if !ok || tmpl.RecordLen <= 0 {
		atomic.AddUint64(&ipfixTemplateMisses, 1)
		return nil
	}
	vendor := resolveIPFIXVendor(observationDomainID, "")

	records := make([]types.FlowRecord, 0, len(data)/tmpl.RecordLen)
	offset := 0
	for offset+tmpl.RecordLen <= len(data) {
		recordData := data[offset : offset+tmpl.RecordLen]
		offset += tmpl.RecordLen

		flow := types.FlowRecord{
			FlowVersion:      10,
			ExporterDomainID: observationDomainID,
			ExporterVendor:   vendor,
			Timestamp:        int64(exportTime),
		}

		decodeIPFIXFields(&flow, tmpl.Fields, recordData, exportTime)

		if flow.SrcIP == 0 && flow.DstIP == 0 {
			continue
		}
		records = append(records, flow)
		atomic.AddUint64(&ipfixRecordsDecoded, 1)
	}

	return records
}

func decodeIPFIXFields(flow *types.FlowRecord, fields []ipfixTemplateField, recordData []byte, exportTime uint32) {
	fieldOffset := 0
	for _, field := range fields {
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
		case ipfixTypeFlowStartSeconds:
			if len(value) == 4 {
				flow.Timestamp = int64(binary.BigEndian.Uint32(value))
			}
		case ipfixTypeFlowStartMilliseconds:
			if len(value) >= 8 {
				flow.Timestamp = int64(binary.BigEndian.Uint64(value) / 1000)
			}
		case ipfixTypeFlowEndSeconds:
			if len(value) == 4 && flow.Timestamp == int64(exportTime) {
				flow.Timestamp = int64(binary.BigEndian.Uint32(value))
			}
		case ipfixTypeFlowEndMilliseconds:
			if len(value) >= 8 && flow.Timestamp == int64(exportTime) {
				flow.Timestamp = int64(binary.BigEndian.Uint64(value) / 1000)
			}
		case ipfixTypeIPClassOfService:
		case ipfixTypeICMPTypeCodeIPv4:
		case ipfixTypeNATEvent:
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
}

func ParseIPFIX(packet []byte) ([]types.FlowRecord, error) {
	atomic.AddUint64(&ipfixPacketsTotal, 1)
	if len(packet) < ipfixHeaderSize {
		atomic.AddUint64(&ipfixPacketsInvalid, 1)
		return nil, fmt.Errorf("packet too short for IPFIX header")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 10 {
		atomic.AddUint64(&ipfixPacketsInvalid, 1)
		return nil, fmt.Errorf("unsupported IPFIX version: %d", version)
	}

	totalLen := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLen < ipfixHeaderSize || totalLen > len(packet) {
		atomic.AddUint64(&ipfixPacketsInvalid, 1)
		return nil, fmt.Errorf("invalid IPFIX length: %d", totalLen)
	}

	exportTime := binary.BigEndian.Uint32(packet[4:8])
	observationDomainID := binary.BigEndian.Uint32(packet[12:16])
	_ = resolveIPFIXVendor(observationDomainID, "")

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

func GetIPFIXDiagnostics() map[string]interface{} {
	ipfixTemplatesMu.RLock()
	templateCount := len(ipfixTemplates)
	vendorMap := make(map[string]string, len(ipfixExporterVendors))
	for domain, vendor := range ipfixExporterVendors {
		vendorMap[strconv.FormatUint(uint64(domain), 10)] = vendor
	}
	hints := make(map[string]string, len(ipfixVendorHints))
	for domain, vendor := range ipfixVendorHints {
		hints[strconv.FormatUint(uint64(domain), 10)] = vendor
	}
	globalHint := ipfixGlobalVendorHint
	ipfixTemplatesMu.RUnlock()

	return map[string]interface{}{
		"packets_total":       atomic.LoadUint64(&ipfixPacketsTotal),
		"packets_invalid":     atomic.LoadUint64(&ipfixPacketsInvalid),
		"template_sets_total": atomic.LoadUint64(&ipfixTemplateSetsTotal),
		"data_sets_total":     atomic.LoadUint64(&ipfixDataSetsTotal),
		"template_misses":     atomic.LoadUint64(&ipfixTemplateMisses),
		"records_decoded":     atomic.LoadUint64(&ipfixRecordsDecoded),
		"template_count":      templateCount,
		"vendor_by_domain":    vendorMap,
		"vendor_hint_global":  globalHint,
		"vendor_hint_map":     hints,
	}
}

func CleanupIPFIXTemplates(ttl time.Duration) {
	threshold := time.Now().Add(-ttl).Unix()
	ipfixTemplatesMu.Lock()
	defer ipfixTemplatesMu.Unlock()
	for key, tmpl := range ipfixTemplates {
		if tmpl.LastSeen < threshold {
			delete(ipfixTemplates, key)
		}
	}
}

func StartIPFIXCleanup(interval time.Duration, ttl time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			CleanupIPFIXTemplates(ttl)
		}
	}()
}
