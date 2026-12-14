package parser

import (
	"encoding/binary"
	"testing"
)

func TestParseNetFlowV9WithTemplateAndData(t *testing.T) {
	sourceID := uint32(321)
	templatePacket := buildNetFlowV9TemplatePacket(sourceID, 256)
	dataPacket := buildNetFlowV9DataPacket(sourceID, 256)

	templateFlows, err := ParsePacket(templatePacket)
	if err != nil {
		t.Fatalf("unexpected template parse error: %v", err)
	}
	if len(templateFlows) != 0 {
		t.Fatalf("expected 0 flows from template packet, got %d", len(templateFlows))
	}

	flows, err := ParsePacket(dataPacket)
	if err != nil {
		t.Fatalf("unexpected data parse error: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}

	flow := flows[0]
	if flow.FlowVersion != 9 {
		t.Fatalf("expected flow version 9, got %d", flow.FlowVersion)
	}
	if flow.ExporterDomainID != sourceID {
		t.Fatalf("expected exporter domain %d, got %d", sourceID, flow.ExporterDomainID)
	}
	if flow.SrcIP != 0x0a010101 || flow.DstIP != 0x0a010202 {
		t.Fatalf("unexpected ip pair: src=%d dst=%d", flow.SrcIP, flow.DstIP)
	}
	if flow.SrcPort != 12345 || flow.DstPort != 53 {
		t.Fatalf("unexpected ports: src=%d dst=%d", flow.SrcPort, flow.DstPort)
	}
	if flow.Protocol != 17 || flow.TCPFlags != 0x10 {
		t.Fatalf("unexpected protocol/flags: proto=%d flags=%d", flow.Protocol, flow.TCPFlags)
	}
	if flow.Packets != 77 || flow.Bytes != 4096 {
		t.Fatalf("unexpected traffic values: packets=%d bytes=%d", flow.Packets, flow.Bytes)
	}
}

func TestParseNetFlowV9InvalidFlowSetLength(t *testing.T) {
	packet := make([]byte, netflowV9HeaderSize+4)
	binary.BigEndian.PutUint16(packet[0:2], 9)
	binary.BigEndian.PutUint16(packet[netflowV9HeaderSize:netflowV9HeaderSize+2], 0)
	binary.BigEndian.PutUint16(packet[netflowV9HeaderSize+2:netflowV9HeaderSize+4], 3)

	_, err := ParseNetFlowV9(packet)
	if err == nil {
		t.Fatal("expected error for invalid v9 flowset length")
	}
}

func buildNetFlowV9TemplatePacket(sourceID uint32, templateID uint16) []byte {
	fields := []struct {
		typ uint16
		len uint16
	}{
		{netflowV9TypeIPv4SrcAddr, 4},
		{netflowV9TypeIPv4DstAddr, 4},
		{netflowV9TypeL4SrcPort, 2},
		{netflowV9TypeL4DstPort, 2},
		{netflowV9TypeProtocol, 1},
		{netflowV9TypeInPkts, 4},
		{netflowV9TypeInBytes, 4},
		{netflowV9TypeTCPFlags, 1},
	}

	templateRecordLen := 4 + len(fields)*4
	flowSetLen := 4 + templateRecordLen
	packet := make([]byte, netflowV9HeaderSize+flowSetLen)
	binary.BigEndian.PutUint16(packet[0:2], 9)
	binary.BigEndian.PutUint16(packet[2:4], 1)
	binary.BigEndian.PutUint32(packet[8:12], 1700000000)
	binary.BigEndian.PutUint32(packet[16:20], sourceID)

	offset := netflowV9HeaderSize
	binary.BigEndian.PutUint16(packet[offset:offset+2], netflowV9TemplateFlowSetID)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], uint16(flowSetLen))
	offset += 4

	binary.BigEndian.PutUint16(packet[offset:offset+2], templateID)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], uint16(len(fields)))
	offset += 4

	for _, field := range fields {
		binary.BigEndian.PutUint16(packet[offset:offset+2], field.typ)
		binary.BigEndian.PutUint16(packet[offset+2:offset+4], field.len)
		offset += 4
	}

	return packet
}

func buildNetFlowV9DataPacket(sourceID uint32, templateID uint16) []byte {
	recordLen := 22
	flowSetLen := 4 + 24
	packet := make([]byte, netflowV9HeaderSize+flowSetLen)
	binary.BigEndian.PutUint16(packet[0:2], 9)
	binary.BigEndian.PutUint16(packet[2:4], 1)
	binary.BigEndian.PutUint32(packet[8:12], 1700000001)
	binary.BigEndian.PutUint32(packet[16:20], sourceID)

	offset := netflowV9HeaderSize
	binary.BigEndian.PutUint16(packet[offset:offset+2], templateID)
	binary.BigEndian.PutUint16(packet[offset+2:offset+4], uint16(flowSetLen))
	offset += 4

	record := packet[offset : offset+recordLen]
	binary.BigEndian.PutUint32(record[0:4], 0x0a010101)
	binary.BigEndian.PutUint32(record[4:8], 0x0a010202)
	binary.BigEndian.PutUint16(record[8:10], 12345)
	binary.BigEndian.PutUint16(record[10:12], 53)
	record[12] = 17
	binary.BigEndian.PutUint32(record[13:17], 77)
	binary.BigEndian.PutUint32(record[17:21], 4096)
	record[21] = 0x10

	return packet
}

func TestParseNetFlowV9PreservesUnixTimestampOverSysUptime(t *testing.T) {
	sourceID := uint32(999)
	templateID := uint16(260)
	fields := []struct {
		typ uint16
		len uint16
	}{
		{netflowV9TypeIPv4SrcAddr, 4},
		{netflowV9TypeIPv4DstAddr, 4},
		{netflowV9TypeFirstSwitched, 4},
		{netflowV9TypeLastSwitched, 4},
	}

	tmplRecLen := 4 + len(fields)*4
	tmplFlowSetLen := 4 + tmplRecLen
	tmplPkt := make([]byte, netflowV9HeaderSize+tmplFlowSetLen)
	binary.BigEndian.PutUint16(tmplPkt[0:2], 9)
	binary.BigEndian.PutUint16(tmplPkt[2:4], 1)
	binary.BigEndian.PutUint32(tmplPkt[8:12], 1700000055)
	binary.BigEndian.PutUint32(tmplPkt[16:20], sourceID)
	binary.BigEndian.PutUint16(tmplPkt[netflowV9HeaderSize:netflowV9HeaderSize+2], netflowV9TemplateFlowSetID)
	binary.BigEndian.PutUint16(tmplPkt[netflowV9HeaderSize+2:netflowV9HeaderSize+4], uint16(tmplFlowSetLen))
	off := netflowV9HeaderSize + 4
	binary.BigEndian.PutUint16(tmplPkt[off:off+2], templateID)
	binary.BigEndian.PutUint16(tmplPkt[off+2:off+4], uint16(len(fields)))
	off += 4
	for _, f := range fields {
		binary.BigEndian.PutUint16(tmplPkt[off:off+2], f.typ)
		binary.BigEndian.PutUint16(tmplPkt[off+2:off+4], f.len)
		off += 4
	}
	if _, err := ParsePacket(tmplPkt); err != nil {
		t.Fatalf("template parse failed: %v", err)
	}

	dataFlowSetLen := 4 + 16
	dataPkt := make([]byte, netflowV9HeaderSize+dataFlowSetLen)
	binary.BigEndian.PutUint16(dataPkt[0:2], 9)
	binary.BigEndian.PutUint16(dataPkt[2:4], 1)
	binary.BigEndian.PutUint32(dataPkt[8:12], 1700000055)
	binary.BigEndian.PutUint32(dataPkt[16:20], sourceID)
	binary.BigEndian.PutUint16(dataPkt[netflowV9HeaderSize:netflowV9HeaderSize+2], templateID)
	binary.BigEndian.PutUint16(dataPkt[netflowV9HeaderSize+2:netflowV9HeaderSize+4], uint16(dataFlowSetLen))
	rec := dataPkt[netflowV9HeaderSize+4:]
	binary.BigEndian.PutUint32(rec[0:4], 0xcb007105)
	binary.BigEndian.PutUint32(rec[4:8], 0x0a000001)
	binary.BigEndian.PutUint32(rec[8:12], 410000)
	binary.BigEndian.PutUint32(rec[12:16], 420000)

	flows, err := ParsePacket(dataPkt)
	if err != nil {
		t.Fatalf("data parse failed: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}
	if flows[0].Timestamp != 1700000055 {
		t.Fatalf("expected Unix timestamp 1700000055 preserved, got %d (sysUptime overwrote unixSecs)", flows[0].Timestamp)
	}
}
