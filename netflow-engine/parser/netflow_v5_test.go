package parser

import (
	"encoding/binary"
	"testing"
)

func TestParseNetFlowV5(t *testing.T) {
	packet := make([]byte, netflowV5HeaderSize+netflowV5RecordSize)
	binary.BigEndian.PutUint16(packet[0:2], 5)
	binary.BigEndian.PutUint16(packet[2:4], 1)
	binary.BigEndian.PutUint32(packet[8:12], 1700000000)

	record := packet[netflowV5HeaderSize:]
	binary.BigEndian.PutUint32(record[0:4], 0x0a000001)
	binary.BigEndian.PutUint32(record[4:8], 0x0a000002)
	binary.BigEndian.PutUint32(record[16:20], 123)
	binary.BigEndian.PutUint32(record[20:24], 4567)
	binary.BigEndian.PutUint16(record[32:34], 443)
	binary.BigEndian.PutUint16(record[34:36], 51515)
	record[37] = 0x12
	record[38] = 6

	flows, err := ParsePacket(packet)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(flows) != 1 {
		t.Fatalf("expected 1 flow, got %d", len(flows))
	}

	flow := flows[0]
	if flow.FlowVersion != 5 {
		t.Fatalf("expected flow version 5, got %d", flow.FlowVersion)
	}
	if flow.SrcIP != 0x0a000001 || flow.DstIP != 0x0a000002 {
		t.Fatalf("unexpected ip pair: src=%d dst=%d", flow.SrcIP, flow.DstIP)
	}
	if flow.SrcPort != 443 || flow.DstPort != 51515 {
		t.Fatalf("unexpected ports: src=%d dst=%d", flow.SrcPort, flow.DstPort)
	}
	if flow.Protocol != 6 || flow.TCPFlags != 0x12 {
		t.Fatalf("unexpected protocol/flags: proto=%d flags=%d", flow.Protocol, flow.TCPFlags)
	}
	if flow.Packets != 123 || flow.Bytes != 4567 {
		t.Fatalf("unexpected traffic values: packets=%d bytes=%d", flow.Packets, flow.Bytes)
	}
}

func TestParseNetFlowV5InvalidLength(t *testing.T) {
	packet := make([]byte, netflowV5HeaderSize)
	binary.BigEndian.PutUint16(packet[0:2], 5)
	binary.BigEndian.PutUint16(packet[2:4], 1)

	_, err := ParseNetFlowV5(packet)
	if err == nil {
		t.Fatal("expected error for invalid v5 payload length")
	}
}
