package parser

import (
	"encoding/binary"
	"testing"
)

func TestParseIPFIXRejectsVariableLengthFieldWithoutCorruptingTemplates(t *testing.T) {
	domainID := uint32(777)
	templateID := uint16(301)

	// Template with 2 fields: IPv4 src (len=4) and a variable-length IE (len=0xFFFF)
	setLen := 4 + 4 + 2*4
	totalLen := ipfixHeaderSize + setLen
	pkt := make([]byte, totalLen)
	binary.BigEndian.PutUint16(pkt[0:2], 10)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint32(pkt[4:8], 1700000000)
	binary.BigEndian.PutUint32(pkt[12:16], domainID)

	off := ipfixHeaderSize
	binary.BigEndian.PutUint16(pkt[off:off+2], ipfixSetTemplateID)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], uint16(setLen))
	off += 4
	binary.BigEndian.PutUint16(pkt[off:off+2], templateID)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], 2)
	off += 4
	binary.BigEndian.PutUint16(pkt[off:off+2], ipfixTypeSourceIPv4Address)
	binary.BigEndian.PutUint16(pkt[off+2:off+4], 4)
	off += 4
	binary.BigEndian.PutUint16(pkt[off:off+2], 82) // arbitrary IE
	binary.BigEndian.PutUint16(pkt[off+2:off+4], 0xFFFF)

	if _, err := ParseIPFIX(pkt); err != nil {
		t.Fatalf("unexpected ParseIPFIX error: %v", err)
	}

	ipfixTemplatesMu.RLock()
	_, stored := ipfixTemplates[ipfixTemplateKey(domainID, templateID)]
	ipfixTemplatesMu.RUnlock()
	if stored {
		t.Fatal("expected IPFIX template containing unsupported variable-length 0xFFFF field to be skipped, not cached")
	}
}
