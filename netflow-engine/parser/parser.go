package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
)

// ParsePacket only accepts IPFIX (version 10)
func ParsePacket(packet []byte) ([]types.FlowRecord, error) {
	if len(packet) < 2 {
		return nil, fmt.Errorf("packet too short")
	}

	version := binary.BigEndian.Uint16(packet[0:2])
	if version != 10 {
		return nil, fmt.Errorf("unsupported flow version: %d (IPFIX v10 only)", version)
	}
	return ParseIPFIX(packet)
}
