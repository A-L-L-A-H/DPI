package parser

import (
	"encoding/binary"
	"fmt"
	"netflow-engine/internal/types"
)

// ParsePacket dispatches the packet to the correct parser based on version
func ParsePacket(packet []byte) ([]types.FlowRecord, error) {
	if len(packet) < 2 {
		return nil, fmt.Errorf("packet too short")
	}

	version := binary.BigEndian.Uint16(packet[0:2])

	switch version {
	case 5:
		return ParseNetFlowV5(packet)
	case 9:
		return ParseNetFlowV9(packet)
	case 10:
		return ParseIPFIX(packet)
	default:
		return nil, fmt.Errorf("unsupported NetFlow version: %d", version)
	}
}
