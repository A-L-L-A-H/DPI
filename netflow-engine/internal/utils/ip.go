package utils

import (
	"encoding/binary"
	"net"
)

// IntToIP converts uint32 to string IP
func IntToIP(nn uint32) string {
	ip := make(net.IP, 4)
	ip[0] = byte(nn >> 24)
	ip[1] = byte(nn >> 16)
	ip[2] = byte(nn >> 8)
	ip[3] = byte(nn)
	return ip.String()
}

// ParseIP converts string IP to uint32
func ParseIP(ipStr string) uint32 {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return 0
	}
	ip = ip.To4()
	if ip == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip)
}
