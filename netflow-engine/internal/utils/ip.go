package utils

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

var (
	ErrInvalidIPFormat = errors.New("invalid IP address format")
	ErrIPv6NotSupported = errors.New("IPv6 is not supported")
	ErrReservedIP      = errors.New("IP address is in a reserved range")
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

// IsValidPublicIPv4 checks if the IP is a valid public IPv4 address
func IsValidPublicIPv4(ipStr string) (uint32, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return 0, ErrInvalidIPFormat
	}

	ipv4 := ip.To4()
	if ipv4 == nil {
		return 0, ErrIPv6NotSupported
	}

	// Check for reserved/special ranges
	if ip.IsLoopback() {
		return 0, fmt.Errorf("%w: loopback", ErrReservedIP)
	}
	if ip.IsMulticast() {
		return 0, fmt.Errorf("%w: multicast", ErrReservedIP)
	}
	if ip.IsUnspecified() || ipStr == "255.255.255.255" {
		return 0, fmt.Errorf("%w: unspecified/broadcast", ErrReservedIP)
	}
	
	// We don't block private IPs here because in some DPI contexts (Internal networks)
	// they might be valid targets for analysis. Use IsPrivate() if strict public is needed.

	return binary.BigEndian.Uint32(ipv4), nil
}
