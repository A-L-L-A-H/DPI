package bgp

import (
	"context"
	"fmt"
	"log"
	"net"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	"google.golang.org/protobuf/types/known/anypb"

	"bgp-rtbh/models"
)

// AnnounceBlackhole injects a blackhole route with appropriate communities
func (m *BGPManager) AnnounceBlackhole(cidr string, routeType string) error {
	m.mu.Lock()
	if m.blacklisted[cidr] {
		m.mu.Unlock()
		return nil
	}
	m.blacklisted[cidr] = true
	m.mu.Unlock()

	// Parse CIDR properly to separate IP and Mask
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("invalid cidr %s: %v", cidr, err)
	}
	ones, _ := ipNet.Mask.Size()

	// Create Communities
	communities := []uint32{models.CommunityBlackhole}
	if routeType == "static" {
		communities = append(communities, models.CommunityStatic)
	} else if routeType == "dynamic" {
		communities = append(communities, models.CommunityDynamic)
	}

	// Create NLRI
	nlri, err := anypb.New(&gobgpapi.IPAddressPrefix{
		Prefix:    ip.String(),
		PrefixLen: uint32(ones),
	})
	if err != nil {
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("failed to create NLRI: %v", err)
	}

	// FIX: Properly handle errors from anypb.New instead of ignoring
	nh, err := anypb.New(&gobgpapi.NextHopAttribute{
		NextHop: models.LocalNextHop,
	})
	if err != nil {
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("failed to create NextHop attr: %v", err)
	}

	origin, err := anypb.New(&gobgpapi.OriginAttribute{
		Origin: 0,
	})
	if err != nil {
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("failed to create Origin attr: %v", err)
	}

	commAttr, err := anypb.New(&gobgpapi.CommunitiesAttribute{
		Communities: communities,
	})
	if err != nil {
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("failed to create Communities attr: %v", err)
	}

	// FIX ROUTE LEAK: GoBGP v3 bypasses per-peer export policies for locally
	// originated routes that have no AS_PATH. We inject our own LocalAS into the path
	// to force the BGP engine to evaluate it through the standard export policy pipeline.
	asPathParam := &gobgpapi.AsSegment{
		Type:    2, // AS_SEQUENCE
		Numbers: []uint32{m.Config.LocalAS},
	}
	asPath, err := anypb.New(&gobgpapi.AsPathAttribute{
		Segments: []*gobgpapi.AsSegment{asPathParam},
	})
	if err != nil {
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
		return fmt.Errorf("failed to create ASPath attr: %v", err)
	}

	if routeType == "dynamic" {
		log.Printf("[GoBGP] Announcing dynamic blackhole: %s (Comm: %v)", cidr, communities)
	}

	attrs := []*anypb.Any{nh, origin, commAttr, asPath}
	_, err = m.server.AddPath(context.Background(), &gobgpapi.AddPathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
			Pattrs: attrs,
		},
	})

	if err != nil {
		log.Printf("[GoBGP] ERROR: AddPath failed, rolling back blackhole %s: %v", cidr, err)
		m.mu.Lock()
		delete(m.blacklisted, cidr)
		m.mu.Unlock()
	}
	return err
}

// WithdrawBlackhole removes a blackhole route
// FIX: Now properly parses CIDR to extract IP-only prefix for NLRI matching
func (m *BGPManager) WithdrawBlackhole(cidr string) error {
	m.mu.Lock()
	if !m.blacklisted[cidr] {
		m.mu.Unlock()
		return nil
	}
	delete(m.blacklisted, cidr)
	m.mu.Unlock()

	log.Printf("[GoBGP] Withdrawing blackhole: %s", cidr)

	// FIX: Parse CIDR to extract clean IP (without mask) for NLRI prefix
	// Previously used raw CIDR string ("10.0.0.0/24") as Prefix which caused
	// withdrawal to fail silently because NLRI didn't match announcement
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("invalid cidr %s: %v", cidr, err)
	}
	ones, _ := ipNet.Mask.Size()

	nlri, err := anypb.New(&gobgpapi.IPAddressPrefix{
		Prefix:    ip.String(),
		PrefixLen: uint32(ones),
	})
	if err != nil {
		return err
	}

	return m.server.DeletePath(context.Background(), &gobgpapi.DeletePathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
		},
	})
}
