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

// AnnounceBlackhole injects a blackhole route with communities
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

	if routeType == "dynamic" {
		log.Printf("[GoBGP] Announcing dynamic blackhole: %s (Comm: %v)", cidr, communities)
	}

	attrs := []*anypb.Any{nh, origin, commAttr}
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
func (m *BGPManager) WithdrawBlackhole(cidr string) error {
	m.mu.Lock()
	if !m.blacklisted[cidr] {
		m.mu.Unlock()
		return nil
	}
	delete(m.blacklisted, cidr)
	m.mu.Unlock()

	if m.feedTracker != nil && m.feedTracker.hasOtherFeed("", cidr) {
		return nil
	}

	log.Printf("[GoBGP] Withdrawing blackhole: %s", cidr)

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
