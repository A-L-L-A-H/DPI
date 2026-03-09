package bgp

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	gobgpapi "github.com/osrg/gobgp/v3/api"

	"bgp-rtbh/models"
	"bgp-rtbh/peers"
)

// AddBGPPeer adds a peer to the BGP server with appropriate policies
// FIX ROUTE LEAK: Uses RouteServer client mode + explicit AddPolicyAssignment
// instead of embedded ApplyPolicy which doesn't reliably filter locally-originated routes
func (m *BGPManager) AddBGPPeer(p peers.PeerConfig) error {
	assignedPolicies := []*gobgpapi.Policy{}

	if len(p.RouteTypes) > 0 {
		for _, t := range p.RouteTypes {
			t = strings.TrimSpace(strings.ToLower(t))
			if t == "static" {
				assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-STATIC"})
			}
			if t == "dynamic" {
				assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-DYNAMIC"})
			}
			if t == "all" {
				assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-ALL"})
			}
		}
	} else {
		log.Printf("[GoBGP] Warning: Peer %s has no route_types. Defaulting to RTBH-DYNAMIC.", p.Address)
		assignedPolicies = append(assignedPolicies, &gobgpapi.Policy{Name: "RTBH-DYNAMIC"})
	}

	// Safety Net: Ensure DROP-ALL is always last
	safePolicies := make([]*gobgpapi.Policy, len(assignedPolicies))
	copy(safePolicies, assignedPolicies)
	safePolicies = append(safePolicies, &gobgpapi.Policy{Name: "DROP-ALL"})

	importPolicies := []*gobgpapi.Policy{{Name: "DROP-ALL"}}

	policyNames := make([]string, len(safePolicies))
	for i, pol := range safePolicies {
		policyNames[i] = pol.Name
	}
	log.Printf("[GoBGP] Assigning policies to %s: Export=%v, Import=[DROP-ALL]", p.Address, policyNames)

	// Step 1: Add peer as RouteServer client (enables per-peer RIB and policy evaluation)
	// Without RS-client mode, GoBGP may not apply per-peer export policies correctly
	// for locally-originated routes (AddPath). RS-client mode ensures each peer gets
	// its own ADJ-RIB-OUT filtered through its assigned export policies.
	// Note: Our export policy already sets NextHop to 192.0.2.1 via NexthopAction,
	// so RS-client's "don't auto-modify next-hop" behavior is not a problem.
	err := m.server.AddPeer(context.Background(), &gobgpapi.AddPeerRequest{
		Peer: &gobgpapi.Peer{
			Conf: &gobgpapi.PeerConf{
				NeighborAddress: p.Address,
				PeerAsn:         p.ASN,
			},
			AfiSafis: []*gobgpapi.AfiSafi{
				{
					Config: &gobgpapi.AfiSafiConfig{
						Family: &gobgpapi.Family{
							Afi:  gobgpapi.Family_AFI_IP,
							Safi: gobgpapi.Family_SAFI_UNICAST,
						},
						Enabled: true,
					},
				},
			},
			RouteServer: &gobgpapi.RouteServer{
				RouteServerClient: true,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("failed to add peer %s: %v", p.Address, err)
	}

	// Step 2: Assign Export Policy via explicit API call
	// This is more reliable than embedded ApplyPolicy for per-peer filtering
	err = m.server.AddPolicyAssignment(context.Background(), &gobgpapi.AddPolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:          p.Address,
			Direction:     gobgpapi.PolicyDirection_EXPORT,
			Policies:      safePolicies,
			DefaultAction: gobgpapi.RouteAction_REJECT,
		},
	})
	if err != nil {
		// Rollback: remove peer if policy assignment fails
		_ = m.server.DeletePeer(context.Background(), &gobgpapi.DeletePeerRequest{Address: p.Address})
		return fmt.Errorf("failed to set export policy for %s: %v", p.Address, err)
	}

	// Step 3: Assign Import Policy (reject all inbound routes)
	err = m.server.AddPolicyAssignment(context.Background(), &gobgpapi.AddPolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:          p.Address,
			Direction:     gobgpapi.PolicyDirection_IMPORT,
			Policies:      importPolicies,
			DefaultAction: gobgpapi.RouteAction_REJECT,
		},
	})
	if err != nil {
		log.Printf("[GoBGP] Warning: Failed to set import policy for %s: %v (peer still added)", p.Address, err)
	}

	return nil
}

// RemoveBGPPeer removes a peer from the BGP server
func (m *BGPManager) RemoveBGPPeer(address string) error {
	// Clean up both export and import policy assignments
	_ = m.server.DeletePolicyAssignment(context.Background(), &gobgpapi.DeletePolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:      address,
			Direction: gobgpapi.PolicyDirection_EXPORT,
		},
	})
	_ = m.server.DeletePolicyAssignment(context.Background(), &gobgpapi.DeletePolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:      address,
			Direction: gobgpapi.PolicyDirection_IMPORT,
		},
	})

	return m.server.DeletePeer(context.Background(), &gobgpapi.DeletePeerRequest{
		Address: address,
	})
}

// GetPeerStats returns session statistics for all peers
func (m *BGPManager) GetPeerStats() map[string]models.PeerStats {
	stats := make(map[string]models.PeerStats)
	err := m.server.ListPeer(context.Background(), &gobgpapi.ListPeerRequest{}, func(peer *gobgpapi.Peer) {
		if peer == nil || peer.Conf == nil {
			return
		}

		s := models.PeerStats{
			SessionState: "IDLE",
			Uptime:       "-",
			Downtime:     "-",
			RouterID:     "-",
		}

		if peer.State != nil {
			s.SessionState = peer.State.SessionState.String()
			s.RouterID = peer.State.RouterId

			if peer.State.SessionState == gobgpapi.PeerState_ESTABLISHED {
				if peer.Timers != nil && peer.Timers.State != nil && peer.Timers.State.Uptime != nil {
					t := time.Unix(peer.Timers.State.Uptime.Seconds, 0)
					s.Uptime = time.Since(t).Round(time.Second).String()
				}
			} else {
				if peer.Timers != nil && peer.Timers.State != nil && peer.Timers.State.Downtime != nil {
					t := time.Unix(peer.Timers.State.Downtime.Seconds, 0)
					s.Downtime = time.Since(t).Round(time.Second).String()
				}
			}
		}

		s.Received = m.countPeerPrefixes(peer.Conf.NeighborAddress, gobgpapi.TableType_ADJ_IN)
		s.Advertised = m.countPeerPrefixes(peer.Conf.NeighborAddress, gobgpapi.TableType_ADJ_OUT)

		stats[peer.Conf.NeighborAddress] = s
	})
	if err != nil {
		log.Printf("Failed to list BGP peers: %v", err)
	}
	return stats
}

// countPeerPrefixes counts non-withdrawn prefixes for a peer in a given table
func (m *BGPManager) countPeerPrefixes(address string, tableType gobgpapi.TableType) uint32 {
	var count uint32
	err := m.server.ListPath(context.Background(), &gobgpapi.ListPathRequest{
		TableType: tableType,
		Name:      address,
		Family: &gobgpapi.Family{
			Afi:  gobgpapi.Family_AFI_IP,
			Safi: gobgpapi.Family_SAFI_UNICAST,
		},
	}, func(dst *gobgpapi.Destination) {
		if dst == nil {
			return
		}
		for _, path := range dst.Paths {
			if !path.IsWithdraw {
				count++
			}
		}
	})
	if err != nil {
		// Ignore (table may not be ready)
	}
	return count
}

// CountAdvertisedByRouteTypes calculates advertised count based on route type filters
func (m *BGPManager) CountAdvertisedByRouteTypes(routeTypes []string) uint32 {
	m.mu.RLock()
	total := len(m.blacklisted)
	m.mu.RUnlock()

	m.dynamicMu.RLock()
	dynamic := len(m.dynamicRoutes)
	m.dynamicMu.RUnlock()

	staticCount := total - dynamic
	if staticCount < 0 {
		staticCount = 0
	}

	if len(routeTypes) == 0 {
		return uint32(total)
	}

	includeAll := false
	includeStatic := false
	includeDynamic := false
	for _, rt := range routeTypes {
		switch strings.ToLower(strings.TrimSpace(rt)) {
		case "all":
			includeAll = true
		case "static":
			includeStatic = true
		case "dynamic":
			includeDynamic = true
		}
	}

	if includeAll {
		return uint32(total)
	}

	count := 0
	if includeStatic {
		count += staticCount
	}
	if includeDynamic {
		count += dynamic
	}
	return uint32(count)
}
