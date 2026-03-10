package bgp

import (
	"context"
	"log"
	"time"

	gobgpapi "github.com/osrg/gobgp/v3/api"

	"bgp-rtbh/models"
	"bgp-rtbh/peers"
)

// AddBGPPeer adds a peer to the BGP server — advertises ALL routes
func (m *BGPManager) AddBGPPeer(p peers.PeerConfig) error {
	log.Printf("[GoBGP] Adding peer %s (AS%d)", p.Address, p.ASN)

	return m.server.AddPeer(context.Background(), &gobgpapi.AddPeerRequest{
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
		},
	})
}

// RemoveBGPPeer removes a peer from the BGP server
func (m *BGPManager) RemoveBGPPeer(address string) error {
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
		log.Printf("[GoBGP] ListPath error for ADJ metrics: %v", err)
	}
	return count
}
