package bgp

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	"google.golang.org/protobuf/types/known/anypb"

	"bgp-rtbh/feeds"
	"bgp-rtbh/models"
)

// feedRouteTracker tracks which prefixes are announced per feed
type feedRouteTracker struct {
	mu     sync.RWMutex
	routes map[string]map[string]bool // feedID -> set of prefixes
}

func newFeedRouteTracker() *feedRouteTracker {
	return &feedRouteTracker{
		routes: make(map[string]map[string]bool),
	}
}

func (t *feedRouteTracker) add(feedID, prefix string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.routes[feedID] == nil {
		t.routes[feedID] = make(map[string]bool)
	}
	t.routes[feedID][prefix] = true
}

func (t *feedRouteTracker) remove(feedID, prefix string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.routes[feedID] != nil {
		delete(t.routes[feedID], prefix)
		if len(t.routes[feedID]) == 0 {
			delete(t.routes, feedID)
		}
	}
}

func (t *feedRouteTracker) getPrefixes(feedID string) []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	result := []string{}
	for p := range t.routes[feedID] {
		result = append(result, p)
	}
	return result
}

func (t *feedRouteTracker) removeFeed(feedID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.routes, feedID)
}

func (t *feedRouteTracker) hasOtherFeed(excludeFeedID, prefix string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for id, prefixes := range t.routes {
		if id == excludeFeedID {
			continue
		}
		if prefixes[prefix] {
			return true
		}
	}
	return false
}

// AnnounceFeedRoutes announces all prefixes in a feed with custom next-hop and community
func (m *BGPManager) AnnounceFeedRoutes(feed feeds.Feed) error {
	if !feed.Active {
		return nil
	}

	var communities []uint32
	if feed.Community != "" {
		comm, err := models.ParseCommunity(feed.Community)
		if err != nil {
			log.Printf("[Feed] Warning: invalid community %q for feed %s: %v", feed.Community, feed.Name, err)
		} else {
			communities = append(communities, comm)
		}
	}

	nextHop := feed.NextHop
	if nextHop == "" {
		nextHop = models.LocalNextHop
	}

	var lastErr error
	for _, prefix := range feed.Prefixes {
		cidr, err := models.NormalizeCIDR(prefix)
		if err != nil {
			log.Printf("[Feed] Skipping invalid prefix %s in feed %s: %v", prefix, feed.Name, err)
			continue
		}

		if err := m.announceFeedPrefix(cidr, nextHop, communities); err != nil {
			log.Printf("[Feed] Failed to announce %s from feed %s: %v", cidr, feed.Name, err)
			lastErr = err
			continue
		}

		m.feedTracker.add(feed.ID, cidr)
		log.Printf("[Feed] Announced %s (Feed: %s, NH: %s)", cidr, feed.Name, nextHop)
	}

	if lastErr != nil {
		return fmt.Errorf("some prefixes failed to announce: %v", lastErr)
	}
	return nil
}

// WithdrawFeedRoutes withdraws all prefixes from a feed
func (m *BGPManager) WithdrawFeedRoutes(feed feeds.Feed) error {
	prefixes := m.feedTracker.getPrefixes(feed.ID)
	m.feedTracker.removeFeed(feed.ID)
	var lastErr error
	for _, cidr := range prefixes {
		if m.IsBlacklisted(cidr) || m.feedTracker.hasOtherFeed(feed.ID, cidr) {
			continue
		}
		if err := m.withdrawPrefix(cidr); err != nil {
			log.Printf("[Feed] Failed to withdraw %s from feed %s: %v", cidr, feed.Name, err)
			lastErr = err
			continue
		}
		log.Printf("[Feed] Withdrawn %s (Feed: %s)", cidr, feed.Name)
	}

	if lastErr != nil {
		return fmt.Errorf("some prefixes failed to withdraw: %v", lastErr)
	}
	return nil
}

// announceFeedPrefix injects a single prefix with custom next-hop and communities
func (m *BGPManager) announceFeedPrefix(cidr, nextHop string, communities []uint32) error {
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
		return fmt.Errorf("failed to create NLRI: %v", err)
	}

	nh, err := anypb.New(&gobgpapi.NextHopAttribute{
		NextHop: nextHop,
	})
	if err != nil {
		return fmt.Errorf("failed to create NextHop attr: %v", err)
	}

	origin, err := anypb.New(&gobgpapi.OriginAttribute{
		Origin: 0,
	})
	if err != nil {
		return fmt.Errorf("failed to create Origin attr: %v", err)
	}

	attrs := []*anypb.Any{nh, origin}

	if len(communities) > 0 {
		commAttr, err := anypb.New(&gobgpapi.CommunitiesAttribute{
			Communities: communities,
		})
		if err != nil {
			return fmt.Errorf("failed to create Communities attr: %v", err)
		}
		attrs = append(attrs, commAttr)
	}

	_, err = m.server.AddPath(context.Background(), &gobgpapi.AddPathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
			Pattrs: attrs,
		},
	})
	return err
}

// withdrawPrefix removes a single prefix from the RIB
func (m *BGPManager) withdrawPrefix(cidr string) error {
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
