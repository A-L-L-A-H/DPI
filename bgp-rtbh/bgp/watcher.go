package bgp

import (
	"context"
	"fmt"
	"log"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// startRouteWatcher monitors BGP route table changes for debugging
func (m *BGPManager) startRouteWatcher() {
	go func() {
		err := m.server.WatchEvent(context.Background(), &gobgpapi.WatchEventRequest{
			Table: &gobgpapi.WatchEventRequest_Table{
				Filters: []*gobgpapi.WatchEventRequest_Table_Filter{
					{
						Type: gobgpapi.WatchEventRequest_Table_Filter_BEST,
					},
				},
			},
		}, func(r *gobgpapi.WatchEventResponse) {
			if t := r.GetTable(); t != nil {
				for _, path := range t.Paths {
					if path == nil || path.Nlri == nil {
						continue
					}

					var prefix string
					// FIX: Renamed from "m" to "msg" to avoid shadowing the BGPManager receiver
					msg, err := path.Nlri.UnmarshalNew()
					if err != nil {
						continue
					}

					switch p := msg.(type) {
					case *gobgpapi.IPAddressPrefix:
						prefix = fmt.Sprintf("%s/%d", p.Prefix, p.PrefixLen)
					default:
						continue
					}

					if path.IsWithdraw {
						log.Printf("[Watcher] Route Withdrawn: %s", prefix)
					} else {
						nh := getNextHop(path)
						log.Printf("[Watcher] Best Path Updated: %s (NextHop: %s)", prefix, nh)
					}
				}
			}
		})
		if err != nil {
			log.Printf("[Watcher] Error: %v", err)
		}
	}()
}

// getNextHop extracts the next-hop attribute from a BGP path
func getNextHop(path *gobgpapi.Path) string {
	for _, attr := range path.Pattrs {
		var nh gobgpapi.NextHopAttribute
		if err := anypb.UnmarshalTo(attr, &nh, proto.UnmarshalOptions{}); err == nil {
			return nh.NextHop
		}
	}
	return "unknown"
}
