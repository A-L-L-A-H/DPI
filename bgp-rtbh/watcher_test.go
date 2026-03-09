package main

import (
	"context"
	"fmt"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/server"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestWatcher(t *testing.T) {
	// 1. Start BGP Server
	s := gobgp.NewBgpServer()
	go s.Serve()

	// 2. Start Global
	err := s.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{
			Asn:        65001,
			RouterId:   "1.1.1.1",
			ListenPort: -1, // Disable listener
		},
	})
	if err != nil {
		t.Fatalf("Failed to start BGP: %v", err)
	}

	// 3. Setup Watcher Channel
	pathCh := make(chan string, 10)
	
	go func() {
		err := s.WatchEvent(context.Background(), &gobgpapi.WatchEventRequest{
			Table: &gobgpapi.WatchEventRequest_Table{
				Filters: []*gobgpapi.WatchEventRequest_Table_Filter{
					{
						Type: gobgpapi.WatchEventRequest_Table_Filter_BEST,
					},
				},
			},
		}, func(r *gobgpapi.WatchEventResponse) {
			if table := r.GetTable(); table != nil {
				for _, path := range table.Paths {
					if path == nil || path.Nlri == nil {
						continue
					}
					
					// Same logic as main.go
					m, err := path.Nlri.UnmarshalNew()
					if err != nil {
						t.Logf("Failed to unmarshal: %v", err)
						continue
					}
					
					switch p := m.(type) {
					case *gobgpapi.IPAddressPrefix:
						prefix := fmt.Sprintf("%s/%d", p.Prefix, p.PrefixLen)
						t.Logf("Watcher detected: %s", prefix)
						pathCh <- prefix
					default:
						t.Logf("Unknown type: %T", m)
					}
				}
			}
		})
		if err != nil {
			t.Errorf("Watcher error: %v", err)
		}
	}()

	// Allow watcher to init
	time.Sleep(1 * time.Second)

	// 4. Inject Route
	cidr := "10.0.0.1/32"
	nlri, _ := anypb.New(&gobgpapi.IPAddressPrefix{
		Prefix:    "10.0.0.1",
		PrefixLen: 32,
	})
	
	nh, _ := anypb.New(&gobgpapi.NextHopAttribute{
		NextHop: "0.0.0.0",
	})
	origin, _ := anypb.New(&gobgpapi.OriginAttribute{
		Origin: 0,
	})
	
	_, err = s.AddPath(context.Background(), &gobgpapi.AddPathRequest{
		Path: &gobgpapi.Path{
			Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST},
			Nlri:   nlri,
			Pattrs: []*anypb.Any{nh, origin},
		},
	})
	if err != nil {
		t.Fatalf("Failed to add path: %v", err)
	}

	// 5. Verify
	select {
	case p := <-pathCh:
		if p != cidr {
			t.Errorf("Expected %s, got %s", cidr, p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Timeout waiting for watcher event")
	}
}
