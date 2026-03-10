package bgp

import (
	"context"
	"fmt"
	"log"

	gobgpapi "github.com/osrg/gobgp/v3/api"

	"bgp-rtbh/models"
)

// addExportPolicy creates BGP defined sets and policies for RTBH route filtering
func (m *BGPManager) addExportPolicy() error {
	// 1. Create Defined Sets (Community Sets)
	sets := []*gobgpapi.DefinedSet{
		{
			DefinedType: gobgpapi.DefinedType_COMMUNITY,
			Name:        "set-static",
			List:        []string{"65535:100"},
		},
		{
			DefinedType: gobgpapi.DefinedType_COMMUNITY,
			Name:        "set-dynamic",
			List:        []string{"65535:200"},
		},
		{
			DefinedType: gobgpapi.DefinedType_COMMUNITY,
			Name:        "set-all",
			List:        []string{"65535:100", "65535:200"},
		},
	}

	for _, s := range sets {
		_ = m.server.DeleteDefinedSet(context.Background(), &gobgpapi.DeleteDefinedSetRequest{DefinedSet: s, All: false})
		if err := m.server.AddDefinedSet(context.Background(), &gobgpapi.AddDefinedSetRequest{DefinedSet: s}); err != nil {
			log.Printf("[GoBGP-Error] DefinedSet %s add result: %v", s.Name, err)
			return fmt.Errorf("critical: failed to add defined set %s: %v", s.Name, err)
		}
	}

	// 2. Define Statements
	createStmt := func(name string, setName string) *gobgpapi.Statement {
		return &gobgpapi.Statement{
			Name: name,
			Conditions: &gobgpapi.Conditions{
				CommunitySet: &gobgpapi.MatchSet{
					Type: gobgpapi.MatchSet_ANY,
					Name: setName,
				},
			},
			Actions: &gobgpapi.Actions{
				Nexthop: &gobgpapi.NexthopAction{
					Address: models.BlackholeNextHop,
				},
				RouteAction: gobgpapi.RouteAction_ACCEPT,
			},
		}
	}

	createDropStmt := func() *gobgpapi.Statement {
		return &gobgpapi.Statement{
			Name: "stmt-drop-all",
			Actions: &gobgpapi.Actions{
				RouteAction: gobgpapi.RouteAction_REJECT,
			},
		}
	}

	// 3. Create Policies
	policies := []struct {
		Name string
		Stmt *gobgpapi.Statement
	}{
		{"RTBH-STATIC", createStmt("match-static", "set-static")},
		{"RTBH-DYNAMIC", createStmt("match-dynamic", "set-dynamic")},
		{"RTBH-ALL", createStmt("match-all", "set-all")},
		{"DROP-ALL", createDropStmt()},
	}

	for _, p := range policies {
		_ = m.server.DeletePolicy(context.Background(), &gobgpapi.DeletePolicyRequest{Policy: &gobgpapi.Policy{Name: p.Name}, All: false})

		policy := &gobgpapi.Policy{
			Name:       p.Name,
			Statements: []*gobgpapi.Statement{p.Stmt},
		}
		if err := m.server.AddPolicy(context.Background(), &gobgpapi.AddPolicyRequest{Policy: policy}); err != nil {
			log.Printf("[GoBGP-Error] Policy %s add result: %v", p.Name, err)
			return fmt.Errorf("critical: failed to add policy %s: %v", p.Name, err)
		}
		log.Printf("[GoBGP] Policy added: %s", p.Name)
	}
	return nil
}
