// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import "testing"

// A node reports its endpoints and whether it can be hole-punched; either may
// be absent (an older agent, or a node with nothing to report but the
// capability), which leaves what the control server has.
func TestReportMediation(t *testing.T) {
	s := mesh(t)
	if _, err := s.SetEndpoints("og-1", []string{"198.51.100.4"}); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	v := s.Version
	if err := s.UpdateEndpoints("og-1", nil, &yes); err != nil {
		t.Fatal(err)
	}
	n := s.Nodes["og-1"]
	if !n.Mediation || len(n.Endpoints) != 1 || n.Endpoints[0] != "198.51.100.4" {
		t.Fatalf("after reporting the capability only: mediation=%v endpoints=%v", n.Mediation, n.Endpoints)
	}
	if s.Version == v {
		t.Error("netmap version not bumped")
	}
	// an older agent: endpoints only
	if err := s.UpdateEndpoints("og-1", []string{"10.0.0.4"}, nil); err != nil {
		t.Fatal(err)
	}
	if n := s.Nodes["og-1"]; !n.Mediation || n.Endpoints[0] != "10.0.0.4" {
		t.Fatalf("after an endpoints-only report: mediation=%v endpoints=%v", n.Mediation, n.Endpoints)
	}
	v = s.Version
	if err := s.UpdateEndpoints("og-1", []string{"10.0.0.4"}, &yes); err != nil {
		t.Fatal(err)
	}
	if s.Version != v {
		t.Error("netmap version bumped without a change")
	}
	if err := s.UpdateEndpoints("og-1", nil, &no); err != nil || s.Nodes["og-1"].Mediation {
		t.Fatalf("capability not withdrawn (err %v)", err)
	}
	// peers see it
	if err := s.UpdateEndpoints("og-1", nil, &yes); err != nil {
		t.Fatal(err)
	}
	if err := s.AddACL(ACL{Src: []string{"*"}, Dst: []string{"*"}}); err != nil {
		t.Fatal(err)
	}
	m, err := s.NetMapFor("srv-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range m.Peers {
		if p.Name == "og-1" && !p.Mediation {
			t.Error("srv-1's netmap does not show og-1's capability")
		}
	}
}
