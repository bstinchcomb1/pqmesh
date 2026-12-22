// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package agent

import (
	"reflect"
	"testing"
	"time"
)

func TestDuplicates(t *testing.T) {
	peers := map[string]string{"pqmesh-dev-a": "dev-a", "pqmesh-dev-b": "dev-b"}
	old := 30 * time.Second
	crossed := func(conn string) []ikeSA {
		return []ikeSA{
			{Conn: conn, ID: "3", Initiator: true, Established: old},
			{Conn: conn, ID: "4", Initiator: false, Established: old},
		}
	}
	ids := func(sas []ikeSA) []string {
		var out []string
		for _, s := range sas {
			out = append(out, s.Conn+"#"+s.ID)
		}
		return out
	}
	for _, tc := range []struct {
		name string
		self string
		sas  []ikeSA
		want []string
	}{
		// dev-b has the larger name: it closes the one it started, dev-a nothing
		{"larger name closes its own", "dev-b", crossed("pqmesh-dev-a"), []string{"pqmesh-dev-a#3"}},
		{"smaller name keeps both", "dev-a", crossed("pqmesh-dev-b"), nil},
		{"one IKE_SA", "dev-b", crossed("pqmesh-dev-a")[:1], nil},
		{"two started by us (reauthentication)", "dev-b", []ikeSA{
			{Conn: "pqmesh-dev-a", ID: "3", Initiator: true, Established: old},
			{Conn: "pqmesh-dev-a", ID: "5", Initiator: true, Established: old},
		}, nil},
		{"too young: strongSwan may still settle it", "dev-b", []ikeSA{
			{Conn: "pqmesh-dev-a", ID: "3", Initiator: true, Established: old},
			{Conn: "pqmesh-dev-a", ID: "4", Initiator: false, Established: 5 * time.Second},
		}, nil},
		{"not established", "dev-b", []ikeSA{
			{Conn: "pqmesh-dev-a", ID: "3", Initiator: true, Established: old},
			{Conn: "pqmesh-dev-a", ID: "4", Initiator: false, Established: -1},
		}, nil},
		{"not a peer connection", "dev-z", crossed("pqmesh-mediation.control"), nil},
	} {
		if got := ids(duplicates(tc.self, peers, tc.sas)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: closes %v, want %v", tc.name, got, tc.want)
		}
	}
}
