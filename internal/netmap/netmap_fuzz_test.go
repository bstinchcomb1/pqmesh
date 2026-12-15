// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package netmap

import (
	"encoding/json"
	"testing"
)

// A netmap arrives over the tunnel from the control server; whatever it
// holds, Validate must not panic.
func FuzzNetMapValidate(f *testing.F) {
	f.Add([]byte(`{"version":1,"self":{"name":"a","overlay_ip":"100.96.0.2","subject":"CN=a"},"ca_pem":"x",
		"peers":[{"name":"b","overlay_ip":"100.96.0.3","subject":"CN=b","ports":{"to":["tcp/22"]}}],"overlay_cidr":"100.96.0.0/12"}`))
	f.Add([]byte(`{"self":{"name":"A"},"peers":[{"ports":{}}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var m NetMap
		if json.Unmarshal(b, &m) == nil {
			_ = m.Validate()
		}
	})
}
