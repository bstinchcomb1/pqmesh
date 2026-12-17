// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"strings"
	"testing"
)

func TestPathScript(t *testing.T) {
	add := pathScript(`C:\pqmesh\bin`, `C:\pqmesh`, true)
	for _, want := range []string{
		`$d = 'C:\pqmesh\bin'`,
		"DoNotExpandEnvironmentNames", // %SystemRoot% entries stay as they are
		"RegistryValueKind]::ExpandString",
		"if ($true) { $parts += $d }",
		`SetEnvironmentVariable('PQMESH_HOME', 'C:\pqmesh', 'Machine')`,
	} {
		if !strings.Contains(add, want) {
			t.Errorf("add script lacks %q:\n%s", want, add)
		}
	}
	rm := pathScript(`C:\pqmesh\bin`, `C:\pqmesh`, false)
	if !strings.Contains(rm, "if ($false)") || !strings.Contains(rm, "'PQMESH_HOME', $null,") {
		t.Errorf("remove script:\n%s", rm)
	}
	// a quote in the path cannot end the PowerShell string
	if s := pathScript(`C:\it's`, `C:\x`, true); !strings.Contains(s, `$d = 'C:\it''s'`) {
		t.Errorf("quote not escaped:\n%s", s)
	}
}
