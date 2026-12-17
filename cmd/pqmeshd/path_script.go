// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import "strings"

// pathScript returns PowerShell that adds dir to the system PATH (add) or
// removes it. It edits the raw registry value, so entries such as
// %SystemRoot%\system32 stay unexpanded (.NET's SetEnvironmentVariable would
// expand them), and drops any earlier copy of dir. Setting PQMESH_HOME through
// .NET last makes Windows tell running programs (Explorer) to reload the
// environment, so terminals opened afterwards find pqmeshd and pqverify.
func pathScript(dir, home string, add bool) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	flag, homeVal := "$false", "$null"
	if add {
		flag, homeVal = "$true", q(home)
	}
	return `$ErrorActionPreference = 'Stop'
$d = ` + q(dir) + `
$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
$p = [string]$k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$parts = @($p -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ne $d })
if (` + flag + `) { $parts += $d }
$new = $parts -join ';'
if ($new -ne $p) { $k.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString) }
$k.Close()
[Environment]::SetEnvironmentVariable('PQMESH_HOME', ` + homeVal + `, 'Machine')
`
}
