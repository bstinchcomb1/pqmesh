# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# pqmesh for Windows: check the services, the tunnel to the control node and
# collect everything into C:\pqmesh\log\test.log. Run in an elevated
# PowerShell once the device is signed in. When run from another folder,
# test.log, charon.log and pqmeshd.log are also copied to .\logs there, which
# can be read without elevation.
$Prefix = 'C:\pqmesh'
$out = "$Prefix\log\test.log"
$env:OPENSSL_CONF = "$Prefix\openssl\ssl\openssl.cnf"
$env:PQMESH_OPENSSL = "$Prefix\openssl"
# plain-text log (Tee-Object would write UTF-16 in Windows PowerShell)
# (a line from stderr arrives as an ErrorRecord: log its text only)
function Out-Log { process { $l = if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" }; Write-Host $l; Add-Content -Path $out -Value $l } }
function Section($t) { "`n===== $t =====" | Out-Log }
# always pass an array: splatting a lone string would pass no argument at all
function Run { $ErrorActionPreference = 'Continue'; $exe = $args[0]; [string[]]$rest = @($args | Select-Object -Skip 1); & $exe @rest 2>&1 | Out-Log }

"pqmesh Windows test $(Get-Date -Format o) on $([Environment]::OSVersion.VersionString)" | Set-Content $out
Section 'services and status'
Get-Service pqmesh, pqmesh-charon -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize | Out-String -Stream | Out-Log
Run "$Prefix\bin\pqmeshd.exe" status
Get-Process pqmesh-tray -ErrorAction SilentlyContinue | Format-Table Id, SessionId, Path -AutoSize | Out-String -Stream | Out-Log
if (-not (Test-Path "$Prefix\etc\netmap.json")) { 'not enrolled yet: sign in from the tray icon first' | Out-Log; exit 1 }
$nm = Get-Content -Raw "$Prefix\etc\netmap.json" | ConvertFrom-Json
$me = $nm.self.overlay_ip; $ctl = $nm.control_overlay_ip
$port = if ($nm.control_port) { $nm.control_port } else { 8080 }
Section "overlay $me -> control $ctl"
Get-NetAdapter -Name pqmesh -ErrorAction SilentlyContinue | Format-List Name, InterfaceDescription, Status, ifIndex | Out-String -Stream | Out-Log
Get-NetIPAddress -InterfaceAlias pqmesh -ErrorAction SilentlyContinue | Format-Table IPAddress, PrefixLength, SkipAsSource -AutoSize | Out-String -Stream | Out-Log
Get-NetRoute -DestinationPrefix $nm.overlay_cidr -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String -Stream | Out-Log
Section 'routing: how Windows reaches the control node'
Get-NetIPAddress -InterfaceAlias pqmesh -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-List IPAddress, AddressState, SkipAsSource, PrefixOrigin | Out-String -Stream | Out-Log
Get-NetIPInterface -InterfaceAlias pqmesh -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-List Forwarding, WeakHostSend, WeakHostReceive, ConnectionState, InterfaceMetric, NlMtu | Out-String -Stream | Out-Log
try { Find-NetRoute -RemoteIPAddress $ctl -ErrorAction Stop | Format-List IPAddress, InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric | Out-String -Stream | Out-Log }
catch { "Find-NetRoute: $($_.Exception.Message)" | Out-Log }
Get-NetIPInterface -AddressFamily IPv4 | Where-Object Forwarding -eq Enabled | Format-Table InterfaceAlias, Forwarding -AutoSize | Out-String -Stream | Out-Log
Run route print -4
Section 'TCP to the control API: Windows-chosen source vs the overlay address'
function TcpTest($src) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        if ($src) { $c.Client.Bind((New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($src)), 0)) }
        $t = $c.ConnectAsync($ctl, [int]$port)
        if ($t.Wait(5000) -and $c.Connected) { "connected from $($c.Client.LocalEndPoint)" } else { 'timed out (5 s)' }
    } catch { "failed: $($_.Exception.InnerException.Message) $($_.Exception.Message)" } finally { $c.Close() }
}
"default source:  $(TcpTest $null)" | Out-Log
"source $($me): $(TcpTest $me)" | Out-Log
Section 'ping the control node, Windows-chosen source'
Run ping -n 2 $ctl
Section 'ping the control node over the tunnel'
Run ping -n 4 -S $me $ctl
Section 'agent status'
Run "$Prefix\bin\pqmeshd.exe" status --dir "$Prefix\etc"
Section 'swanctl --list-sas'
Run "$Prefix\strongswan\swanctl.exe" --uri tcp://127.0.0.1:4502 --list-sas
Section 'swanctl --list-pols'
Run "$Prefix\strongswan\swanctl.exe" --uri tcp://127.0.0.1:4502 --list-pols
Section "control API over the tunnel (port $port)"
try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 "http://$($ctl):$($port)/healthz").Content | Out-Log }
catch { "control API: $($_.Exception.Message)" | Out-Log }
Section 'pqverify'
Run "$Prefix\bin\pqverify.exe" --vici tcp://127.0.0.1:4502
Section 'last 200 lines of charon.log'
Get-Content "$Prefix\log\charon.log" -Tail 200 -ErrorAction SilentlyContinue | Add-Content $out
Section 'last 50 lines of pqmeshd.log'
Get-Content "$Prefix\log\pqmeshd.log" -Tail 50 -ErrorAction SilentlyContinue | Add-Content $out
Write-Host "`nwrote $out"
if ($PSScriptRoot -and $PSScriptRoot -ne $Prefix) {
    $copy = Join-Path $PSScriptRoot 'logs'
    New-Item -ItemType Directory -Force -Path $copy | Out-Null
    foreach ($f in 'test.log', 'charon.log', 'pqmeshd.log') {
        Copy-Item -Force "$Prefix\log\$f" $copy -ErrorAction SilentlyContinue
    }
    Write-Host "copied the logs to $copy"
}
