# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# pqmesh for Windows (EXPERIMENTAL): start charon-svc (in its own console
# window) and the pqmesh agent (in this one). Elevated PowerShell:
#
#   powershell -ExecutionPolicy Bypass -File C:\pqmesh\start.ps1
#
# (install.ps1 copies it there; running it from the unpacked bundle works too.)
# Ctrl+C stops the agent; close the charon window to stop charon.
$ErrorActionPreference = 'Stop'
$Prefix = 'C:\pqmesh'
if (-not (Test-Path "$Prefix\etc\netmap.json")) { throw "no $Prefix\etc\netmap.json: enrol this device first (docs/WINDOWS.md)" }
$env:OPENSSL_CONF = "$Prefix\openssl\ssl\openssl.cnf"
$env:PQMESH_OPENSSL = "$Prefix\openssl"

if (-not (Get-Process charon-svc -ErrorAction SilentlyContinue)) {
    Write-Host '>>> starting charon-svc (IKE daemon) in a new window'
    Start-Process -FilePath "$Prefix\strongswan\charon-svc.exe" -WorkingDirectory "$Prefix\strongswan"
}
for ($i = 0; $i -lt 50; $i++) {
    if ((Test-NetConnection -ComputerName 127.0.0.1 -Port 4502 -WarningAction SilentlyContinue).TcpTestSucceeded) { break }
    Start-Sleep -Milliseconds 300
}
$agentLog = "$Prefix\log\pqmeshd.log"
Write-Host ">>> starting the pqmesh agent (Ctrl+C to stop); log: $agentLog"
Set-Content -Path $agentLog -Value "pqmeshd started $(Get-Date -Format o)"
$ErrorActionPreference = 'Continue'   # the agent logs to stderr
# plain-text log (Tee-Object would write UTF-16 in Windows PowerShell)
& "$Prefix\bin\pqmeshd.exe" up --dir "$Prefix\etc" --auto-endpoints 2>&1 | ForEach-Object {
    $l = if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" }
    Write-Host $l; Add-Content -Path $agentLog -Value $l -ErrorAction SilentlyContinue
}
