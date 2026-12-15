# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
#
# pqmesh for Windows (EXPERIMENTAL): install, check the FIPS provider, create
# the pqmesh network adapter and this device's key. It stops and disables
# Windows' own IKE service (IKEEXT): charon needs UDP 500/4500. Run in an elevated
# PowerShell from the unpacked bundle:
#
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Name win-desktop -Join <token>
#
# With -Join (a token from 'pqmesh-control authkey --create') the device enrols
# itself; without it, enrol on the control node by hand (docs/WINDOWS.md).
# Then run start.ps1.
param(
    [Parameter(Mandatory = $true)][string]$Name,
    [string]$Prefix = 'C:\pqmesh',
    # a join token from 'pqmesh-control authkey --create': enrol right away
    [string]$Join = ''
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $Prefix 'log\install.log'

# Logs are plain text (Add-Content; Tee-Object would write UTF-16). A copy goes
# to .\logs next to this script, which is readable without elevation.
function Log($line) { Add-Content -Path $log -Value $line -ErrorAction SilentlyContinue }
function Step($msg) { Write-Host ">>> $msg" -ForegroundColor Cyan; Log ">>> $msg" }
function Publish {
    New-Item -ItemType Directory -Force -Path (Join-Path $here 'logs') | Out-Null
    Copy-Item -Force $log (Join-Path $here 'logs') -ErrorAction SilentlyContinue
}
# Run a program, show and log its output (stdout and stderr), return its exit
# code. Windows PowerShell turns a native program's stderr into errors, which
# with 'Stop' would abort the script, so the preference is relaxed here only.
# A line from stderr arrives as an ErrorRecord: log its text only.
function Text($o) { if ($o -is [System.Management.Automation.ErrorRecord]) { $o.Exception.Message } else { "$o" } }
function Native {
    $ErrorActionPreference = 'Continue'
    $exe = $args[0]
    # always an array: splatting a lone string would pass no argument at all
    [string[]]$rest = @($args | Select-Object -Skip 1)
    & $exe @rest 2>&1 | ForEach-Object { $l = Text $_; Write-Host $l; Log $l }
    return $LASTEXITCODE
}
# Any failure: log it, copy the log out, stop.
trap { Log "FAILED: $_"; Publish; break }

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this from an elevated PowerShell (Run as administrator)'
}
if ($Prefix -ne 'C:\pqmesh') { throw 'only C:\pqmesh is supported for now (the OpenSSL build has that path compiled in)' }

New-Item -ItemType Directory -Force -Path "$Prefix\log", "$Prefix\etc" | Out-Null
Set-Content -Path $log -Value "pqmesh install $(Get-Date -Format o) on $([Environment]::OSVersion.VersionString)"

Step "copying files to $Prefix"
foreach ($d in 'bin', 'openssl', 'strongswan') {
    Copy-Item -Recurse -Force (Join-Path $here $d) $Prefix
}
Copy-Item -Force (Join-Path $here 'strongswan.conf') "$Prefix\strongswan\strongswan.conf"
Copy-Item -Force (Join-Path $here 'openssl.cnf') "$Prefix\openssl\ssl\openssl.cnf"
Copy-Item -Force (Join-Path $here 'start.ps1'), (Join-Path $here 'test.ps1') $Prefix
# charon-svc and openssl.exe load libcrypto from their own folder
Copy-Item -Force "$Prefix\openssl\bin\libcrypto-3-x64.dll" "$Prefix\strongswan\"
# only administrators may change the installation, the key and the logs
icacls $Prefix /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null  # Administrators, SYSTEM

Step 'FIPS provider: install and run its power-up self-tests (fipsinstall)'
$empty = New-TemporaryFile
$env:OPENSSL_CONF = $empty.FullName
if ((Native "$Prefix\openssl\bin\openssl.exe" 'fipsinstall' '-module' "$Prefix\openssl\lib\ossl-modules\fips.dll" '-out' "$Prefix\openssl\ssl\fipsmodule.cnf" '-self_test_onload') -ne 0) {
    throw 'fipsinstall failed: the FIPS provider did not pass its self-tests'
}
Remove-Item $empty
$env:OPENSSL_CONF = "$Prefix\openssl\ssl\openssl.cnf"
Native "$Prefix\openssl\bin\openssl.exe" 'list' '-providers' | Out-Null
$ErrorActionPreference = 'Continue'
& "$Prefix\openssl\bin\openssl.exe" genpkey -algorithm X25519 2>&1 | Out-Null
$x = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($x -eq 0) { throw 'X25519 worked: something other than the FIPS provider is active' }
Log 'X25519 refused (FIPS provider only): OK'

Step 'network adapter "pqmesh" (Microsoft KM-TEST Loopback Adapter)'
if ((Native "$Prefix\bin\pqmeshd.exe" 'install-adapter') -ne 0) { throw 'could not create the pqmesh adapter' }

Step "stopping Windows' own IKE service (IKEEXT), which holds UDP 500/4500"
Stop-Service -Name IKEEXT -Force -ErrorAction SilentlyContinue
Set-Service -Name IKEEXT -StartupType Disabled
Log "IKEEXT: $((Get-Service IKEEXT).Status) (re-enable: Set-Service IKEEXT -StartupType Manual)"

Step 'Windows Firewall: allow IKE/NAT-T (UDP 500, 4500) to charon-svc'
Get-NetFirewallRule -DisplayName 'pqmesh IKE' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'pqmesh IKE' -Direction Inbound -Protocol UDP -LocalPort 500, 4500 `
    -Program "$Prefix\strongswan\charon-svc.exe" -Action Allow | Out-Null

Step "this device's ML-DSA-87 key and certificate request (name: $Name)"
if (-not (Test-Path "$Prefix\etc\node.key")) {
    if ((Native "$Prefix\bin\pqmeshd.exe" 'keygen' '--dir' "$Prefix\etc" '--name' $Name) -ne 0) { throw 'keygen failed' }
} else { Log 'node.key exists: kept' }
# the request is public (no key in it): put a copy where it is easy to scp
Copy-Item -Force "$Prefix\etc\node.csr" (Join-Path $here "$Name.csr")

$ip = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4Address.IPAddress
Log "underlay address: $ip"
if ($Join) {
    Step "enrolling with the join token (device name: $Name)"
    $env:PQMESH_JOIN_TOKEN = $Join   # not on a command line
    $env:OPENSSL_CONF = "$Prefix\openssl\ssl\openssl.cnf"
    $env:PQMESH_OPENSSL = "$Prefix\openssl"
    $x = Native "$Prefix\bin\pqmeshd.exe" 'join' '--dir' "$Prefix\etc" '--name' $Name
    Remove-Item Env:\PQMESH_JOIN_TOKEN
    if ($x -ne 0) { throw 'join failed (see the message above)' }
    Step 'done'
    Publish
    Write-Host "`nEnrolled. Start pqmesh: powershell -ExecutionPolicy Bypass -File $Prefix\start.ps1`nLog: $log"
    return
}
Step 'done'
Publish
Write-Host @"

Next, enrol this device on the control node (docs/WINDOWS.md):
  1. scp "$(Join-Path $here "$Name.csr")" USER@CONTROL:$Name.csr
  2. on the control node: pqmesh-control sign --csr $Name.csr --name $Name --endpoint $ip
  3. copy the issued $Name.netmap.json back here as $Prefix\etc\netmap.json
Then run start.ps1 (and test.ps1 in a second window). Log: $log
"@
