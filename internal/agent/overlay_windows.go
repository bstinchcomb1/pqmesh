// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
)

// On Windows, strongSwan's IPsec backend (kernel-wfp: IPsec in the Windows
// kernel, configured through the Windows Filtering Platform) cannot assign
// addresses itself. pqmesh gives the overlay address to its own adapter, a
// Microsoft KM-TEST Loopback Adapter named "pqmesh" (in-box driver
// netloop.inf, created by `pqmeshd install-adapter`), and routes the overlay
// range to it. Traffic to a peer matches charon's tunnel-mode IPsec policy
// and leaves encrypted; anything else sent into the overlay ends at the
// loopback adapter, which delivers nothing: the overlay fails closed.

func powershell(script string) (string, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("powershell: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// EnsureOverlay puts the overlay address on the pqmesh adapter and routes
// the overlay range to it (idempotent).
func EnsureOverlay(m *netmap.NetMap) error {
	ip := m.Self.OverlayIP.String()
	cidr := m.OverlayCIDR.String()
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$a = Get-NetAdapter -Name '%[1]s' -ErrorAction SilentlyContinue
if (-not $a) { throw "no network adapter named %[1]s: run 'pqmeshd install-adapter' (as administrator)" }
if ($a.Status -ne 'Up') { Enable-NetAdapter -Name '%[1]s' -Confirm:$false }
$have = Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
foreach ($h in $have) { if ($h.IPAddress -ne '%[2]s') { Remove-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $h.IPAddress -Confirm:$false } }
if (-not ($have | Where-Object { $_.IPAddress -eq '%[2]s' })) {
  New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress '%[2]s' -PrefixLength 32 -PolicyStore ActiveStore | Out-Null
}
if ('%[3]s' -ne 'invalid Prefix') {
  if (-not (Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '%[3]s' -ErrorAction SilentlyContinue)) {
    New-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '%[3]s' -NextHop 0.0.0.0 -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
  }
}
Set-DnsClient -InterfaceIndex $a.ifIndex -RegisterThisConnectionsAddress $false -ErrorAction SilentlyContinue`, AdapterName, ip, cidr)
	_, err := powershell(script)
	return err
}

// SetupAPI, for creating the loopback adapter the way devcon does.
var (
	setupapi                              = syscall.NewLazyDLL("setupapi.dll")
	newdev                                = syscall.NewLazyDLL("newdev.dll")
	procSetupDiGetINFClassW               = setupapi.NewProc("SetupDiGetINFClassW")
	procSetupDiCreateDeviceInfoList       = setupapi.NewProc("SetupDiCreateDeviceInfoList")
	procSetupDiCreateDeviceInfoW          = setupapi.NewProc("SetupDiCreateDeviceInfoW")
	procSetupDiSetDeviceRegistryPropertyW = setupapi.NewProc("SetupDiSetDeviceRegistryPropertyW")
	procSetupDiCallClassInstaller         = setupapi.NewProc("SetupDiCallClassInstaller")
	procSetupDiDestroyDeviceInfoList      = setupapi.NewProc("SetupDiDestroyDeviceInfoList")
	procUpdateDriverForPlugAndPlayDevices = newdev.NewProc("UpdateDriverForPlugAndPlayDevicesW")
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type spDevinfoData struct {
	cbSize    uint32
	classGUID guid
	devInst   uint32
	reserved  uintptr
}

const (
	dicdGenerateID    = 0x1
	spdrpHardwareID   = 0x1
	difRegisterDevice = 0x19
	installflagForce  = 0x1
	loopbackHWID      = "*MSLOOP"
	invalidHandle     = ^uintptr(0)
)

// InstallAdapter creates the pqmesh loopback adapter (administrator only).
// It does nothing if the adapter already exists.
func InstallAdapter() error {
	if out, err := powershell(fmt.Sprintf(`if (Get-NetAdapter -Name '%s' -ErrorAction SilentlyContinue) { 'present' }`, AdapterName)); err == nil && out == "present" {
		return nil
	}
	before, err := loopbackIndexes()
	if err != nil {
		return err
	}
	inf := filepath.Join(os.Getenv("WINDIR"), "INF", "netloop.inf")
	infW, _ := syscall.UTF16PtrFromString(inf)
	var cls guid
	var clsName [256]uint16
	if r, _, e := procSetupDiGetINFClassW.Call(uintptr(unsafe.Pointer(infW)), uintptr(unsafe.Pointer(&cls)),
		uintptr(unsafe.Pointer(&clsName[0])), uintptr(len(clsName)), 0); r == 0 {
		return fmt.Errorf("SetupDiGetINFClass(%s): %v", inf, e)
	}
	devs, _, e := procSetupDiCreateDeviceInfoList.Call(uintptr(unsafe.Pointer(&cls)), 0)
	if devs == invalidHandle {
		return fmt.Errorf("SetupDiCreateDeviceInfoList: %v", e)
	}
	defer procSetupDiDestroyDeviceInfoList.Call(devs)
	di := spDevinfoData{}
	di.cbSize = uint32(unsafe.Sizeof(di))
	if r, _, e := procSetupDiCreateDeviceInfoW.Call(devs, uintptr(unsafe.Pointer(&clsName[0])), uintptr(unsafe.Pointer(&cls)),
		0, 0, dicdGenerateID, uintptr(unsafe.Pointer(&di))); r == 0 {
		return fmt.Errorf("SetupDiCreateDeviceInfo: %v", e)
	}
	// REG_MULTI_SZ: the string, its NUL and a final NUL. (syscall.StringToUTF16
	// panics on an embedded NUL, so build it by hand.)
	hwid := append(utf16.Encode([]rune(loopbackHWID)), 0, 0)
	if r, _, e := procSetupDiSetDeviceRegistryPropertyW.Call(devs, uintptr(unsafe.Pointer(&di)), spdrpHardwareID,
		uintptr(unsafe.Pointer(&hwid[0])), uintptr(len(hwid)*2)); r == 0 {
		return fmt.Errorf("SetupDiSetDeviceRegistryProperty: %v", e)
	}
	if r, _, e := procSetupDiCallClassInstaller.Call(difRegisterDevice, devs, uintptr(unsafe.Pointer(&di))); r == 0 {
		return fmt.Errorf("SetupDiCallClassInstaller(DIF_REGISTERDEVICE): %v (run as administrator)", e)
	}
	hw, _ := syscall.UTF16PtrFromString(loopbackHWID)
	var reboot int32
	if r, _, e := procUpdateDriverForPlugAndPlayDevices.Call(0, uintptr(unsafe.Pointer(hw)), uintptr(unsafe.Pointer(infW)),
		installflagForce, uintptr(unsafe.Pointer(&reboot))); r == 0 {
		return fmt.Errorf("UpdateDriverForPlugAndPlayDevices: %v", e)
	}
	// The new adapter takes a moment to show up; then give it its name.
	for i := 0; i < 40; i++ {
		after, err := loopbackIndexes()
		if err != nil {
			return err
		}
		for idx := range after {
			if !before[idx] {
				_, err := powershell(fmt.Sprintf(`Get-NetAdapter -InterfaceIndex %s | Rename-NetAdapter -NewName '%s'`, idx, AdapterName))
				return err
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("the loopback adapter was installed but did not appear (a reboot may be needed); then rename it to " + AdapterName)
}

// loopbackIndexes returns the interface indexes of the Microsoft KM-TEST
// Loopback Adapters (component ID *msloop; the description can be localised).
func loopbackIndexes() (map[string]bool, error) {
	out, err := powershell(`Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.ComponentID -eq '*msloop' -or $_.InterfaceDescription -like '*KM-TEST Loopback*' } | ForEach-Object { $_.ifIndex }`)
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, l := range strings.Fields(out) {
		m[l] = true
	}
	return m, nil
}
