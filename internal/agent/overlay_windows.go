// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

//go:build windows

package agent

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

var overlayState struct {
	sync.Mutex
	last string
	at   time.Time
}

// EnsureOverlay sets up the pqmesh adapter (idempotent):
//
//   - the overlay address, with the overlay range's prefix length;
//   - permanent ARP entries for the gateway (the control node's overlay
//     address) and every peer. Nothing answers ARP on a loopback adapter, and
//     Windows routes around a next hop whose ARP entry is "Unreachable": it
//     would send overlay traffic out of the default route, unencrypted and
//     from the wrong source address;
//   - routes for the overlay range and every subnet route the netmap allows,
//     via that gateway, so traffic with no tunnel ends at the adapter (fail
//     closed) and traffic with one matches its IPsec policy;
//   - split DNS: NRPT rules (comment "pqmesh") for the netmap's domains.
//
// Starting PowerShell costs ~0.5 s of CPU, so an unchanged state is checked
// again only every 30 s.
func EnsureOverlay(m *netmap.NetMap) error {
	script, err := overlayScript(withoutLocal(m, localPrefixes()))
	if err != nil {
		return err
	}
	overlayState.Lock()
	defer overlayState.Unlock()
	if script == overlayState.last && time.Since(overlayState.at) < 30*time.Second {
		return nil
	}
	if _, err := powershell(script); err != nil {
		return err
	}
	overlayState.last, overlayState.at = script, time.Now()
	return nil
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

// localPrefixes lists the IPv4/IPv6 networks of this device's other
// interfaces (not the pqmesh adapter, not loopback).
func localPrefixes() []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Name == AdapterName || ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok || ip.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := n.Mask.Size()
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
		}
	}
	return out
}
