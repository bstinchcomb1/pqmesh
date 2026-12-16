// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// pqmesh-tray is the Windows notification-area app: one icon that shows
// whether this PC is connected, a switch to connect or disconnect, and
// "Sign in" for the first enrolment. Everything else is the administrator's.
// It talks to the pqmesh service through its local API and needs no
// elevation. Build with -ldflags=-H=windowsgui.
package main

import (
	"context"
	"fmt"
	"math"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/localapi"
	"github.com/bstinchcomb1/pqmesh/internal/version"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	pRegisterClassEx       = user32.NewProc("RegisterClassExW")
	pCreateWindowEx        = user32.NewProc("CreateWindowExW")
	pDefWindowProc         = user32.NewProc("DefWindowProcW")
	pGetMessage            = user32.NewProc("GetMessageW")
	pTranslateMessage      = user32.NewProc("TranslateMessage")
	pDispatchMessage       = user32.NewProc("DispatchMessageW")
	pPostQuitMessage       = user32.NewProc("PostQuitMessage")
	pPostMessage           = user32.NewProc("PostMessageW")
	pCreatePopupMenu       = user32.NewProc("CreatePopupMenu")
	pAppendMenu            = user32.NewProc("AppendMenuW")
	pTrackPopupMenu        = user32.NewProc("TrackPopupMenu")
	pDestroyMenu           = user32.NewProc("DestroyMenu")
	pGetCursorPos          = user32.NewProc("GetCursorPos")
	pSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	pMessageBox            = user32.NewProc("MessageBoxW")
	pRegisterWindowMessage = user32.NewProc("RegisterWindowMessageW")
	pGetSystemMetrics      = user32.NewProc("GetSystemMetrics")
	pCreateIconIndirect    = user32.NewProc("CreateIconIndirect")
	pOpenClipboard         = user32.NewProc("OpenClipboard")
	pCloseClipboard        = user32.NewProc("CloseClipboard")
	pEmptyClipboard        = user32.NewProc("EmptyClipboard")
	pGetClipboardData      = user32.NewProc("GetClipboardData")
	pSetClipboardData      = user32.NewProc("SetClipboardData")
	pShellNotifyIcon       = shell32.NewProc("Shell_NotifyIconW")
	pShellExecute          = shell32.NewProc("ShellExecuteW")
	pGlobalAlloc           = kernel32.NewProc("GlobalAlloc")
	pGlobalLock            = kernel32.NewProc("GlobalLock")
	pGlobalUnlock          = kernel32.NewProc("GlobalUnlock")
	pCreateMutex           = kernel32.NewProc("CreateMutexW")
	pCreateDIBSection      = gdi32.NewProc("CreateDIBSection")
	pCreateBitmap          = gdi32.NewProc("CreateBitmap")
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmContextMenu = 0x007B
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205
	wmApp         = 0x8000
	wmTray        = wmApp + 1
	wmRefresh     = wmApp + 2

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2
	nifMsg    = 0x1
	nifIcon   = 0x2
	nifTip    = 0x4
	nifInfo   = 0x10

	mfString    = 0x0
	mfGrayed    = 0x1
	mfChecked   = 0x8
	mfSeparator = 0x800
	tpmReturn   = 0x100
	tpmRight    = 0x2

	mbOK      = 0x0
	mbWarn    = 0x30
	mbInfo    = 0x40
	mbForeGnd = 0x10000

	cfUnicode = 13
)

// menu commands
const (
	cmdToggle = iota + 1
	cmdSignIn
	cmdCopyIP
	cmdQuit
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GUIDItem         [16]byte
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   uintptr
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type msg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	X, Y    int32
	Private uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type bitmapInfo struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
	Colors        [1]uint32
}

// winMem turns the address of memory that Windows owns (clipboard data, a
// DIB section), not Go's heap, into a pointer.
func winMem(a uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&a)) }

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func copyTo(dst []uint16, s string) {
	w, _ := syscall.UTF16FromString(s)
	if len(w) > len(dst) {
		w = append(w[:len(dst)-1], 0)
	}
	copy(dst, w)
}

// The app's state, shared between the UI thread and the poller.
type app struct {
	hwnd    uintptr
	icons   map[string]uintptr
	mu      sync.Mutex
	st      localapi.Status
	err     error // the service is not answering
	lastKey string
	busy    bool
}

var the = &app{}

// look picks the icon and the tooltip for a state.
func (a *app) look() (icon, tip string) {
	switch {
	case a.err != nil:
		return "off", "pqmesh: the service is not running"
	case a.st.State == localapi.NeedsLogin:
		if a.st.Login != nil {
			return "wait", "pqmesh: finish signing in in your browser"
		}
		return "wait", "pqmesh: not signed in"
	case a.st.State == localapi.Disconnected:
		return "off", "pqmesh: disconnected"
	case a.st.State == localapi.Starting:
		return "wait", "pqmesh: starting"
	case a.st.Error != "":
		return "bad", "pqmesh: " + a.st.Error
	case !a.st.ControlUp:
		return "wait", "pqmesh: connecting"
	}
	up := 0
	for _, p := range a.st.Peers {
		if p.State == "established" {
			up++
		}
	}
	return "on", fmt.Sprintf("pqmesh: connected as %s (%s), %d tunnel(s)", a.st.Name, a.st.OverlayIP, up)
}

func (a *app) setIcon(flags uint32, title, info string) {
	a.mu.Lock()
	icon, tip := a.look()
	a.mu.Unlock()
	nid := notifyIconData{UID: 1, UFlags: nifMsg | nifIcon | nifTip | flags, UCallbackMessage: wmTray,
		HWnd: a.hwnd, HIcon: a.icons[icon]}
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	copyTo(nid.SzTip[:], tip)
	if flags&nifInfo != 0 {
		copyTo(nid.SzInfoTitle[:], title)
		copyTo(nid.SzInfo[:], info)
	}
	if r, _, _ := pShellNotifyIcon.Call(nimModify, uintptr(unsafe.Pointer(&nid))); r == 0 {
		pShellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	}
}

func (a *app) notify(title, info string) { a.setIcon(nifInfo, title, info) }

func client() (*localapi.Client, error) { return localapi.Dial("") }

// poll refreshes the status every few seconds and tells the user about the
// changes that matter.
func (a *app) poll() {
	for {
		var st localapi.Status
		c, err := client()
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			st, err = c.Status(ctx)
			cancel()
		}
		a.mu.Lock()
		a.st, a.err = st, err
		icon, _ := a.look()
		prev := a.lastKey
		a.lastKey = icon
		a.mu.Unlock()
		switch {
		case prev != "" && prev != "on" && icon == "on":
			a.notify("pqmesh", "Connected as "+st.Name)
		default:
			a.setIcon(0, "", "")
		}
		time.Sleep(3 * time.Second)
	}
}

func messageBox(text string, flags uintptr) {
	pMessageBox.Call(the.hwnd, uintptr(unsafe.Pointer(u16(text))), uintptr(unsafe.Pointer(u16("pqmesh"))), flags|mbForeGnd)
}

func clipboardText() string {
	if r, _, _ := pOpenClipboard.Call(the.hwnd); r == 0 {
		return ""
	}
	defer pCloseClipboard.Call()
	h, _, _ := pGetClipboardData.Call(cfUnicode)
	if h == 0 {
		return ""
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return ""
	}
	defer pGlobalUnlock.Call(h)
	var w []uint16
	for i := 0; i < 1<<16; i++ {
		c := *(*uint16)(unsafe.Add(winMem(p), 2*i))
		if c == 0 {
			break
		}
		w = append(w, c)
	}
	return strings.TrimSpace(syscall.UTF16ToString(w))
}

func setClipboard(s string) {
	w, _ := syscall.UTF16FromString(s)
	if r, _, _ := pOpenClipboard.Call(the.hwnd); r == 0 {
		return
	}
	defer pCloseClipboard.Call()
	pEmptyClipboard.Call()
	h, _, _ := pGlobalAlloc.Call(2 /* GMEM_MOVEABLE */, uintptr(2*len(w)))
	if h == 0 {
		return
	}
	p, _, _ := pGlobalLock.Call(h)
	copy(unsafe.Slice((*uint16)(winMem(p)), len(w)), w)
	pGlobalUnlock.Call(h)
	pSetClipboardData.Call(cfUnicode, h)
}

func openURL(u string) {
	pShellExecute.Call(0, uintptr(unsafe.Pointer(u16("open"))), uintptr(unsafe.Pointer(u16(u))), 0, 0, 1)
}

// signIn enrols with what the person copied: a join token or a sign-in
// link. Without either it reuses a sign-in link the administrator baked in.
func (a *app) signIn() {
	text := clipboardText()
	a.mu.Lock()
	stored := a.st.LoginLink
	a.mu.Unlock()
	c, err := client()
	if err != nil {
		messageBox("The pqmesh service is not running.\n\n"+err.Error(), mbWarn)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	name := join.DefaultName()
	link := ""
	switch {
	case strings.HasPrefix(text, "pqj1."):
		if err := c.Join(ctx, text, name); err != nil {
			messageBox("Could not join with that token:\n\n"+err.Error(), mbWarn)
			return
		}
		setClipboard("") // the token is secret
		a.notify("pqmesh", "Joined as "+name+"; connecting")
		return
	case join.IsLink(text):
		link = text
	case stored != "":
		link = "" // the agent's stored link (baked in by the installer)
	default:
		messageBox("Copy the join token or sign-in link your administrator sent you "+
			"(it starts with pqj1. or pqml1.), then choose Sign in again.", mbInfo)
		return
	}
	u, err := c.Login(ctx, link, name) // link "" = the stored one
	if err != nil {
		messageBox("Could not start the sign-in:\n\n"+err.Error(), mbWarn)
		return
	}
	openURL(u)
	a.notify("pqmesh", "Finish signing in in your browser")
}

func (a *app) toggle() {
	a.mu.Lock()
	down := a.st.State == localapi.Disconnected
	a.mu.Unlock()
	c, err := client()
	if err != nil {
		messageBox("The pqmesh service is not running.\n\n"+err.Error(), mbWarn)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if down {
		err = c.Connect(ctx)
	} else {
		err = c.Disconnect(ctx)
	}
	if err != nil {
		messageBox(err.Error(), mbWarn)
	}
}

// run runs a menu action off the UI thread, one at a time.
func (a *app) run(f func()) {
	a.mu.Lock()
	if a.busy {
		a.mu.Unlock()
		return
	}
	a.busy = true
	a.mu.Unlock()
	go func() {
		f()
		a.mu.Lock()
		a.busy = false
		a.mu.Unlock()
		pPostMessage.Call(a.hwnd, wmRefresh, 0, 0)
	}()
}

func appendItem(m uintptr, flags uintptr, id int, text string) {
	pAppendMenu.Call(m, flags, uintptr(id), uintptr(unsafe.Pointer(u16(text))))
}

func (a *app) showMenu() {
	a.mu.Lock()
	st, err := a.st, a.err
	_, tip := a.look()
	a.mu.Unlock()
	m, _, _ := pCreatePopupMenu.Call()
	defer pDestroyMenu.Call(m)
	appendItem(m, mfString|mfGrayed, 0, strings.TrimPrefix(tip, "pqmesh: "))
	enrolled := err == nil && st.State != localapi.NeedsLogin
	if enrolled {
		up := 0
		for _, p := range st.Peers {
			if p.State == "established" {
				up++
			}
		}
		appendItem(m, mfString|mfGrayed, 0, fmt.Sprintf("%d of %d devices connected", up, len(st.Peers)))
	}
	appendItem(m, mfSeparator, 0, "")
	if enrolled {
		f := uintptr(mfString)
		if st.State != localapi.Disconnected {
			f |= mfChecked
		}
		appendItem(m, f, cmdToggle, "Connected")
		if st.OverlayIP != "" {
			appendItem(m, mfString, cmdCopyIP, "Copy my address ("+st.OverlayIP+")")
		}
	} else if err == nil {
		appendItem(m, mfString, cmdSignIn, "Sign in (paste from clipboard)")
	}
	appendItem(m, mfSeparator, 0, "")
	appendItem(m, mfString|mfGrayed, 0, version.String("pqmesh"))
	appendItem(m, mfString, cmdQuit, "Quit (stays connected)")
	var pt struct{ X, Y int32 }
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(a.hwnd)
	id, _, _ := pTrackPopupMenu.Call(m, tpmReturn|tpmRight, uintptr(pt.X), uintptr(pt.Y), 0, a.hwnd, 0)
	pPostMessage.Call(a.hwnd, 0, 0, 0)
	switch id {
	case cmdToggle:
		a.run(a.toggle)
	case cmdSignIn:
		a.run(a.signIn)
	case cmdCopyIP:
		setClipboard(st.OverlayIP)
	case cmdQuit:
		nid := notifyIconData{HWnd: a.hwnd, UID: 1}
		nid.CbSize = uint32(unsafe.Sizeof(nid))
		pShellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
		pPostQuitMessage.Call(0)
	}
}

var taskbarCreated uintptr

func wndProc(hwnd, m, wp, lp uintptr) uintptr {
	switch {
	case m == wmTray && (lp == wmLButtonUp || lp == wmRButtonUp || lp == wmContextMenu):
		the.showMenu()
		return 0
	case m == wmRefresh:
		the.setIcon(0, "", "")
		return 0
	case m == taskbarCreated && taskbarCreated != 0: // Explorer restarted
		the.setIcon(0, "", "")
		return 0
	case m == wmDestroy:
		pPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, m, wp, lp)
	return r
}

// makeIcon draws a round status light: no resource files needed.
func makeIcon(size int, r, g, b uint8) uintptr {
	bi := bitmapInfo{Size: 40, Width: int32(size), Height: -int32(size), Planes: 1, BitCount: 32}
	var bits uintptr
	color, _, _ := pCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if color == 0 || bits == 0 {
		return 0
	}
	px := unsafe.Slice((*uint32)(winMem(bits)), size*size)
	c := float64(size) / 2
	outer, ring := c-0.5, c-0.5-math.Max(1, float64(size)/12)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			d := math.Hypot(float64(x)+0.5-c, float64(y)+0.5-c)
			alpha := math.Max(0, math.Min(1, outer-d+0.5))
			shade := 1.0
			if d > ring { // darker rim, readable on light and dark taskbars
				shade = 0.65
			}
			a := uint32(alpha * 255)
			px[y*size+x] = a<<24 | uint32(float64(r)*shade)<<16 | uint32(float64(g)*shade)<<8 | uint32(float64(b)*shade)
		}
	}
	maskBits := make([]byte, (size+15)/16*2*size) // rows are WORD-aligned; all opaque (alpha decides)
	mask, _, _ := pCreateBitmap.Call(uintptr(size), uintptr(size), 1, 1, uintptr(unsafe.Pointer(&maskBits[0])))
	ii := iconInfo{FIcon: 1, HbmMask: mask, HbmColor: color}
	h, _, _ := pCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return h
}

func main() {
	runtime.LockOSThread()
	// one per signed-in user
	if h, _, err := pCreateMutex.Call(0, 0, uintptr(unsafe.Pointer(u16(`Local\pqmesh-tray`)))); h != 0 && err == syscall.Errno(183) {
		os.Exit(0)
	}
	size, _, _ := pGetSystemMetrics.Call(49) // SM_CXSMICON
	if size == 0 {
		size = 16
	}
	the.icons = map[string]uintptr{
		"on":   makeIcon(int(size), 0x2E, 0xA0, 0x43),
		"off":  makeIcon(int(size), 0x9E, 0x9E, 0x9E),
		"wait": makeIcon(int(size), 0xF2, 0xA9, 0x00),
		"bad":  makeIcon(int(size), 0xD3, 0x2F, 0x2F),
	}
	cls := u16("pqmesh-tray")
	wc := wndClassEx{WndProc: syscall.NewCallback(wndProc), ClassName: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
	// a hidden top-level window (message-only windows miss TaskbarCreated)
	hwnd, _, _ := pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(u16("pqmesh"))), 0,
		0, 0, 0, 0, 0, 0, 0, 0)
	if hwnd == 0 {
		os.Exit(1)
	}
	the.hwnd = hwnd
	taskbarCreated, _, _ = pRegisterWindowMessage.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated"))))
	the.err = fmt.Errorf("starting")
	the.setIcon(0, "", "")
	go the.poll()
	var m msg
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}
