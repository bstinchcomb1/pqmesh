// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package winsvc runs a program as a Windows service: the minimum of the
// Service Control Manager protocol (dispatcher, control handler, status
// reports), on syscall alone.
package winsvc

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"unsafe"
)

var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procDispatcher    = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterCtrl  = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetSvcStatus  = advapi32.NewProc("SetServiceStatus")
	errNotService     = errors.New("not started by the Service Control Manager")
	errNoServiceStart = syscall.Errno(1063) // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
)

const (
	ownProcess   = 0x10
	stopped      = 1
	startPending = 2
	stopPending  = 3
	running      = 4

	ctlStop        = 1
	ctlInterrogate = 4
	ctlShutdown    = 5

	acceptStop     = 1
	acceptShutdown = 4
)

type status struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type tableEntry struct {
	name *uint16
	proc uintptr
}

// one service per process
var svc struct {
	sync.Mutex
	name   *uint16
	run    func(context.Context) error
	handle uintptr
	cur    status
	cancel context.CancelFunc
	err    error
}

func report(state, wait uint32) {
	svc.Lock()
	defer svc.Unlock()
	svc.cur = status{ServiceType: ownProcess, CurrentState: state, WaitHint: wait}
	if state == running {
		svc.cur.ControlsAccepted = acceptStop | acceptShutdown
	}
	if state == stopped && svc.err != nil {
		svc.cur.Win32ExitCode = 1066 // ERROR_SERVICE_SPECIFIC_ERROR
		svc.cur.ServiceSpecificExitCode = 1
	}
	if svc.handle != 0 {
		procSetSvcStatus.Call(svc.handle, uintptr(unsafe.Pointer(&svc.cur)))
	}
}

func handler(ctl, _ uint32, _, _ uintptr) uintptr {
	switch ctl {
	case ctlStop, ctlShutdown:
		report(stopPending, 30000)
		svc.Lock()
		c := svc.cancel
		svc.Unlock()
		if c != nil {
			c()
		}
	case ctlInterrogate:
		svc.Lock()
		cur := svc.cur
		svc.Unlock()
		if svc.handle != 0 {
			procSetSvcStatus.Call(svc.handle, uintptr(unsafe.Pointer(&cur)))
		}
	}
	return 0 // NO_ERROR
}

func serviceMain(_ uint32, _ uintptr) uintptr {
	h, _, _ := procRegisterCtrl.Call(uintptr(unsafe.Pointer(svc.name)),
		syscall.NewCallback(handler), 0)
	if h == 0 {
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	svc.Lock()
	svc.handle, svc.cancel = h, cancel
	svc.Unlock()
	report(startPending, 10000)
	report(running, 0)
	err := svc.run(ctx)
	cancel()
	svc.Lock()
	svc.err = err
	svc.Unlock()
	report(stopped, 0)
	return 0
}

// Run hands the process to the Service Control Manager and calls run until
// the service is stopped (its context is cancelled then). It returns
// ErrNotService when the program was started from a console instead.
func Run(name string, run func(context.Context) error) error {
	n, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	svc.name, svc.run = n, run
	table := []tableEntry{{name: n, proc: syscall.NewCallback(serviceMain)}, {}}
	r, _, e := procDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if errors.Is(e, errNoServiceStart) {
			return errNotService
		}
		return e
	}
	svc.Lock()
	defer svc.Unlock()
	return svc.err
}

// ErrNotService is returned by Run outside the Service Control Manager.
var ErrNotService = errNotService
