// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/agent"
	"github.com/bstinchcomb1/pqmesh/internal/join"
	"github.com/bstinchcomb1/pqmesh/internal/localapi"
	"github.com/bstinchcomb1/pqmesh/internal/winsvc"
)

// The Windows install lives in C:\pqmesh: the OpenSSL build has that path
// compiled in.
const (
	winPrefix   = `C:\pqmesh`
	svcAgent    = "pqmesh"
	svcCharon   = "pqmesh-charon"
	firewallFor = "pqmesh IKE"
)

func winPath(p ...string) string { return filepath.Join(append([]string{winPrefix}, p...)...) }

// serviceEnv is what both services need: the FIPS provider's configuration,
// and hole punching (experimental) when PQMESH_MEDIATION=1 was set for the
// install (`setx /M PQMESH_MEDIATION 1`, then `pqmeshd install` again).
func serviceEnv() []string {
	env := []string{
		"OPENSSL_CONF=" + winPath("openssl", "ssl", "openssl.cnf"),
		"PQMESH_OPENSSL=" + winPath("openssl"),
	}
	if os.Getenv("PQMESH_MEDIATION") == "1" {
		env = append(env, "PQMESH_MEDIATION=1")
	}
	return env
}

// serviceLog is the agent's log when it runs as a service (no console):
// C:\pqmesh\log\pqmeshd.log, rotated to .1 at 10 MB at each start.
func serviceLog() io.Writer {
	dir := winPath("log")
	_ = os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, "pqmeshd.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 10<<20 {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return os.Stderr
	}
	return f
}

// runService runs up under the Service Control Manager.
func runService(up func(context.Context)) error {
	for _, kv := range serviceEnv() {
		k, v, _ := strings.Cut(kv, "=")
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
	err := winsvc.Run(svcAgent, func(ctx context.Context) error {
		up(ctx)
		return nil
	})
	if errors.Is(err, winsvc.ErrNotService) {
		return errors.New("'pqmeshd service' is started by Windows (services.msc); from a console use 'pqmeshd up'")
	}
	return err
}

type step struct {
	out io.Writer
}

func (s step) say(f string, a ...any) { fmt.Fprintf(s.out, ">>> "+f+"\n", a...) }

// run runs a command, showing its output; ok lists exit codes that are fine.
func (s step) run(env []string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = s.out, s.out
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", filepath.Base(name), strings.Join(args, " "), err)
	}
	return nil
}

// quiet runs a command and reports only whether it succeeded.
func quiet(name string, args ...string) bool {
	return exec.Command(name, args...).Run() == nil
}

func serviceExists(name string) bool { return quiet("sc.exe", "query", name) }

// ensureService creates the service, or updates it if it exists.
func (s step) ensureService(name, display, bin, depend, desc string) error {
	verb := "create"
	if serviceExists(name) {
		verb = "config"
	}
	args := []string{verb, name, "binPath=", bin, "start=", "auto", "DisplayName=", display}
	if depend != "" {
		args = append(args, "depend=", depend)
	}
	if err := s.run(nil, "sc.exe", args...); err != nil {
		return err
	}
	_ = s.run(nil, "sc.exe", "description", name, desc)
	_ = s.run(nil, "sc.exe", "failure", name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/60000")
	key := `HKLM\SYSTEM\CurrentControlSet\Services\` + name
	return s.run(nil, "reg.exe", "add", key, "/v", "Environment", "/t", "REG_MULTI_SZ", "/d", strings.Join(serviceEnv(), `\0`), "/f")
}

// installWindows sets this computer up: it is what the installer runs after
// copying the files, and what an administrator runs by hand from a zip.
// Every step can be repeated (upgrades run it again).
func installWindows(out io.Writer, name, enrol string) error {
	s := step{out}
	if _, err := os.Stat(winPath("bin", "pqmeshd.exe")); err != nil {
		return fmt.Errorf("pqmesh is not in %s (run the installer, or unpack the zip there)", winPrefix)
	}
	for _, d := range []string{"log", "etc"} {
		if err := os.MkdirAll(winPath(d), 0o755); err != nil {
			return err
		}
	}
	s.say("permissions: %s for Administrators and SYSTEM; programs readable by users (the tray app)", winPrefix)
	if err := s.run(nil, "icacls.exe", winPrefix, "/inheritance:r", "/grant:r",
		"*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "/q"); err != nil {
		return err
	}
	_ = s.run(nil, "icacls.exe", winPath("bin"), "/grant", "*S-1-5-32-545:(OI)(CI)RX", "/q")
	// the local API token: readable by the person signed in at the console,
	// so the tray app works without elevation; nobody else
	pd := filepath.Dir(localapi.DefaultTokenFile())
	_ = os.MkdirAll(pd, 0o755)
	if err := s.run(nil, "icacls.exe", pd, "/inheritance:r", "/grant:r",
		"*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-4:(OI)(CI)R", "/q"); err != nil {
		return err
	}

	s.say("FIPS provider: install it and run its power-up self-tests (fipsinstall)")
	openssl := winPath("openssl", "bin", "openssl.exe")
	empty := filepath.Join(os.TempDir(), "pqmesh-empty.cnf")
	_ = os.WriteFile(empty, nil, 0o600)
	defer os.Remove(empty)
	if err := s.run([]string{"OPENSSL_CONF=" + empty}, openssl, "fipsinstall",
		"-module", winPath("openssl", "lib", "ossl-modules", "fips.dll"),
		"-out", winPath("openssl", "ssl", "fipsmodule.cnf"), "-self_test_onload"); err != nil {
		return fmt.Errorf("the FIPS provider failed its self-tests: %w", err)
	}
	cmd := exec.Command(openssl, "genpkey", "-algorithm", "X25519")
	cmd.Env = append(os.Environ(), serviceEnv()...)
	if cmd.Run() == nil {
		return errors.New("X25519 worked with the pqmesh configuration: the FIPS provider is not the only one")
	}
	fmt.Fprintln(out, "X25519 refused (FIPS provider only): OK")

	s.say("network adapter %q (Microsoft KM-TEST Loopback Adapter)", agent.AdapterName)
	if err := agent.InstallAdapter(); err != nil {
		return err
	}

	s.say("Windows' own IKE service (IKEEXT) holds UDP 500/4500: stopping and disabling it")
	_ = quiet("sc.exe", "stop", "IKEEXT")
	_ = s.run(nil, "sc.exe", "config", "IKEEXT", "start=", "disabled")

	s.say("Windows Firewall: allow IKE and NAT-T (UDP 500, 4500) to charon-svc")
	_ = quiet("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name="+firewallFor)
	if err := s.run(nil, "netsh.exe", "advfirewall", "firewall", "add", "rule", "name="+firewallFor,
		"dir=in", "action=allow", "protocol=UDP", "localport=500,4500",
		"program="+winPath("strongswan", "charon-svc.exe"), "enable=yes"); err != nil {
		return err
	}

	s.say("services: %s (strongSwan charon) and %s (the agent), started now and at boot", svcCharon, svcAgent)
	_ = quiet("sc.exe", "stop", svcAgent)
	_ = quiet("sc.exe", "stop", svcCharon)
	time.Sleep(2 * time.Second)
	if err := s.ensureService(svcCharon, "pqmesh IKE daemon (strongSwan)", `"`+winPath("strongswan", "charon-svc.exe")+`"`, "",
		"IKEv2 with ML-KEM-1024 and ML-DSA-87 for pqmesh; crypto in the OpenSSL FIPS provider."); err != nil {
		return err
	}
	if err := s.ensureService(svcAgent, "pqmesh", `"`+winPath("bin", "pqmeshd.exe")+`" service --auto-endpoints`, svcCharon,
		"pqmesh agent: post-quantum mesh VPN (CNSA 2.0). Control it with the tray app or 'pqmeshd status'."); err != nil {
		return err
	}
	if err := s.run(nil, "sc.exe", "start", svcCharon); err != nil && !serviceRunning(svcCharon) {
		return err
	}
	if err := s.run(nil, "sc.exe", "start", svcAgent); err != nil && !serviceRunning(svcAgent) {
		return err
	}

	s.say("tray app: starts at sign-in for every user")
	tray := winPath("bin", "pqmesh-tray.exe")
	if _, err := os.Stat(tray); err == nil {
		_ = s.run(nil, "reg.exe", "add", `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "pqmesh", "/t", "REG_SZ", "/d", `"`+tray+`"`, "/f")
	}

	s.say("command line: %s on the PATH (new terminals)", winPath("bin"))
	if err := s.run(nil, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", pathScript(winPath("bin"), winPrefix, true)); err != nil {
		fmt.Fprintf(out, "  could not add it to the PATH (%v): run %s instead\n", err, winPath("bin", "pqmeshd.exe"))
	}

	if enrol == "" {
		if b, err := os.ReadFile(winPath("join.txt")); err == nil {
			enrol = strings.TrimSpace(string(b))
		}
	}
	if enrol != "" {
		s.say("enrolling this device")
		if err := enrolVia(out, enrol, name); err != nil {
			return err
		}
		_ = os.Remove(winPath("join.txt"))
	}
	s.say("done. Status: pqmeshd status (or the tray icon)")
	return nil
}

func serviceRunning(name string) bool {
	b, err := exec.Command("sc.exe", "query", name).Output()
	return err == nil && strings.Contains(string(b), "RUNNING")
}

// enrolVia enrols through the running service: a join token directly, a
// sign-in link through the browser.
func enrolVia(out io.Writer, s, name string) error {
	var c *localapi.Client
	var err error
	for i := 0; i < 60; i++ { // the service writes its token when it starts
		if c, err = localapi.Dial(""); err == nil {
			if _, err = c.Status(context.Background()); err == nil {
				break
			}
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return fmt.Errorf("the pqmesh service is not answering: %w", err)
	}
	if name == "" {
		name = join.DefaultName()
	}
	switch {
	case join.IsLink(s):
		u, err := c.Login(context.Background(), s, name)
		if err != nil {
			return err
		}
		showSignIn(u)
		fmt.Fprintln(out, "finish signing in in your browser; the tray icon turns green when you are connected")
		return nil
	case strings.HasPrefix(s, "pqj1."):
		return c.Join(context.Background(), s, name)
	}
	return errors.New("that is neither a join token (pqj1.…) nor a sign-in link (pqml1.…)")
}

// uninstallWindows removes the services, the firewall rule, the adapter and
// the tray's autostart, and gives UDP 500/4500 back to IKEEXT. Keys and logs
// in C:\pqmesh stay unless purge is set.
func uninstallWindows(out io.Writer, purge bool) error {
	s := step{out}
	s.say("stopping and removing the services")
	for _, n := range []string{svcAgent, svcCharon} {
		_ = quiet("sc.exe", "stop", n)
	}
	time.Sleep(2 * time.Second)
	for _, n := range []string{svcAgent, svcCharon} {
		if serviceExists(n) {
			_ = s.run(nil, "sc.exe", "delete", n)
		}
	}
	_ = quiet("taskkill.exe", "/f", "/im", "pqmesh-tray.exe")
	_ = quiet("reg.exe", "delete", `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "pqmesh", "/f")
	_ = quiet("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", pathScript(winPath("bin"), winPrefix, false))
	s.say("removing the firewall rule and the network adapter")
	_ = quiet("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name="+firewallFor)
	_ = s.run(nil, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`$a = Get-NetAdapter -Name '`+agent.AdapterName+`' -ErrorAction SilentlyContinue; if ($a) { pnputil.exe /remove-device $a.PnPDeviceID | Out-Null }; `+
			`Get-DnsClientNrptRule | Where-Object Comment -eq 'pqmesh' | Remove-DnsClientNrptRule -Force`)
	s.say("Windows' IKE service (IKEEXT) back to manual start")
	_ = quiet("sc.exe", "config", "IKEEXT", "start=", "demand")
	_ = os.RemoveAll(filepath.Dir(localapi.DefaultTokenFile()))
	if purge {
		s.say("removing %s (keys, certificates, logs)", winPrefix)
		for _, d := range []string{"etc", "log"} {
			_ = os.RemoveAll(winPath(d))
		}
	} else {
		fmt.Fprintf(out, "kept this device's key and enrolment in %s (pqmeshd uninstall --purge removes them)\n", winPath("etc"))
	}
	return nil
}
