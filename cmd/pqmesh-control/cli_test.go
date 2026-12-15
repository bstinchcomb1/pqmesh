// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package main

// End-to-end tests of the command line: build the binary, run it as an
// operator or a script would.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildCLI(t *testing.T) (run func(stdin string, args ...string) (string, int)) {
	t.Helper()
	if _, err := os.Stat("/opt/pqmesh/openssl/bin/openssl"); err != nil && os.Getenv("PQMESH_OPENSSL") == "" {
		t.Skip("OpenSSL FIPS build not installed")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "pqmesh-control")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	state := filepath.Join(dir, "state")
	return func(stdin string, args ...string) (string, int) {
		cmd := exec.Command(bin, append(args, "--state", state)...)
		if len(args) > 0 && (args[0] == "help" || args[0] == "--help" || args[0] == "version") {
			cmd = exec.Command(bin, args...)
		}
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), code
	}
}

func TestCLI(t *testing.T) {
	run := buildCLI(t)
	must := func(stdin string, args ...string) string {
		t.Helper()
		out, code := run(stdin, args...)
		if code != 0 {
			t.Fatalf("pqmesh-control %s: exit %d\n%s", strings.Join(args, " "), code, out)
		}
		return out
	}

	// help: top level lists every command; each command has its own page
	top := must("", "--help")
	for _, c := range commands {
		if !strings.Contains(top, c.name) {
			t.Errorf("--help does not list %s", c.name)
		}
		page := must("", "help", c.name)
		if !strings.Contains(page, "Usage: pqmesh-control "+c.name) {
			t.Errorf("help %s:\n%s", c.name, page)
		}
	}
	if out, code := run("", "frobnicate"); code != 2 || !strings.Contains(out, "unknown command") {
		t.Errorf("unknown command: %d %s", code, out)
	}
	if out, code := run("", "user", "--bogus"); code != 2 {
		t.Errorf("bad flag: %d %s", code, out)
	}

	must("", "init", "--endpoint", "192.0.2.1", "--org", "cli-test")
	must("", "group", "--name", "group:netops", "--description", "network operations")
	must("", "user", "--name", "alice", "--email", "alice@example.org", "--add-group", "group:netops")
	must("", "user", "--name", "bob")
	must("", "group", "--name", "group:netops", "--add-user", "bob", "--remove-user", "alice")

	var g struct {
		Members []string `json:"members"`
	}
	if err := json.Unmarshal([]byte(must("", "group", "--name", "group:netops", "--show", "--json")), &g); err != nil || strings.Join(g.Members, ",") != "bob" {
		t.Fatalf("members after change: %+v %v", g, err)
	}
	if out, code := run("", "user", "--name", "carol", "--add-group", "group:nope"); code == 0 {
		t.Fatalf("unknown group accepted: %s", out)
	}
	if out, code := run("", "group", "--name", "group:admins", "--remove"); code == 0 {
		t.Fatalf("group:admins removed: %s", out)
	}

	// scripted bulk change: export, edit, import from stdin (dry run first)
	var d map[string]any
	if err := json.Unmarshal([]byte(must("", "export")), &d); err != nil {
		t.Fatal(err)
	}
	d["users"] = append(d["users"].([]any), map[string]any{"name": "carol", "groups": []string{"group:netops", "group:admins"}})
	d["rules"] = []map[string]any{{"name": "netops to everything", "src": []string{"group:netops"}, "dst": []string{"*"}}}
	in, _ := json.Marshal(d)
	must(string(in), "import", "--file", "-", "--dry-run")
	if strings.Contains(must("", "user", "--list"), "carol") {
		t.Fatal("dry run changed the state")
	}
	must(string(in), "import", "--file", "-")
	if !strings.Contains(must("", "user", "--name", "carol", "--show"), "group:admins") {
		t.Fatal("import did not add carol to group:admins")
	}
	if !strings.Contains(must("", "acl", "--list"), "netops to everything") {
		t.Fatal("import did not add the rule")
	}
	// an invalid import changes nothing
	if _, code := run(`{"users":[{"name":"dave","groups":["group:missing"]}]}`, "import", "--file", "-"); code == 0 {
		t.Fatal("invalid import accepted")
	}
	if strings.Contains(must("", "user", "--list"), "dave") {
		t.Fatal("failed import left a user behind")
	}
	audit := must("", "audit", "--tail", "0")
	for _, a := range []string{"change-members", "import"} {
		if !strings.Contains(audit, a) {
			t.Errorf("audit lacks %s:\n%s", a, audit)
		}
	}
	if out := must("", "sso", "show"); !strings.Contains(out, "SSO: off") {
		t.Errorf("sso show: %s", out)
	}
	if out, code := run("", "sso", "map", "--idp-group", "x", "--group", "admins"); code == 0 {
		t.Errorf("bad group name accepted: %s", out)
	}
}

func TestCLICAKeyEncryption(t *testing.T) {
	run := buildCLI(t)
	if out, code := run("", "init", "--endpoint", "192.0.2.1"); code != 0 {
		t.Fatal(out)
	}
	pass := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(pass, []byte("short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run("", "ca-key", "--encrypt", "--pass-file", pass); code == 0 {
		t.Fatalf("short passphrase accepted: %s", out)
	}
	if err := os.WriteFile(pass, []byte("correct horse battery staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run("", "ca-key", "--encrypt", "--pass-file", pass); code != 0 {
		t.Fatal(out)
	}
	if out, _ := run("", "ca-key"); !strings.Contains(out, "encrypted (PKCS#8") {
		t.Fatalf("status: %s", out)
	}
	// with the passphrase, signing works; without it, it fails clearly
	os.Setenv("PQMESH_CA_PASS_FILE", pass)
	defer os.Unsetenv("PQMESH_CA_PASS_FILE")
	if out, code := run("", "renew", "--name", "control"); code != 0 {
		t.Fatalf("renew with the passphrase: %s", out)
	}
	os.Unsetenv("PQMESH_CA_PASS_FILE")
	if out, code := run("", "renew", "--name", "control"); code == 0 || !strings.Contains(out, "PQMESH_CA_PASS_FILE") {
		t.Fatalf("renew without the passphrase: %d %s", code, out)
	}
	if out, code := run("", "ca-key", "--decrypt", "--pass-file", pass); code != 0 {
		t.Fatal(out)
	}
	if out, code := run("", "renew", "--name", "control"); code != 0 {
		t.Fatalf("renew after decrypt: %s", out)
	}
}
