// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

// Package verify implements pqverify's checks. Every check produces a Result;
// a node is CNSA 2.0 / FIPS compliant only if no check FAILs.
//
// Layers checked (each independently):
//
//	host   the OpenSSL FIPS provider: version, self-test, no other providers,
//	       non-approved algorithms actually refused
//	charon strongSwan version, loaded plugins, algorithm provenance, which
//	       libcrypto/fips.so are mapped into the running daemon
//	config every pqmesh connection's IKE/ESP proposals and auth classes
//	live   every established IKE SA / CHILD SA's negotiated algorithms
//	certs  every certificate charon holds is ML-DSA-87 (key and signature)
//	wire   (optional) a packet capture: proposals and notifies actually sent,
//	       ML-KEM-1024 in IKE_INTERMEDIATE, ML-DSA-87 AUTH/CERT (with lab key
//	       export), no IP fragmentation, no plaintext overlay traffic
package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/version"
)

// Status of one check.
type Status string

// Statuses, in increasing severity.
const (
	Pass Status = "PASS"
	Info Status = "INFO"
	Warn Status = "WARN"
	Fail Status = "FAIL"
)

// Result is one check outcome.
type Result struct {
	Layer  string `json:"layer"`
	Check  string `json:"check"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// Report collects results.
type Report struct {
	Host    string    `json:"host"`
	Time    time.Time `json:"time"`
	Profile string    `json:"profile"`
	Version string    `json:"pqverify_version"`
	Results []Result  `json:"results"`
}

// NewReport starts a report.
func NewReport() *Report {
	h, _ := os.Hostname()
	return &Report{Host: h, Time: time.Now().UTC(), Version: version.Version,
		Profile: "CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384) via OpenSSL FIPS provider"}
}

func (r *Report) add(layer, check string, s Status, f string, a ...any) {
	r.Results = append(r.Results, Result{Layer: layer, Check: check, Status: s, Detail: fmt.Sprintf(f, a...)})
}

// Counts returns the number of results per status.
func (r *Report) Counts() map[Status]int {
	c := map[Status]int{}
	for _, x := range r.Results {
		c[x.Status]++
	}
	return c
}

// Compliant is true when nothing failed.
func (r *Report) Compliant() bool { return r.Counts()[Fail] == 0 }

// WriteText prints a human-readable report.
func (r *Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "pqverify  host=%s  %s\nprofile: %s\n\n", r.Host, r.Time.Format(time.RFC3339), r.Profile)
	layer := ""
	for _, x := range r.Results {
		if x.Layer != layer {
			layer = x.Layer
			fmt.Fprintf(w, "[%s]\n", layer)
		}
		fmt.Fprintf(w, "  %-4s  %-34s %s\n", x.Status, x.Check, x.Detail)
	}
	c := r.Counts()
	verdict := "COMPLIANT"
	if !r.Compliant() {
		verdict = "NOT COMPLIANT"
	}
	fmt.Fprintf(w, "\nresult: %s  (%d pass, %d fail, %d warn, %d info)\n", verdict, c[Pass], c[Fail], c[Warn], c[Info])
}

// WriteJSON writes the report as JSON.
func (r *Report) WriteJSON(path string) error {
	b, err := json.MarshalIndent(struct {
		*Report
		Compliant bool `json:"compliant"`
	}{r, r.Compliant()}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func setOf(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func subset(xs []string, allowed map[string]bool) (bad []string) {
	for _, x := range xs {
		if !allowed[x] {
			bad = append(bad, x)
		}
	}
	return
}
