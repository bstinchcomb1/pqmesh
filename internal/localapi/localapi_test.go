// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package localapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fake struct{ connected bool }

func (f *fake) Status(context.Context) Status {
	if f.connected {
		return Status{State: Connected}
	}
	return Status{State: Disconnected}
}
func (f *fake) Connect(context.Context) error    { f.connected = true; return nil }
func (f *fake) Disconnect(context.Context) error { f.connected = false; return nil }
func (f *fake) Join(_ context.Context, token, name string) error {
	return errors.New("bad token " + token)
}
func (f *fake) Login(context.Context, string, string) (string, error) {
	return "https://idp.example/authorize", nil
}

func TestLocalAPI(t *testing.T) {
	f := &fake{}
	srv := httptest.NewServer(nil)
	host := strings.TrimPrefix(srv.URL, "http://")
	srv.Config.Handler = Handler(f, host, "s3cret")
	defer srv.Close()
	tf := filepath.Join(t.TempDir(), "localapi.json")
	if err := writeTokenFile(tf, tokenFile{Addr: host, Token: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	c, err := Dial(tf)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Connect(ctx); err != nil || !f.connected {
		t.Fatalf("connect: %v", err)
	}
	if st, err := c.Status(ctx); err != nil || st.State != Connected {
		t.Fatalf("status %+v %v", st, err)
	}
	if err := c.Join(ctx, "pqj1.x", "laptop"); err == nil || !strings.Contains(err.Error(), "bad token") {
		t.Fatalf("backend error not passed on: %v", err)
	}
	if u, err := c.Login(ctx, "", "laptop"); err != nil || u != "https://idp.example/authorize" {
		t.Fatalf("login: %q %v", u, err)
	}
	// no token, wrong token, wrong Host (DNS rebinding)
	for _, tc := range []struct {
		auth, host string
		want       int
	}{{"", host, 401}, {"Bearer nope", host, 401}, {"Bearer s3cret", "evil.example:41112", 403}} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/localapi/v1/disconnect", nil)
		req.Header.Set("Authorization", tc.auth)
		req.Host = tc.host
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("auth %q host %q: HTTP %d, want %d", tc.auth, tc.host, resp.StatusCode, tc.want)
		}
	}
	if !f.connected {
		t.Fatal("a refused request changed the state")
	}
	if fi, err := os.Stat(tf); err != nil || fi.Mode().Perm()&0o007 != 0 {
		t.Fatalf("token file readable by others: %v", fi.Mode())
	}
}
