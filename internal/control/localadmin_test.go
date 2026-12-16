// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The local admin password guards the admin listener.
func TestLocalAdmin(t *testing.T) {
	s := mesh(t)
	if _, err := NewLocalAdmin("admin", "short", s.ssl); err == nil {
		t.Fatal("short password accepted")
	}
	la, err := NewLocalAdmin("", "correct horse battery\n", s.ssl)
	if err != nil {
		t.Fatal(err)
	}
	if la.User != "admin" {
		t.Fatalf("default user %q", la.User)
	}
	srv := &Server{Dir: s.dir, Tool: s.ssl, LocalAdmin: la}
	h := srv.AdminHandler()
	do := func(method, path, form string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form))
		r.RemoteAddr = "10.0.0.9:4000"
		r.Header.Set("X-Pqmesh-Admin", "1")
		if form != "" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if c != nil {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/admin/api/state", "", nil); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), localLoginPath) {
		t.Fatalf("API without sign-in: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/admin/", "", nil); w.Code != http.StatusFound || w.Header().Get("Location") != localLoginPath {
		t.Fatalf("page without sign-in: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do("GET", localLoginPath, "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatalf("login page: %d", w.Code)
	}
	bad := url.Values{"user": {"admin"}, "password": {"wrong password!"}}.Encode()
	if w := do("POST", localLoginPath, bad, nil); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatalf("wrong password: %d", w.Code)
	}
	good := url.Values{"user": {"admin"}, "password": {"correct horse battery"}}.Encode()
	w := do("POST", localLoginPath, good, nil)
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		t.Fatalf("sign-in: %d", w.Code)
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie flags: %+v", c)
	}
	if w := do("GET", "/admin/api/state", "", c); w.Code != http.StatusOK {
		t.Fatalf("API after sign-in: %d %s", w.Code, w.Body)
	}
	do("POST", "/admin/logout", "", c)
	if w := do("GET", "/admin/api/state", "", c); w.Code != http.StatusUnauthorized {
		t.Fatalf("API after sign-out: %d", w.Code)
	}
	// rate limit: 10 tries per address per minute
	for i := 0; i < 12; i++ {
		w = do("POST", localLoginPath, bad, nil)
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("no rate limit: %d", w.Code)
	}
	if err := (&Server{Dir: s.dir, Tool: s.ssl}).ListenAdmin("0.0.0.0:0"); err == nil || !strings.Contains(err.Error(), "PQMESH_ADMIN_PASSWORD") {
		t.Fatalf("non-loopback listener without a password: %v", err)
	}
}
