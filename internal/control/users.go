// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors

package control

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bstinchcomb1/pqmesh/internal/netmap"
	"github.com/bstinchcomb1/pqmesh/internal/sso"
)

// Users, user groups and device groups.
//
//   - A user is a person. Users own devices (an admin's laptop, say); a
//     device's owner is not sent to peers, it only feeds access rules.
//   - A user group ("group:netops") is a set of users. A rule naming it covers
//     every device its members own.
//   - A device group is a tag ("tag:opengear-east"), set on devices directly.
//   - Access rules (ACLs) connect selectors: "*", a device name, "tag:<t>",
//     "user:<u>" or "group:<g>". Access is deny-by-default: with no rules,
//     every device can reach only the control node.
//   - Members of group:admins may use the admin UI/API from devices they own.

// User is a person who owns devices.
type User struct {
	Name   string   `json:"name"`
	Email  string   `json:"email,omitempty"`
	Groups []string `json:"groups,omitempty"` // "group:<name>"
	// SSOGroups are the groups the identity provider granted at the user's
	// last sign-in; with sync_groups, those it stops asserting are removed.
	SSOGroups []string `json:"sso_groups,omitempty"`
}

// Group describes a user group ("group:x") or a device group ("tag:x").
type Group struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// AdminGroup's members may administer the mesh from the devices they own.
const AdminGroup = "group:admins"

var (
	groupRE = regexp.MustCompile(`^group:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// user names may be email-like (SSO: eduPersonPrincipalName, email)
	userRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._@+-]{0,126}[a-z0-9])?$`)
	emailRE = regexp.MustCompile(`^[^\s@<>"]{1,64}@[^\s@<>"]{1,190}$`)
)

// ValidateUserName checks a user name.
func ValidateUserName(n string) error {
	if !userRE.MatchString(n) {
		return fmt.Errorf("invalid user name %q: use 1-128 chars of a-z, 0-9, '.', '_', '@', '+' and '-'", n)
	}
	return nil
}

func validateGroupName(n string) error {
	if !groupRE.MatchString(n) && !tagRE.MatchString(n) {
		return fmt.Errorf("invalid group %q: use group:<name> for users or tag:<name> for devices", n)
	}
	return nil
}

// matches reports whether selector sel covers node n.
func (s *State) matches(sel string, n *netmap.Node) bool {
	switch {
	case sel == "*" || sel == n.Name:
		return true
	case strings.HasPrefix(sel, "tag:"):
		for _, t := range n.Tags {
			if sel == t {
				return true
			}
		}
	case strings.HasPrefix(sel, "user:"):
		return s.Owners[n.Name] != "" && s.Owners[n.Name] == strings.TrimPrefix(sel, "user:")
	case strings.HasPrefix(sel, "group:"):
		if u := s.Users[s.Owners[n.Name]]; u != nil {
			for _, g := range u.Groups {
				if g == sel {
					return true
				}
			}
		}
	}
	return false
}

func (s *State) anyMatch(sels []string, n *netmap.Node) bool {
	for _, sel := range sels {
		if s.matches(sel, n) {
			return true
		}
	}
	return false
}

// IsAdmin reports whether the device is owned by a member of group:admins.
func (s *State) IsAdmin(device string) bool {
	u := s.Users[s.Owners[device]]
	if u == nil {
		return false
	}
	for _, g := range u.Groups {
		if g == AdminGroup {
			return true
		}
	}
	return false
}

func (s *State) groupExists(g string) bool {
	if s.Groups[g] != nil || g == AdminGroup {
		return true
	}
	for _, n := range s.Nodes {
		for _, t := range n.Tags {
			if t == g {
				return true
			}
		}
	}
	return false
}

// AddGroup creates a user group ("group:x") or describes a device group ("tag:x").
func (s *State) AddGroup(name, description string) error {
	if err := validateGroupName(name); err != nil {
		return err
	}
	if len(description) > 200 {
		return fmt.Errorf("description too long")
	}
	return s.mutate(func() error {
		if s.Groups == nil {
			s.Groups = map[string]*Group{}
		}
		s.Groups[name] = &Group{Name: name, Description: description}
		return nil
	})
}

// RemoveGroup deletes a group. It refuses while an access rule names it; it
// removes the group from users (user groups) or devices (device groups).
func (s *State) RemoveGroup(name string) error {
	return s.mutate(func() error {
		for i, r := range s.ACLs {
			for _, sel := range append(append([]string{}, r.Src...), r.Dst...) {
				if sel == name {
					return fmt.Errorf("rule %d uses %s: remove the rule first", i+1, name)
				}
			}
		}
		if name == AdminGroup {
			return fmt.Errorf("%s is built in", AdminGroup)
		}
		delete(s.Groups, name)
		for _, u := range s.Users {
			u.Groups = without(u.Groups, name)
		}
		for _, n := range s.Nodes {
			n.Tags = without(n.Tags, name)
		}
		return nil
	})
}

func without(xs []string, x string) []string {
	var out []string
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

// SaveUser creates or updates a user. Groups must exist (or be group:admins).
func (s *State) SaveUser(name, email string, groups []string) error {
	if err := ValidateUserName(name); err != nil {
		return err
	}
	if email != "" && !emailRE.MatchString(email) {
		return fmt.Errorf("invalid email %q", email)
	}
	for _, g := range groups {
		if !groupRE.MatchString(g) {
			return fmt.Errorf("invalid user group %q (use group:<name>)", g)
		}
	}
	return s.mutate(func() error {
		for _, g := range groups {
			if !s.groupExists(g) {
				return fmt.Errorf("no group %s: create it first", g)
			}
		}
		if s.Users == nil {
			s.Users = map[string]*User{}
		}
		gs := append([]string{}, groups...)
		sort.Strings(gs)
		s.Users[name] = &User{Name: name, Email: email, Groups: dedupe(gs), SSOGroups: keepSSO(s.Users[name], gs)}
		return nil
	})
}

// RemoveUser deletes a user; their devices stay, unowned.
func (s *State) RemoveUser(name string) error {
	return s.mutate(func() error {
		if s.Users[name] == nil {
			return fmt.Errorf("no user %q", name)
		}
		delete(s.Users, name)
		for d, u := range s.Owners {
			if u == name {
				delete(s.Owners, d)
			}
		}
		return nil
	})
}

// SetDevice sets a device's owner ("" for none) and device groups (tags).
func (s *State) SetDevice(name, owner string, tags []string) error {
	for _, t := range tags {
		if !tagRE.MatchString(t) {
			return fmt.Errorf("invalid device group %q (use tag:<name>)", t)
		}
	}
	return s.mutate(func() error {
		n := s.Nodes[name]
		if n == nil {
			return fmt.Errorf("no device %q", name)
		}
		if owner != "" && s.Users[owner] == nil {
			return fmt.Errorf("no user %q", owner)
		}
		if s.Owners == nil {
			s.Owners = map[string]string{}
		}
		if owner == "" {
			delete(s.Owners, name)
		} else {
			s.Owners[name] = owner
		}
		ts := append([]string{}, tags...)
		sort.Strings(ts)
		n.Tags = dedupe(ts)
		return nil
	})
}

// RemoveACL deletes rule i (0-based).
func (s *State) RemoveACL(i int) error {
	return s.mutate(func() error {
		if i < 0 || i >= len(s.ACLs) {
			return fmt.Errorf("no rule %d", i+1)
		}
		s.ACLs = append(s.ACLs[:i], s.ACLs[i+1:]...)
		return nil
	})
}

func dedupe(sorted []string) []string {
	var out []string
	for i, v := range sorted {
		if i == 0 || v != sorted[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// Audit appends one admin action to audit.log (JSON lines).
func (s *State) Audit(actor, action string, detail any) {
	f, err := os.OpenFile(s.path("audit.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(map[string]any{"time": time.Now().UTC(), "actor": actor, "action": action, "detail": detail})
	_, _ = f.Write(append(b, '\n'))
}

// ChangeMembers adds and removes users from a user group in one change.
func (s *State) ChangeMembers(group string, add, remove []string) error {
	if !groupRE.MatchString(group) {
		return fmt.Errorf("invalid user group %q (use group:<name>)", group)
	}
	return s.mutate(func() error {
		if !s.groupExists(group) {
			return fmt.Errorf("no group %s: create it first", group)
		}
		for _, u := range append(append([]string{}, add...), remove...) {
			if s.Users[u] == nil {
				return fmt.Errorf("no user %q", u)
			}
		}
		for _, u := range add {
			s.Users[u].Groups = withGroup(s.Users[u].Groups, group)
		}
		for _, u := range remove {
			s.Users[u].Groups = without(s.Users[u].Groups, group)
		}
		return nil
	})
}

// ChangeUserGroups adds and removes groups for one user in one change.
func (s *State) ChangeUserGroups(user string, add, remove []string) error {
	return s.mutate(func() error {
		u := s.Users[user]
		if u == nil {
			return fmt.Errorf("no user %q", user)
		}
		for _, g := range add {
			if !groupRE.MatchString(g) || !s.groupExists(g) {
				return fmt.Errorf("no user group %q: create it first", g)
			}
			u.Groups = withGroup(u.Groups, g)
		}
		for _, g := range remove {
			u.Groups = without(u.Groups, g)
		}
		return nil
	})
}

func withGroup(gs []string, g string) []string {
	out := append(without(gs, g), g)
	sort.Strings(out)
	return out
}

// Directory is the user directory as JSON, for export, import and automation:
// groups, users with their groups, device owners and device groups, rules.
type Directory struct {
	Groups  []Group       `json:"groups,omitempty"`
	Users   []User        `json:"users,omitempty"`
	Devices []DeviceEntry `json:"devices,omitempty"`
	Rules   []ACL         `json:"rules,omitempty"`
	// DNS: split-DNS domains; import adds or updates these, others stay.
	DNS []netmap.DNSRoute `json:"dns,omitempty"`
}

// DeviceEntry is a device's owner and device groups in a Directory.
type DeviceEntry struct {
	Name  string   `json:"name"`
	Owner string   `json:"owner,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	// Routes: the networks the device routes to. On import, left out (null)
	// keeps the device's routes; [] removes them.
	Routes *[]netip.Prefix `json:"routes,omitempty"`
}

// Export returns the current directory.
func (s *State) Export() Directory {
	var d Directory
	gn := make([]string, 0, len(s.Groups))
	for n := range s.Groups {
		gn = append(gn, n)
	}
	sort.Strings(gn)
	for _, n := range gn {
		d.Groups = append(d.Groups, *s.Groups[n])
	}
	un := make([]string, 0, len(s.Users))
	for n := range s.Users {
		un = append(un, n)
	}
	sort.Strings(un)
	for _, n := range un {
		d.Users = append(d.Users, *s.Users[n])
	}
	for _, n := range s.SortedNames() {
		e := DeviceEntry{Name: n, Owner: s.Owners[n], Tags: s.Nodes[n].Tags}
		if r := s.Nodes[n].Routes; len(r) > 0 {
			rs := append([]netip.Prefix{}, r...)
			e.Routes = &rs
		}
		d.Devices = append(d.Devices, e)
	}
	d.Rules = append(d.Rules, s.ACLs...)
	d.DNS = append(d.DNS, s.DNS...)
	return d
}

// ImportOptions controls Import.
type ImportOptions struct {
	ReplaceRules bool // the file's rules replace all rules (default: add the missing ones)
	PruneUsers   bool // remove users that are not in the file
	PruneGroups  bool // remove user groups that are not in the file (and not used by a rule)
}

// Import applies a Directory in one atomic change: groups and users are
// created or updated, devices get their owner and device groups, and rules
// are added (or replace all rules). Devices must already be enrolled. Nothing
// is written if any entry is invalid. It returns a one-line summary.
func (s *State) Import(d Directory, o ImportOptions) (string, error) {
	for _, g := range d.Groups {
		if err := validateGroupName(g.Name); err != nil {
			return "", err
		}
		if len(g.Description) > 200 {
			return "", fmt.Errorf("%s: description too long", g.Name)
		}
	}
	for _, u := range d.Users {
		if err := ValidateUserName(u.Name); err != nil {
			return "", err
		}
		if u.Email != "" && !emailRE.MatchString(u.Email) {
			return "", fmt.Errorf("%s: invalid email %q", u.Name, u.Email)
		}
		for _, g := range u.Groups {
			if !groupRE.MatchString(g) {
				return "", fmt.Errorf("%s: invalid user group %q", u.Name, g)
			}
		}
	}
	for _, dv := range d.Devices {
		for _, t := range dv.Tags {
			if !tagRE.MatchString(t) {
				return "", fmt.Errorf("%s: invalid device group %q", dv.Name, t)
			}
		}
		if dv.Routes != nil {
			for _, r := range *dv.Routes {
				if err := netmap.ValidateRoute(r, s.CIDR); err != nil {
					return "", fmt.Errorf("%s: %w", dv.Name, err)
				}
			}
		}
	}
	for i := range d.DNS {
		d.DNS[i].Domain = strings.TrimSuffix(strings.ToLower(d.DNS[i].Domain), ".")
		if err := netmap.ValidateDomain(d.DNS[i].Domain); err != nil || len(d.DNS[i].Servers) == 0 {
			return "", fmt.Errorf("dns %q: needs a valid domain and at least one server", d.DNS[i].Domain)
		}
	}
	for i := range d.Rules {
		if err := d.Rules[i].validate(); err != nil {
			return "", fmt.Errorf("rule %q: %w", d.Rules[i].Name, err)
		}
	}
	var summary string
	err := s.mutate(func() error {
		if s.Groups == nil {
			s.Groups = map[string]*Group{}
		}
		if s.Users == nil {
			s.Users = map[string]*User{}
		}
		if s.Owners == nil {
			s.Owners = map[string]string{}
		}
		inFile := map[string]bool{}
		for _, g := range d.Groups {
			s.Groups[g.Name] = &Group{Name: g.Name, Description: g.Description}
			inFile[g.Name] = true
		}
		users := map[string]bool{}
		for _, u := range d.Users {
			for _, g := range u.Groups {
				if !s.groupExists(g) {
					return fmt.Errorf("%s: no group %s (add it to \"groups\")", u.Name, g)
				}
			}
			gs := append([]string{}, u.Groups...)
			sort.Strings(gs)
			s.Users[u.Name] = &User{Name: u.Name, Email: u.Email, Groups: dedupe(gs), SSOGroups: keepSSO(s.Users[u.Name], gs)}
			users[u.Name] = true
		}
		if o.PruneUsers {
			for n := range s.Users {
				if !users[n] {
					delete(s.Users, n)
					for dv, ow := range s.Owners {
						if ow == n {
							delete(s.Owners, dv)
						}
					}
				}
			}
		}
		for _, dv := range d.Devices {
			n := s.Nodes[dv.Name]
			if n == nil {
				return fmt.Errorf("no device %q (enrol it first)", dv.Name)
			}
			if dv.Owner != "" && s.Users[dv.Owner] == nil {
				return fmt.Errorf("%s: no user %q", dv.Name, dv.Owner)
			}
			if dv.Owner == "" {
				delete(s.Owners, dv.Name)
			} else {
				s.Owners[dv.Name] = dv.Owner
			}
			ts := append([]string{}, dv.Tags...)
			sort.Strings(ts)
			n.Tags = dedupe(ts)
			if dv.Routes != nil {
				n.Routes = NormPrefixes(*dv.Routes)
			}
		}
		// routes of different devices may not overlap
		for _, a := range s.SortedNames() {
			for _, b := range s.SortedNames() {
				if a >= b {
					continue
				}
				for _, x := range s.Nodes[a].Routes {
					for _, y := range s.Nodes[b].Routes {
						if x.Overlaps(y) {
							return fmt.Errorf("route %s of %s overlaps %s of %s", x, a, y, b)
						}
					}
				}
			}
		}
		for _, nd := range d.DNS {
			var keep []netmap.DNSRoute
			for _, x := range s.DNS {
				if x.Domain != nd.Domain {
					keep = append(keep, x)
				}
			}
			s.DNS = append(keep, nd)
		}
		sort.Slice(s.DNS, func(i, j int) bool { return s.DNS[i].Domain < s.DNS[j].Domain })
		added := 0
		if o.ReplaceRules {
			s.ACLs = append([]ACL{}, d.Rules...)
			added = len(d.Rules)
		} else {
			for _, r := range d.Rules {
				dup := false
				for _, x := range s.ACLs {
					if equal(x.Src, r.Src) && equal(x.Dst, r.Dst) && equal(x.Ports, r.Ports) {
						dup = true
						break
					}
				}
				if !dup {
					s.ACLs = append(s.ACLs, r)
					added++
				}
			}
		}
		if o.PruneGroups {
			used := map[string]bool{}
			for _, r := range s.ACLs {
				for _, sel := range append(append([]string{}, r.Src...), r.Dst...) {
					used[sel] = true
				}
			}
			for n := range s.Groups {
				if strings.HasPrefix(n, "group:") && !inFile[n] && !used[n] && n != AdminGroup {
					delete(s.Groups, n)
					for _, u := range s.Users {
						u.Groups = without(u.Groups, n)
					}
				}
			}
		}
		summary = fmt.Sprintf("%d groups, %d users, %d devices, %d rules added (%d rules in total)",
			len(d.Groups), len(d.Users), len(d.Devices), added, len(s.ACLs))
		return nil
	})
	return summary, err
}

// SSOLogin records a sign-in from the identity provider: it creates or
// updates the user, maps the IdP's groups to pqmesh groups (creating them),
// and with SyncGroups removes the user from groups the IdP granted at an
// earlier sign-in but no longer asserts (groups set by hand stay). It
// reports whether the user may administer the mesh.
func (s *State) SSOLogin(id sso.Identity, cfg sso.Config) (bool, error) {
	if err := ValidateUserName(id.User); err != nil {
		return false, err
	}
	email := id.Email
	if email != "" && !emailRE.MatchString(email) {
		email = ""
	}
	mapped := cfg.MapGroups(id.Groups)
	admin := false
	err := s.mutate(func() error {
		if s.Groups == nil {
			s.Groups = map[string]*Group{}
		}
		if s.Users == nil {
			s.Users = map[string]*User{}
		}
		for _, g := range mapped {
			if !s.groupExists(g) {
				s.Groups[g] = &Group{Name: g, Description: SSOGroupDescription}
			}
		}
		u := s.Users[id.User]
		if u == nil {
			u = &User{Name: id.User}
			s.Users[id.User] = u
		}
		if email != "" {
			u.Email = email
		}
		now := map[string]bool{}
		for _, g := range mapped {
			now[g] = true
		}
		dropped := map[string]bool{}
		if cfg.SyncGroups {
			for _, g := range u.SSOGroups {
				if !now[g] {
					dropped[g] = true
				}
			}
		}
		keep := []string{}
		for _, g := range u.Groups {
			if !dropped[g] {
				keep = append(keep, g)
			}
		}
		u.SSOGroups = append([]string{}, mapped...)
		gs := append(keep, mapped...)
		sort.Strings(gs)
		u.Groups = dedupe(gs)
		for _, g := range u.Groups {
			if g == AdminGroup {
				admin = true
			}
		}
		return nil
	})
	return admin, err
}

// SSOGroupDescription is the description of groups that SSO created.
const SSOGroupDescription = "from SSO"

// AuditTail returns the last n audit entries, oldest first.
func (s *State) AuditTail(n int) []json.RawMessage {
	b, err := os.ReadFile(s.path("audit.log"))
	if err != nil {
		return []json.RawMessage{}
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := make([]json.RawMessage, 0, len(lines))
	for _, l := range lines {
		if json.Valid([]byte(l)) {
			out = append(out, json.RawMessage(l))
		}
	}
	return out
}

// keepSSO carries over the SSO-granted groups of prev that are still in groups.
func keepSSO(prev *User, groups []string) []string {
	if prev == nil {
		return nil
	}
	in := map[string]bool{}
	for _, g := range groups {
		in[g] = true
	}
	var out []string
	for _, g := range prev.SSOGroups {
		if in[g] {
			out = append(out, g)
		}
	}
	return out
}
