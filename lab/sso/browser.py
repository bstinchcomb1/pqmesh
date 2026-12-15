#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
"""Plays the administrator's browser for lab/sso-interop.sh: opens the
admin UI, follows the redirects to the IdP and back (posting the SAML
form like a browser would), then calls the admin API with the session.
Prints one JSON line: {"login": <final status>, "api": <status>, "you": ...}.
"""
import html
import json
import re
import sys
import urllib.parse

import requests

admin = sys.argv[1].rstrip("/")  # e.g. http://100.96.0.1:8080
s = requests.Session()
s.trust_env = False  # no proxies inside the lab namespace
out = {}
r = s.get(admin + "/admin/", allow_redirects=False)
hops = 0
while r.status_code in (301, 302, 303) and hops < 10:
    hops += 1
    loc = urllib.parse.urljoin(r.url, r.headers["Location"])
    r = s.get(loc, allow_redirects=False)
    if "SAMLResponse" in r.text:  # the IdP's auto-submitting POST form
        action = html.unescape(re.search(r'action="([^"]+)"', r.text).group(1))
        fields = {html.unescape(n): html.unescape(v) for n, v in
                  re.findall(r'<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"', r.text)}
        r = s.post(action, data=fields, allow_redirects=False)
out["login"] = r.status_code
if r.status_code >= 400:
    out["page"] = re.sub(r"<[^>]+>", " ", r.text).split("Sign in again")[0].strip()[-300:]
api = s.get(admin + "/admin/api/state", headers={"Accept": "application/json"})
out["api"] = api.status_code
if api.ok:
    v = api.json()
    out["you"], out["sso"] = v["you"], v.get("sso")
    # and a change through the API with the session (CSRF header required)
    ch = s.post(admin + "/admin/api/groups/group:netops/members", json={"add": [v["you"][4:]]},
                headers={"X-Pqmesh-Admin": "1"})
    out["change"] = ch.status_code
    lo = s.post(admin + "/admin/sso/logout", allow_redirects=False)
    out["logout"] = lo.status_code
    out["after_logout"] = s.get(admin + "/admin/api/state").status_code
print(json.dumps(out))
