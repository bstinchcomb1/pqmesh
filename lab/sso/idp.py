#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The pqmesh Authors
"""Test identity providers for lab/sso-interop.sh.

saml  A SAML 2.0 IdP built on pysaml2 (which signs with xmlsec1, i.e.
      libxml2 + OpenSSL), set up the way a Shibboleth IdP is by default:
      entity ID .../idp/shibboleth, HTTP-Redirect SSO, HTTP-POST response,
      signed Response with an unsigned assertion, RSA-SHA256 + exclusive
      c14n, attributes released by urn:oid name (eduPersonPrincipalName,
      mail, isMemberOf), transient NameID, no encryption.
oidc  An OpenID provider whose ID tokens are signed by jwcrypto.

POST /ctl {"mode": ..., "user": ...} switches the next response's variant.
Test-only: no TLS, auto-approves every login.
"""
import base64
import json
import os
import re
import sys
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "alice": {"eduPersonPrincipalName": ["alice@example.org"], "mail": ["alice@example.org"],
              "isMemberOf": ["cn=netops,ou=groups,dc=example,dc=org", "cn=staff,ou=groups,dc=example,dc=org"]},
    "dave": {"eduPersonPrincipalName": ["dave@example.org"], "mail": ["dave@example.org"],
             "isMemberOf": ["cn=staff,ou=groups,dc=example,dc=org"]},
}
STATE = {"mode": "default", "user": "alice"}


def saml_server(args):
    from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
    from saml2.config import IdPConfig
    from saml2.metadata import entity_descriptor
    from saml2.saml import NAME_FORMAT_URI, NAMEID_FORMAT_TRANSIENT
    from saml2.server import Server
    import saml2

    base = args["base"]
    conf = {
        "entityid": "https://idp.example.org/idp/shibboleth",
        "service": {"idp": {
            "endpoints": {"single_sign_on_service": [(base + "/idp/profile/SAML2/Redirect/SSO", BINDING_HTTP_REDIRECT)]},
            "policy": {"default": {"lifetime": {"minutes": 5}, "name_form": NAME_FORMAT_URI}},
            "name_id_format": [NAMEID_FORMAT_TRANSIENT],
            "want_authn_requests_signed": False,
        }},
        "key_file": args["key"], "cert_file": args["cert"],
        "xmlsec_binary": "/usr/bin/xmlsec1",
        "attribute_map_dir": os.path.join(os.path.dirname(saml2.__file__), "attributemaps"),
        "signing_algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "digest_algorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
    }
    if args.get("sp_metadata"):
        # also a second SP (same ACS, other entity ID) for the audience test
        other = args["sp_metadata"] + ".other.xml"
        with open(args["sp_metadata"]) as f, open(other, "w") as g:
            g.write(re.sub(r'entityID="[^"]+"', 'entityID="https://other-sp.example.org/shibboleth"', f.read(), count=1))
        conf["metadata"] = {"local": [args["sp_metadata"], other]}
    c = IdPConfig()
    c.load(conf)
    if args.get("print_metadata"):
        print(str(entity_descriptor(c)))
        return None
    idp = Server(config=c)

    def sso(query):
        q = urllib.parse.parse_qs(query)
        req = idp.parse_authn_request(q["SAMLRequest"][0], BINDING_HTTP_REDIRECT).message
        ra = idp.response_args(req)
        mode = STATE["mode"]
        sign_response = mode in ("default", "both", "tamper", "audience", "sha1")
        sign_assertion = mode in ("assertion", "both")
        if mode == "unsigned":
            sign_response = sign_assertion = False
        if mode == "audience":
            ra["sp_entity_id"] = "https://other-sp.example.org/shibboleth"
        sha = "1" if mode == "sha1" else "256"
        resp = idp.create_authn_response(
            USERS[STATE["user"]], userid=STATE["user"],
            authn={"class_ref": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                   "authn_auth": "https://idp.example.org/idp/shibboleth"},
            sign_response=sign_response, sign_assertion=sign_assertion, encrypt_assertion=False,
            sign_alg=("http://www.w3.org/2000/09/xmldsig#rsa-sha1" if sha == "1" else conf["signing_algorithm"]),
            digest_alg=("http://www.w3.org/2000/09/xmldsig#sha1" if sha == "1" else conf["digest_algorithm"]),
            name_id_policy=None, **{k: v for k, v in ra.items() if k != "name_id_policy"})
        xml = str(resp)
        if mode == "tamper":
            xml = xml.replace("alice@example.org", "mallory@example.org")
        form = idp.apply_binding(BINDING_HTTP_POST, xml, ra["destination"], q.get("RelayState", [""])[0], response=True)
        return form["data"]
    return sso


def oidc_server(args):
    from jwcrypto import jwk, jwt

    base = args["base"]
    keys = {"RS256": jwk.JWK.generate(kty="RSA", size=3072, kid="rsa1", use="sig"),
            "ES384": jwk.JWK.generate(kty="EC", crv="P-384", kid="ec1", use="sig")}
    keys["PS256"] = keys["RS256"]
    jwks = jwk.JWKSet()
    jwks.add(keys["RS256"])
    jwks.add(keys["ES384"])
    codes = {}

    def auth(query):
        q = dict(urllib.parse.parse_qsl(query))
        code = uuid.uuid4().hex
        codes[code] = q
        return q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})

    def token(body, basic):
        f = dict(urllib.parse.parse_qsl(body))
        q = codes.pop(f.get("code"), None)
        if q is None:
            return 400, {"error": "invalid_grant"}
        if basic != ("pqmesh", "s3cret-oidc"):
            return 401, {"error": "invalid_client"}
        import hashlib
        ch = base64.urlsafe_b64encode(hashlib.sha256(f["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if ch != q["code_challenge"] or f.get("redirect_uri") != q["redirect_uri"]:
            return 400, {"error": "invalid_grant", "error_description": "PKCE or redirect_uri"}
        mode, user = STATE["mode"], STATE["user"]
        now = int(time.time())
        claims = {"iss": base, "aud": "pqmesh", "sub": uuid.uuid5(uuid.NAMESPACE_DNS, user).hex, "iat": now,
                  "exp": now + 300, "nonce": q["nonce"], "preferred_username": user,
                  "email": USERS[user]["mail"][0],
                  "groups": ["pqmesh-admins"] if user == "alice" else ["pqmesh-staff"]}
        alg = mode if mode in keys else "RS256"
        if mode == "audience":
            claims["aud"] = "another-client"
        if mode == "expired":
            claims["exp"] = now - 600
        if mode == "none":
            h = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
            p = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            return 200, {"id_token": h + "." + p + ".", "token_type": "Bearer", "access_token": "x"}
        t = jwt.JWT(header={"alg": alg, "kid": keys[alg].key_id, "typ": "JWT"}, claims=claims)
        t.make_signed_token(keys[alg])
        return 200, {"id_token": t.serialize(), "token_type": "Bearer", "access_token": "x"}

    meta = {"issuer": base, "authorization_endpoint": base + "/auth", "token_endpoint": base + "/token",
            "jwks_uri": base + "/jwks", "response_types_supported": ["code"],
            "id_token_signing_alg_values_supported": ["RS256", "PS256", "ES384"],
            "code_challenge_methods_supported": ["S256"]}
    return {"auth": auth, "token": token, "meta": meta, "jwks": json.loads(jwks.export(private_keys=False))}


def main():
    kind = sys.argv[1]
    args = json.loads(sys.argv[2])
    if kind == "saml" and args.get("print_metadata"):
        saml_server(args)
        return
    h = saml_server(args) if kind == "saml" else oidc_server(args)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            sys.stderr.write("idp: " + fmt % a + "\n")

        def send(self, code, body, ctype="application/json", headers=()):
            b = body if isinstance(body, bytes) else (json.dumps(body) if not isinstance(body, str) else body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if kind == "saml" and path == "/idp/profile/SAML2/Redirect/SSO":
                self.send(200, h(query), "text/html")
            elif kind == "oidc" and path == "/.well-known/openid-configuration":
                self.send(200, h["meta"])
            elif kind == "oidc" and path == "/jwks":
                self.send(200, h["jwks"])
            elif kind == "oidc" and path == "/auth":
                self.send(302, b"", "text/plain", [("Location", h["auth"](query))])
            else:
                self.send(404, {"error": "not found"})

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
            if self.path == "/ctl":
                STATE.update(json.loads(body))
                self.send(200, STATE)
            elif kind == "oidc" and self.path == "/token":
                basic = None
                m = re.match(r"Basic (.+)", self.headers.get("Authorization", ""))
                if m:
                    u, _, p = base64.b64decode(m.group(1)).decode().partition(":")
                    basic = (urllib.parse.unquote(u), urllib.parse.unquote(p))
                code, out = h["token"](body, basic)
                self.send(code, out)
            else:
                self.send(404, {"error": "not found"})

    port = int(urllib.parse.urlparse(args["base"]).port)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
