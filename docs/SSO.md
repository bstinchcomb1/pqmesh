# Single sign-on for the admin web UI

pqmesh can send administrators to your identity provider (IdP) to sign in to the admin
web UI, using **SAML 2.0** (Shibboleth, ADFS, Okta, Entra ID, Keycloak and others) or
**OpenID Connect** (Keycloak, Entra ID, Okta, Google, Authentik and others). The IdP also
decides group membership: map IdP groups to pqmesh groups, and pqmesh creates users and
updates their groups at each sign-in.

What changes when SSO is on:

| Where | SSO off | SSO on |
|---|---|---|
| Web UI inside the mesh (`http://<control overlay IP>:8080/admin/`) | devices owned by a member of `group:admins` | anyone in the mesh is sent to the IdP; only members of `group:admins` (directly or through a mapped IdP group) get in |
| Loopback UI on the control host (`127.0.0.1:8081`) | open to local users | unchanged: open to local users (break-glass) |
| `pqmesh-control` CLI | full control | unchanged |
| Device tunnels | unchanged: certificate-based, SSO plays no part | unchanged |

SSO is for people who administer the mesh. It does not change how devices authenticate
to each other: that stays ML-DSA-87 certificates in IKEv2.

## Before you start

* **Public URL.** The IdP sends browsers back to pqmesh, so it needs the address
  administrators use for the UI. The default is `http://<control overlay IP>:8080`. That
  address is only reachable inside the mesh, so traffic between the browser and pqmesh
  runs in the CNSA 2.0 tunnel; plain `http` is fine there. Set `--public-url` if you
  put a reverse proxy in front.
* **Admin group.** Decide which IdP group grants `group:admins`, e.g.
  `cn=netops,ou=groups,dc=example,dc=org` (an LDAP DN in `isMemberOf`) or an OIDC group
  called `pqmesh-admins`.
* **Keep a way in.** The loopback UI and the CLI on the control host keep working
  whatever the IdP does.

## SAML 2.0 (Shibboleth IdP and others)

```bash
# 1. Give pqmesh the IdP's metadata (Shibboleth: https://<idp>/idp/shibboleth)
pqmesh-control sso saml --idp-metadata idp-metadata.xml

# 2. Give the IdP pqmesh's metadata
pqmesh-control sso sp-metadata > pqmesh-sp.xml

# 3. Map the IdP group that may administer the mesh
pqmesh-control sso map --idp-group "cn=netops,ou=groups,dc=example,dc=org" --group group:admins
pqmesh-control sso show
```

What pqmesh requires of a SAML response, and checks:

* Web Browser SSO: pqmesh sends an AuthnRequest with the HTTP-Redirect binding and takes
  the Response with HTTP-POST. Unsolicited (IdP-initiated) responses are refused.
* The Response, the assertion or both are signed: RSA (PKCS#1 v1.5 or PSS) or ECDSA, with
  SHA-256, SHA-384 or SHA-512, exclusive canonicalisation. SHA-1 is refused.
* One assertion, not encrypted (see below), from the IdP's entity ID, for pqmesh's entity
  ID (audience), with a bearer confirmation for pqmesh's ACS URL that has not expired,
  answering the request pqmesh sent. Each assertion is accepted once.
* Signature wrapping defences: IDs must be unique, the signature must reference the
  element it is attached to, and only the signed element is read.
* User name: `eduPersonPrincipalName`, then `mail`, then `uid` (by `urn:oid:` name or
  friendly name), else a persistent NameID. Change with `--username-attr`.
* Groups: `isMemberOf` or `memberOf` (`--group-attr`). E-mail: `mail` (`--email-attr`).

**Encryption.** pqmesh does not decrypt assertions: the browser path already runs inside
the CNSA 2.0 tunnel, and SAML's XML encryption would add RSA key transport, which
CNSA 2.0 does not allow. Turn encryption off for pqmesh at the IdP.

### Shibboleth IdP 4.x/5.x configuration

These snippets are a starting point; they follow the Shibboleth documentation's
standard layout. pqmesh's tests run against a pysaml2 IdP set up the same way (signed
Response, `urn:oid` attributes, SHA-256, no encryption), not against a Shibboleth
installation, because shibboleth.net could not be reached from the test environment.

`conf/metadata-providers.xml`: load pqmesh's metadata.

```xml
<MetadataProvider id="pqmesh" xsi:type="FilesystemMetadataProvider"
                  metadataFile="%{idp.home}/metadata/pqmesh-sp.xml"/>
```

`conf/relying-party.xml`: turn assertion encryption off for pqmesh only.

```xml
<util:list id="shibboleth.RelyingPartyOverrides">
    <bean parent="RelyingPartyByName" c:relyingPartyIds="http://100.96.0.1:8080/admin/sso/saml/metadata">
        <property name="profileConfigurations">
            <list>
                <bean parent="SAML2.SSO" p:encryptAssertions="false"/>
            </list>
        </property>
    </bean>
</util:list>
```

`conf/attribute-filter.xml`: release the user name, e-mail and groups to pqmesh.

```xml
<AttributeFilterPolicy id="pqmesh">
    <PolicyRequirementRule xsi:type="Requester" value="http://100.96.0.1:8080/admin/sso/saml/metadata"/>
    <AttributeRule attributeID="eduPersonPrincipalName"><PermitValueRule xsi:type="ANY"/></AttributeRule>
    <AttributeRule attributeID="mail"><PermitValueRule xsi:type="ANY"/></AttributeRule>
    <AttributeRule attributeID="isMemberOf"><PermitValueRule xsi:type="ANY"/></AttributeRule>
</AttributeFilterPolicy>
```

Replace `http://100.96.0.1:8080/admin/sso/saml/metadata` with the entity ID that
`pqmesh-control sso show` prints. Shibboleth's defaults (sign the Response, RSA-SHA256,
`urn:oid` attribute names) need no change.

## OpenID Connect

```bash
# register a confidential client at the IdP with redirect URI
#   http://<control overlay IP>:8080/admin/sso/oidc/callback
pqmesh-control sso oidc --issuer https://login.example.org/realms/corp \
    --client-id pqmesh --client-secret-file /etc/pqmesh/oidc-secret
pqmesh-control sso map --idp-group pqmesh-admins --group group:admins
# or map a whole family of IdP groups: pqmesh-netops -> group:netops, ...
pqmesh-control sso set --group-prefix pqmesh-
```

pqmesh uses the authorization code flow with PKCE (S256), authenticates to the token
endpoint with `client_secret_basic` (leave the secret out for a public client), and
checks the ID token: signature (RS256/384/512, PS256/384/512 or ES256/384/512; RSA keys
of 2048 bits or more; `none` and HMAC refused), issuer, audience and `azp`, expiry,
not-before, issued-at and the nonce. User name: `preferred_username`, then `email`, then
`sub` (`--username-claim`); groups: `groups` (`--groups-claim`). Ask your IdP to put
groups in the ID token (Keycloak: a "Group Membership" mapper; Entra ID:
`groupMembershipClaims`).

Keys come from the IdP's `jwks_uri` and are refreshed when a token names an unknown key.
To pin them instead: `--jwks-file keys.json`.

## Enrolling devices by signing in

With OpenID Connect configured, people can enrol their own devices by signing in with
the browser, instead of being handed a join token:

```bash
pqmesh-control sso device-login --on      # register http://localhost:41113/callback
                                          # as a redirect URI of the same client
pqmesh-control login-link                 # give people this link (it holds no secret)
```

On the device, the person pastes the link into the pqmesh app (or runs `pqmeshd login
<link>`), signs in in the browser that opens, and the device is enrolled as theirs, with
their groups' access. How it works:

1. The device creates its key and sends its certificate request to the control node's join
   address, signed with that key. The control node answers with the IdP's sign-in URL,
   signed with the control node's key. The link pins the CA and that key, so nobody on the
   way can substitute a sign-in page of their own.
2. The person signs in; the browser returns to `http://localhost:41113/callback` on the
   device itself. The control node needs no public web address.
3. The device hands the code and its PKCE verifier to the control node, signed with its
   key. The control node redeems the code, checks the ID token (signature in the FIPS
   provider, issuer, audience, expiry, and a nonce only this sign-in knows), and enrols
   the device owned by that person.

Only people in a mapped group (or already known to pqmesh) may enrol. SAML device sign-in
is not available yet: use join tokens with a SAML IdP.

## Groups and sync

* `sso map --idp-group VALUE --group group:NAME` maps one IdP group.
* `sso set --group-prefix P` maps every IdP group starting with `P`: `P` + `netops`
  becomes `group:netops`. Groups that do not exist yet are created with the description
  "from SSO".
* `sso set --sync-groups=true` makes the IdP authoritative for what it granted: at each
  sign-in, a user loses the groups the IdP granted before but no longer asserts. Groups
  you assigned by hand (CLI, UI, API, import) stay.
* Group membership is read at sign-in. A session lasts 8 hours (`--session-hours`); to
  cut someone off sooner, remove them from `group:admins` with the CLI, which takes effect
  on their next request.

Every sign-in, refusal and sign-out is in the audit log (`pqmesh-control audit`), with
the IdP groups that came with it.

## Compliance note

Signatures on SAML responses and ID tokens are verified by the OpenSSL FIPS provider,
like every other check in pqmesh; session IDs and PKCE verifiers come from its DRBG. The
HTTPS connections from the control node to an OIDC provider (discovery, keys, token
exchange) use Go's TLS, which is outside the FIPS boundary. If that matters for your
accreditation, pin the keys (`--jwks-file`) and put the token endpoint behind a
FIPS-validated TLS proxy, or use SAML, which needs no server-to-server connection. See
[COMPLIANCE.md](COMPLIANCE.md).

## Troubleshooting

| Message on the sign-in page | Fix |
|---|---|
| the IdP encrypted the assertion | turn encryption off for pqmesh (Shibboleth: `encryptAssertions="false"`) |
| signature algorithm ... not accepted | the IdP signs with SHA-1: set RSA-SHA256 |
| assertion is meant for another service | the IdP has a different entity ID for pqmesh: register `sso sp-metadata` again |
| the IdP released no user name attribute | release `eduPersonPrincipalName`, `mail` or `uid`, or set `--username-attr` |
| Signed in, but not an administrator | the user's IdP groups map to nothing in `group:admins`: `sso show`, `sso map` |
| SAML response answers no login started here | start from the pqmesh UI (not from the IdP's portal), within 10 minutes |
| ID token has no user name claim | set `--username-claim` |
| ID token signature does not verify | the IdP rotated keys and you pinned them: update `--jwks-file` |

The interop test, `lab/sso-interop.sh`, runs the whole flow against pysaml2 and a
jwcrypto-based OpenID provider; see [VALIDATION.md](VALIDATION.md).
