# Reaching internal networks: subnet routes and split DNS

A **subnet router** is a pqmesh node that sits on an internal network (a site's
LAN behind an Opengear appliance, a server room, an office) and carries mesh
traffic into it. Devices that an access rule allows then reach the hosts on
that network directly, by their usual names and with their usual HTTPS
certificates: no proxy settings, no port forwarding, nothing installed on the
hosts themselves.

pqmesh is an IP-level tunnel. A browser on a mesh device connects to
`app.corp.example.com`, your DNS answers with the app's internal address, and
the packets travel through the CNSA 2.0 tunnel to the router, which hands them
to the app. TLS still runs end to end between the browser and the app: the
browser checks the app's own certificate for the name it typed, exactly as in
the office. pqmesh never terminates, inspects or re-signs that TLS.

## Set it up

```bash
# 1. The router: a pqmesh node on the internal network (Linux or the Docker image)
pqmesh-control device --name og-site42 --route 10.42.0.0/24

# 2. Who may reach it (a rule whose --dst names the network)
pqmesh-control acl --src group:netops --dst 10.42.0.0/24

# 3. Optional: internal names resolve through the internal DNS server
pqmesh-control dns --domain site42.example.com --server 10.42.0.53
```

Devices pick up the change within seconds. `pqmesh-control device --name
alice-laptop` shows which networks a device reaches and through which router.

## How it works

* **Routes are granted, never implied.** A rule's `--dst` may name a network
  (`10.42.0.0/24`, or a part of one such as `10.42.0.10/32` for a single host).
  The device then reaches the overlap of that network and the router's
  routes. A device selector never grants a route, not even `*`. A network rule
  does not grant the router's own overlay address either.
* **Both ends enforce it.** The grant becomes IPsec traffic selectors on both
  the device and the router (separate CHILD_SAs for device and routed traffic),
  so a device cannot reach more of the network by editing its own
  configuration. Service rules (`--port`) for networks are not supported yet.
* **The router forwards and masquerades.** On Linux and in the Docker image the
  agent turns on IP forwarding and adds `iptables` rules (comment
  `pqmesh-route`): forwarding between the overlay and the network, and
  masquerading, so hosts on the network answer the router and need no route
  back to the overlay. It removes them again when the route is withdrawn. The
  Docker image runs with `--network host`, so the rules are the host's: on an
  appliance with its own firewall, allow forwarding between `ipsec0` (the
  userspace data plane) and the LAN interface.
* **Split DNS** sends queries for the domain (and its subdomains) to its
  servers through the tunnel; everything else uses the normal resolver. A
  device receives a domain only if a rule lets it reach the servers' network.
  On Windows the agent adds NRPT rules (comment `pqmesh`); see below for Linux.
* **Fail closed.** On Windows the routes go to the pqmesh adapter, so traffic
  for a routed network has no way out except the tunnel. On Linux the routes
  live in charon's routing table 220 while the tunnel is up.

## Platform notes

| | Router | Client routes | Split DNS |
|---|---|---|---|
| Linux (tarball, systemd) | yes | yes (table 220) | not yet: use your resolver's per-domain forwarding (e.g. `resolvectl`) |
| Docker / Opengear | yes | yes | n/a (appliances use their own DNS) |
| Windows (experimental) | no | yes (pqmesh adapter) | yes (NRPT) |
| macOS (planned) | no | planned | planned |

## Limits

* Routes may not overlap the overlay range or another router's routes (no
  redundant routers for the same network yet).
* IPv4 routes need an IPv4 overlay (the default) and IPv6 routes an IPv6 one.
* A Windows device that is itself on a routed network (a laptop in the
  office) reaches it directly: pqmesh leaves networks the device is on alone.
  Linux devices do not do this yet: keep them out of the rule while they sit
  on the routed network.
* No exit node (default route) yet.
