# Running the control server on Kubernetes

The control server (the CA, the netmap API, the admin web UI and the join
listener) runs as a single-replica StatefulSet from the same image as the
Docker deployment. The manifests are in `deploy/kubernetes/`.

```
devices ──UDP 500/4500, TCP 7444──▶ Service pqmesh-control (LoadBalancer)
                                        │
                                        ▼
                         Pod pqmesh-control-0 (charon + agent + API)
                           │ PersistentVolume: /var/lib/pqmesh-control
                           │ Secret pqmesh-admin: the admin password
you ──HTTPS──▶ Ingress ──▶ Service pqmesh-admin (ClusterIP :8081)
```

## What the pod needs

* **`NET_ADMIN` and `NET_RAW`** in its own network namespace: it adds the
  overlay address, routes and the anti-spoof rule there. It is not privileged
  and changes nothing on the node.
* **`/dev/net/tun`**, mounted from the node (`hostPath`, `CharDevice`), for
  the default `libipsec` data plane (ESP in userspace, all crypto in the FIPS
  provider). The default device rules of containerd and CRI-O allow it. If
  your cluster's policy forbids `hostPath`, use a device plugin that offers
  `/dev/net/tun`, or `PQMESH_DATAPLANE=kernel` (the node kernel's XFRM; its
  crypto is then inside the compliance boundary).
* **A load balancer with UDP**: UDP 500 (IKE), UDP 4500 (NAT-T and ESP in
  UDP) and TCP 7444 (join listener). The load balancer's address translation
  is fine: IKE detects it and moves all traffic, ESP included, to UDP 4500.
  `externalTrafficPolicy: Local` keeps devices' real source addresses.
* **One replica, always.** The state is a single-writer store on one
  ReadWriteOnce volume. Kubernetes restarts the pod if it dies; devices keep
  their tunnels to each other meanwhile and reconnect to the control server
  when it is back.

## Deploy

1. Create the namespace and the admin password (12 characters or more; keep
   it out of your manifests and shell history):

   ```sh
   kubectl apply -f deploy/kubernetes/namespace.yaml
   kubectl -n pqmesh create secret generic pqmesh-admin \
       --from-file=password=/path/to/admin-password.txt
   ```

2. Apply the manifests, then read the load balancer's external IP:

   ```sh
   kubectl apply -k deploy/kubernetes
   kubectl -n pqmesh get svc pqmesh-control      # EXTERNAL-IP
   ```

3. Put that IP in `deploy/kubernetes/config.yaml` as `PQMESH_CONTROL_ENDPOINT`,
   apply again and restart the pod. The address is re-applied on every start,
   so the same two steps pick up a new address later.

   ```sh
   kubectl apply -k deploy/kubernetes
   kubectl -n pqmesh rollout restart statefulset/pqmesh-control
   kubectl -n pqmesh rollout status statefulset/pqmesh-control
   ```

   If your load balancer lets you choose its address up front
   (`loadBalancerIP`, a cloud annotation or a MetalLB pool), set it before the
   first start and skip the restart.

4. Open the admin web UI and sign in as `admin` with the password from step 1:

   ```sh
   kubectl -n pqmesh port-forward svc/pqmesh-admin 8081:8081
   # http://localhost:8081/admin/
   ```

   For regular use, publish it through your Ingress controller with TLS:
   edit and apply `deploy/kubernetes/ingress.example.yaml`.

5. Enrol devices as anywhere else: a join token or the sign-in link
   (docs/QUICKSTART.md).

   ```sh
   kubectl -n pqmesh exec pqmesh-control-0 -- pqmesh-control authkey --create --tag tag:laptops
   ```

Every `pqmesh-control` command works through `kubectl exec`:

```sh
alias pqc='kubectl -n pqmesh exec -i pqmesh-control-0 -- pqmesh-control'
pqc devices
pqc acl --src group:staff --dst tag:servers
```

## Health

* **Readiness** (`pqmesh-entrypoint health`): charon answers, the agent runs,
  and the last `pqverify` audit was COMPLIANT. A control server that fails the
  audit is taken out of the load balancer: it fails closed.
* **Liveness** (`pqmesh-entrypoint live`): only charon and the agent. An
  audit failure does not restart the pod, so you can inspect it:
  `kubectl -n pqmesh exec pqmesh-control-0 -- pqmesh-entrypoint verify`.

## Back up and restore

The PersistentVolume holds everything: the CA key, the directory, the rules
and the device certificates. Back it up with your volume snapshots, or:

```sh
kubectl -n pqmesh exec pqmesh-control-0 -- tar -C /var/lib/pqmesh-control -cf - . > pqmesh-control-backup.tar
```

The CA key is in that backup: store it as you would a private key, or
encrypt the CA key first (`pqmesh-control help ca-key`; then mount the
passphrase as a Secret and set `PQMESH_CA_PASS_FILE`).

## Load balancers that cannot mix UDP and TCP

Kubernetes 1.26 and later allow UDP and TCP ports on one LoadBalancer
Service, but some cloud load balancers still refuse it. Split the `join` port
into a second Service of type LoadBalancer. Give both Services the same
address if your load balancer supports that (MetalLB:
`metallb.universe.tf/allow-shared-ip`), because join tokens and sign-in links
name one address. Otherwise make tokens and links with
`--endpoint JOIN-IP:7444`.

## Settings

Everything in `config.yaml` is an environment variable of the image; the full
list is in [CONFIGURATION.md](CONFIGURATION.md). Changes need a pod restart.

## How this was tested

The pod's exact container settings (capabilities, the Secret file, the tun
device, the state volume) were run under Docker. Published ports stood in for
the load balancer's address translation. The checks: the sign-in page and a wrong
password (the rate limit is covered by unit tests); the password kept out of every child process's
environment; a new `PQMESH_CONTROL_ENDPOINT` picked up on restart; the state
surviving a restart; and a refusal to expose the admin listener without a
password. A device on another network then joined with a token through the
NAT. Its tunnel came up with ML-KEM-1024, ESP in UDP 4500, and it reached the
control API over that tunnel. The manifests have not yet been run on a real
cluster; reports are welcome.
