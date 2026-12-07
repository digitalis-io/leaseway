<p align="center">
  <a href="https://digitalis.io">
    <img src="docs/img/digitalis.png" alt="Digitalis.io" width="300">
  </a>
</p>

<p align="center">
  <em>Built and maintained by <a href="https://digitalis.io">Digitalis.io</a></em>
</p>

# Leaseway

A browser client for OpenBao and Vault. Sign in, get short-lived database or Kubernetes credentials, and open a terminal that is already logged in: cqlai for Cassandra, psql for PostgreSQL, or a shell with kubectl and k9s for Kubernetes. Closing the terminal revokes the credentials.

The Vault token and the database password stay on the server. The browser only ever sees a session cookie and the terminal output. A Kubernetes console is a shell, so its user can read the service account token from the kubeconfig inside it. With console isolation on (`LEASEWAY_CONSOLE_UID_BASE`, or `consoleIsolation.enabled` in the chart), each console runs as its own unprivileged user, so it cannot read another console's token or the server's memory. It is off by default, when all consoles share the server's user, and Kubernetes consoles stay off until it is on.

<p align="center">
  <img src="docs/img/leaseway-login.png" alt="Leaseway sign-in page with LDAP and single sign-on options" width="360">
  <img src="docs/img/leaseway-cassandra.webp" alt="Leaseway with a Cassandra credential and an open cqlai console" width="620">
</p>

## Quick start

Needs Docker, Go, Node with pnpm, and `openssl`. This starts OpenBao, Cassandra, PostgreSQL and a one-node k3s cluster on loopback and runs Leaseway beside them. k3s runs as a privileged container.

```sh
make start-dev       # certificates, containers, and Vault configuration
make run-image       # build the image and start Leaseway on :8080
```

Open <http://localhost:8080> and sign in as `alice` with `alice-dev-password`. Pick a role, choose **Get credentials**, then **Open console**. For Kubernetes, type `dev` or `staging` next to the `viewer` role first (read-only), or use `dev-admin` for admin rights in `dev`. The dev stack runs Leaseway as root with only the `SETUID`, `SETGID`, `CHOWN` and `KILL` capabilities, which is what keeps each console apart.

Rebuild after a code change with `make run-image` again. `make help` lists every target.

## Examples

### Run the image against your own Vault

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -e LEASEWAY_VAULT_ADDR=https://vault.example.com:8200 \
  -e LEASEWAY_AUTH_MOUNTS=userpass,ldap \
  -e LEASEWAY_ALLOW_INSECURE_LISTEN=true \
  ghcr.io/digitalis-io/leaseway
```

The image listens on `0.0.0.0:8080`, so it needs `LEASEWAY_ALLOW_INSECURE_LISTEN` unless you give it a TLS certificate. Publish the port on loopback only, or put a TLS proxy in front.

### Describe your clusters

If Vault does not say where the database is, or the cluster needs client certificates, list it in a YAML file. See [docs/CLUSTERS.md](docs/CLUSTERS.md).

```yaml
clusters:
  - name: my-cassandra
    engine: cassandra
    address: 10.0.0.10:9042
    match: {mount: database, connection: my-cassandra}
    tls:
      enabled: true
      verify: true
      ca_file: /certs/ca.crt
      client:
        source: vault_pki          # files | vault_kv | vault_pki | upload
        mount: pki
        role: cassandra-client
```

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/clusters.yaml:/etc/leaseway/clusters.yaml:ro" \
  -v "$PWD/certs:/certs:ro" \
  -e LEASEWAY_CLUSTERS_FILE=/etc/leaseway/clusters.yaml \
  -e LEASEWAY_VAULT_ADDR=https://vault.example.com:8200 \
  -e LEASEWAY_ALLOW_INSECURE_LISTEN=true \
  ghcr.io/digitalis-io/leaseway
```

### Open a Kubernetes console

Enable the Kubernetes secrets engine in Vault and give users `update` on `kubernetes/creds/<role>` and `list` on `kubernetes/roles`. Leaseway lists the mount beside the database mounts and asks for a namespace when a role allows more than one. The console finds the API server in the mount's `kubernetes_host` when the user may also `read` `kubernetes/config`; otherwise list it in the clusters file:

```yaml
clusters:
  - name: prod-k8s
    engine: kubernetes
    address: api.k8s.example.com:6443
    match: {mount: kubernetes}
    tls:
      ca_file: /certs/k8s-ca.crt
```

The console is `/bin/sh` with `KUBECONFIG` set to a file in the console's private directory, holding the token and namespace. A shell is more than a database client, so Kubernetes consoles are refused unless each console runs as its own user (or the unsafe, development-only `LEASEWAY_KUBE_ALLOW_SHARED_UID` is set). Set `LEASEWAY_CONSOLE_UID_BASE` to the first of a range of unused user ids, and run the server as root with only the `SETUID`, `SETGID`, `CHOWN` and `KILL` capabilities:

```sh
docker run --rm -p 127.0.0.1:8080:8080 \
  --user 0:0 --cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add CHOWN --cap-add KILL \
  --security-opt no-new-privileges \
  -e LEASEWAY_CONSOLE_UID_BASE=20000 \
  -e LEASEWAY_VAULT_ADDR=https://vault.example.com:8200 \
  -e LEASEWAY_ALLOW_INSECURE_LISTEN=true \
  ghcr.io/digitalis-io/leaseway
```

With the Helm chart set `consoleIsolation.enabled=true`; the namespace must allow the baseline Pod Security level. Leaseway checks at start-up that it can do this and refuses to run if it cannot. Every console, database or Kubernetes, then runs as a user from that range with no capabilities. When it closes, its directory and any files it left directly in `/tmp` are removed. The server copies the CA file a cluster names into the console's own directory, so key and certificate files you mount can stay readable by root only (the chart mounts its Secrets with mode `0440`, owned by root with the pod's `fsGroup` as group). A key that other users can read, such as a world-readable bind mount, can be read from a console, and Docker on macOS does not enforce the mode of a bind mount at all. A server without `DAC_OVERRIDE` cannot read a `0600` file owned by another user either, so a bind-mounted key must be readable by root. In the dev stack the client key (`dev/certs/client.key`) is mounted and can be read from a console; the CA and server keys are not mounted. The consoles still share the container's network, so they can reach Vault, though they hold no token for it. If Vault and the clusters file do not give the API server, the user types it. Set `LEASEWAY_CQL_ALLOWED_HOSTS` to limit typed addresses, so a service account token cannot go to an address the user chooses; despite the name, it limits every typed address. Revoking the lease makes Vault delete the service account and role bindings it created, which ends the token. A role with a fixed `service_account_name` has nothing to delete, so its token stays valid until its own TTL ends; keep `token_default_ttl` short.

### Sign in with OIDC

OIDC needs the address the browser uses, and the same callback address allowed in the Vault OIDC role and in the identity provider.

```sh
export LEASEWAY_PUBLIC_URL=https://leaseway.example.com   # callback is /oidc/callback
export LEASEWAY_AUTH_MOUNTS=oidc,ldap
export LEASEWAY_OIDC_ROLE=leaseway
```

### Deploy to Kubernetes

```sh
helm install leaseway charts/leaseway -n leaseway --create-namespace \
  --set config.vaultAddr=https://vault.example.com:8200
```

Ingress, certificates and the clusters file are covered in [charts/leaseway](charts/leaseway/README.md).

## Configuration

Every setting is a flag and an environment variable. The flag wins.

| Variable | Type | Default | Example |
|----------|------|---------|---------|
| `LEASEWAY_LISTEN` | address | `127.0.0.1:8080` | `0.0.0.0:8080` |
| `LEASEWAY_TLS_CERT`, `LEASEWAY_TLS_KEY` | file | none | `/tls/tls.crt` |
| `LEASEWAY_ALLOW_INSECURE_LISTEN` | bool | `false` | `true` |
| `LEASEWAY_LOG_LEVEL` | string | `info` | `debug` |
| `LEASEWAY_VAULT_ADDR` | URL | `BAO_ADDR`, `VAULT_ADDR`, else `http://127.0.0.1:8200` | `https://vault.example.com:8200` |
| `LEASEWAY_AUTH_MOUNTS` | list | discovered from Vault | `userpass,ldap:corp,oidc` |
| `LEASEWAY_PUBLIC_URL` | URL | none | `https://leaseway.example.com` |
| `LEASEWAY_OIDC_ROLE` | string | the mount's default role | `leaseway` |
| `LEASEWAY_SESSION_IDLE` | duration | `30m` | `15m` |
| `LEASEWAY_SESSION_MAX` | duration | `8h` | `4h` |
| `LEASEWAY_CONSOLE_IDLE` | duration | `15m` | `0` turns it off |
| `LEASEWAY_MAX_CONSOLES` | int | `5` | `3` |
| `LEASEWAY_CLUSTERS_FILE` | file | none | `/etc/leaseway/clusters.yaml` |
| `LEASEWAY_ALLOW_CERT_UPLOAD` | bool | `false` | `true` |
| `LEASEWAY_CQLAI_PATH`, `LEASEWAY_PSQL_PATH` | file | `cqlai`, `psql` | `/usr/local/bin/cqlai` |
| `LEASEWAY_CONSOLE_UID_BASE` | int | `0` (off); at least `1000` when set | `20000` |
| `LEASEWAY_CONSOLE_UID_COUNT` | int | `1000` | `200` (also the most consoles open at once) |
| `LEASEWAY_KUBE_ALLOW_SHARED_UID` | bool | `false` | `true` (unsafe; development only) |
| `LEASEWAY_KUBE_SHELL` | file | `/bin/sh` | `/usr/bin/bash` (needs a derived image) |
| `LEASEWAY_CQL_HOST` | host | read from Vault, else ask | `10.0.0.10` |
| `LEASEWAY_CQL_PORT` | int | `9042` | `9142` |
| `LEASEWAY_CQL_TLS` | bool | `false` | `true` |
| `LEASEWAY_CQL_CA_FILE` | file | none | `/certs/ca.crt` |
| `LEASEWAY_CQL_CLIENT_CERT`, `LEASEWAY_CQL_CLIENT_KEY` | file | none | `/certs/client.crt` |
| `LEASEWAY_CQL_INSECURE_SKIP_VERIFY` | bool | `false` | `true` |
| `LEASEWAY_CQL_DISALLOW_SKIP_VERIFY` | bool | `false` | `true` |

The `LEASEWAY_CQL_*` settings define one cluster called `default`. Use a clusters file for more than one.

## How it works

- Sign-in goes to Vault (userpass, LDAP or OIDC). Leaseway keeps the token in memory, keyed by a random session cookie that is HttpOnly and SameSite=Strict.
- Asking for credentials reads `database/creds/<role>`, or writes `kubernetes/creds/<role>` with a namespace, with the user's own token, so Vault policy decides who gets what.
- A console is a client program in a pseudo-terminal with the credentials in its environment, reached over a WebSocket with a single-use ticket.
- With `LEASEWAY_CONSOLE_UID_BASE` set, each console runs as its own user from a pool, with no capabilities and no supplementary groups. When it closes, every process of that user is killed, its files are removed, and only then is the user reused.
- A console ends, and its credentials are revoked, when the tab closes, the program exits, the console sits idle, the lease expires, or the user signs out. A background sweep ends expired sessions.
- Nothing is stored on disk. A restart signs everyone out; Vault revokes the leftover credentials when they expire, so keep role TTLs short.
- Every console runs as the same Unix user in one container. A user with a shell (a Kubernetes console, or `\!` in psql) can read other consoles' environment and files, which hold their credentials, and anything mounted for the server: its TLS key and any client keys from `files` sources. Where the kernel lets a process trace others of the same user, the shell can also read Leaseway's memory, which holds every signed-in user's Vault token. Run Leaseway for one team that may see each other's credentials, not as a shared service.

More in [docs/](docs): [API](docs/API.md), [clusters](docs/CLUSTERS.md), [decisions](docs/DECISIONS.md), [progress and known limits](docs/PROGRESS.md).

## Development

| Command | Does |
|---------|------|
| `make build` | Build `bin/leaseway` with the web app embedded |
| `make start-dev`, `make stop-dev` | Start and stop the dev stack |
| `make web-dev`, `make web-mock` | Web app on :5173, against a running Leaseway or a mock |
| `make check` | Vet, unit tests, BDD scenarios, isolation tests, type check and browser tests |
| `make isolation` | Console isolation tests as root in a container with the server's four capabilities (needs Docker) |

## Contact and licence

Maintained by [Digitalis.io](https://digitalis.io), support at [digitalis.io/contact](https://digitalis.io/contact).

Licensed under the [Apache License 2.0](LICENSE).
