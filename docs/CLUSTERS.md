# Leaseway: clusters, engines and client certificates

Design for connecting a console to more than one database, of more than one kind, over TLS with client certificates. It replaces the single `-cql-*` settings, which stay as shorthand for one cluster.

## Concepts

| Term | Meaning |
|------|---------|
| Engine | A kind of database or cluster and the client program for it: `cassandra` (cqlai), `postgres` (psql), `kubernetes` (a shell with kubectl and k9s). More later (MySQL, MongoDB, Redis). |
| Cluster | A named place a console can connect: an engine, one or more addresses, and TLS settings. Defined by an administrator. |
| Certificate source | Where the CA, client certificate and client key come from for a cluster. |

A credential from Vault (a lease) is matched to a cluster, then a console is started with the engine's client program.

## Cluster profiles

A YAML file, `-clusters-file`, lists the clusters. Without it, the `-cql-*` flags define one implicit cluster called `default`.

```yaml
clusters:
  - name: prod-cassandra
    engine: cassandra
    address: 10.0.0.10:9042            # first address is used; a list is allowed
    match:                               # picks this cluster for matching credentials
      mount: database
      connection: cassandra-prod         # the Vault database connection name
    tls:
      enabled: true
      verify: true                       # false = connect without checking the server certificate
      ca_file: /etc/leaseway/ca.pem
      client:                            # optional, for servers that require client certificates
        source: files                    # files | vault_kv | vault_pki | upload
        cert_file: /etc/leaseway/client.pem
        key_file: /etc/leaseway/client.key

  - name: orders-postgres
    engine: postgres
    address: pg.internal:5432
    database: orders                     # default database; the user may change it
    match: { mount: database, connection: pg-orders }
    tls:
      enabled: true
      verify: true
      client:
        source: vault_kv
        path: secret/data/postgres/client   # fields: certificate, private_key, ca
```

A `kubernetes` cluster is an API server. TLS is always on, so `tls.enabled` may be left out; `tls.verify` and `tls.ca_file` work as for a database. It matches on `match.mount` only, and takes no `database`, `match.connection` or `tls.client`: the console signs in with the service account token.

```yaml
  - name: prod-k8s
    engine: kubernetes
    address: api.k8s.example.com        # port 6443 unless given
    match: {mount: kubernetes}
    tls:
      ca_file: /etc/leaseway/k8s-ca.pem
```

A Kubernetes credential only uses `kubernetes` clusters, and a database credential never does. Without a matching cluster, the API server comes from the mount's `kubernetes_host` and `kubernetes_ca_cert` in `<mount>/config`, when the user may read it, else the page asks.

## Choosing the cluster for a credential

In order, first hit wins:

1. The user picked one in the page.
2. A cluster whose `match` fits the credential. The Vault connection name comes from `<mount>/roles/<role>` (`db_name`), which needs read permission.
3. If exactly one cluster is defined, that one.
4. Otherwise the page asks: a list of the configured clusters, plus "Other address" where the user types engine, host and port. Typed addresses follow `-cql-allowed-hosts` (renamed `-allowed-hosts`) and the existing rules.

## Engines

Each engine is one small implementation of the same interface: how to build the command, environment and files for a console.

| | cassandra | postgres |
|---|-----------|----------|
| Client | `cqlai` | `psql` (alpine `postgresql-client`) |
| Credentials | `CQLAI_USERNAME`, `CQLAI_PASSWORD` | `PGUSER`, `PGPASSWORD` |
| Address | `CQLAI_HOST`, `CQLAI_PORT` | `PGHOST`, `PGPORT` |
| Extra input | none | database name (`PGDATABASE`) |
| TLS on | `ssl.enabled` in a per-console `cqlai.json` | `PGSSLMODE=verify-full` |
| TLS without verification | `ssl.insecureSkipVerify` | `PGSSLMODE=require` |
| CA | `ssl.caPath` | `PGSSLROOTCERT` |
| Client certificate and key | `ssl.certPath`, `ssl.keyPath` (to be verified) | `PGSSLCERT`, `PGSSLKEY` (key must be mode 0600) |
| Address from Vault | `connection_details.hosts` and `port` | host and port parsed from `connection_url` |

The `kubernetes` engine runs `-kube-shell` (default `/bin/sh`) with `KUBECONFIG` pointing at a 0600 file in the console's directory. The file holds the API server, the CA (from the cluster's `ca_file`, or Vault's `kubernetes_ca_cert` written beside it), the token and the namespace as the default. `HOME` is the same directory, so kubectl's cache and k9s's settings go there and are removed with the console.

Credentials, as now, travel only in the environment, never on the command line.

## Client certificates

Material is a CA, a certificate and a key. It is written to the console's private directory (mode 0700, files 0600) and deleted when the console ends. It is never sent to the browser or logged.

| Source | How | Who decides access |
|--------|-----|--------------------|
| `files` | Read from the Leaseway host. Mounted into the container. One identity for everyone. | The administrator. |
| `vault_kv` | Read from a KV path with the user's token. KV v2 by default; field names configurable. | Vault policy, per person. |
| `vault_pki` | `POST <mount>/issue/<role>` with the Vault user as common name and a lifetime no longer than the credential. Short-lived per-user certificates. Cassandra or PostgreSQL must trust that CA. | Vault policy, per person. |
| `upload` | The user pastes or uploads PEM in the page. Held in memory with the credential, used for that console only. | The user. Off unless the cluster sets `allow_upload: true`, because a private key then passes through the browser. |

Per cluster the administrator chooses the sources offered; a typed address offers `vault_kv`, `vault_pki` and `upload` only if the server allows them.

## API changes

- `GET /api/clusters`: the configured clusters as `{name, engine, needs_database, client_sources, allow_upload}`. No addresses of hidden internals beyond what a user must pick.
- A lease's `target` gains `cluster`, `engine`, `database`.
- `POST /api/leases/{id}/console` accepts `{cluster}` or `{engine, host, port, tls, verify, database, client: {source, path | cert/key/ca}}`.
- 422 `needs_target` stays; it now means "choose a cluster or enter an address".

## Phases

1. **Engines (done).** Interface, cassandra driver (today's code behind it), postgres driver and the `psql` client in the image, database name field. Tests: fake programs for both, real Postgres in the dev stack.
2. **Clusters (done).** YAML profiles, matching, `GET /api/clusters`, cluster picker in the page, old flags as the implicit cluster.
3. **Client certificates (done for Cassandra).** The four sources and per-engine file layout, with tests against local TLS servers that demand a client certificate (`openssl s_server -Verify`), then real Cassandra and Postgres with mutual TLS in the dev stack.
4. **Page.** Cluster list, address form per engine, certificate source choices, upload.

## Decisions taken unless you object

- YAML for the profile file (one new dependency), JSON accepted since YAML covers it.
- Uploads are off per cluster until switched on.
- A cluster is matched by Vault mount and connection name, with the page as the fallback.
- `psql` for PostgreSQL. It has no environment-only way to pass a client key password, so encrypted client keys are not supported.
- Phase 1 first. Nothing changes for the existing Cassandra flow until phase 2.

## Checked

- `cqlai` honours `certPath`, `keyPath` and `caPath` in its config file: against a server that requires a client certificate it fails with "certificate required" without them and completes the handshake with them.
- A Vault PostgreSQL connection read returns `plugin_name` and `connection_details.connection_url`; host, port, database and `sslmode` come from the URL.
- The Vault role for PostgreSQL must `DROP OWNED BY` before `DROP ROLE`, or revoking fails when the role holds privileges (the dev stack does this).

## What `cqlai` does with TLS (v0.4.4, checked)

- It verifies the server certificate against the **IP address it connects to**, never the host name, even when a name was configured. A certificate therefore needs an IP SAN for every address the driver contacts, or the cluster has to be reached with `verify: false`. `ssl.hostVerification` and `--no-ssl-host-verification` make no difference.
- A client certificate is given with `ssl.certPath` and `ssl.keyPath`; the CA with `ssl.caPath`.
- `ssl.insecureSkipVerify` skips the certificate check entirely.

## Dev stack for mutual TLS

`dev/certs.sh` makes a CA, a server certificate and a client certificate. An nginx container (`cassandra-mtls`, port 9142) requires a client certificate from that CA in front of the dev Cassandra. `dev/init.sh` puts the client certificate in Vault at `secret/cassandra/client`, imports the CA into a `pki` mount with the role `cassandra-client`, and reissues the server certificate with the nginx container's IP. `dev/clusters.yaml` defines one cluster for each way of getting the client certificate: `mtls-files`, `mtls-vault-secret`, `mtls-vault-pki` and `mtls-upload`.
