# Leaseway: progress

Status as of 2026-11-19. Read with `PLAN.md` (the original task list), `API.md` (the HTTP contract), `CLUSTERS.md` (clusters, engines and client certificates) and `DECISIONS.md`.

## What exists

Leaseway signs a user in to OpenBao or Vault, issues dynamic database credentials, and opens a browser terminal already logged in to the database. Cassandra (`cqlai`) is complete; PostgreSQL (`psql`) works for the basics. One Go binary serves the web app and the API. The Vault token and the database password never reach the browser.

| Area | State |
|------|-------|
| Sign-in | Userpass, LDAP and OIDC, with a method chooser. Methods come from `-auth-mounts` or are discovered from Vault. |
| Discovery | Database mounts and roles listed with the user's own token. When Vault refuses to list, the page asks the user to type them. |
| Credentials | Requested, listed and revoked. Password held in memory only. Revoke failures say why. |
| Console | `cqlai` in a pseudo-terminal behind a single-use ticket and a WebSocket. Ends on close, exit, expiry, revoke or sign-out, and gives the credential back. |
| Clusters | Named clusters in a YAML file, matched to credentials by Vault mount and connection name, with a picker in the page. |
| Database address | From a cluster, else read from the Vault connection, else typed by the user. An allow list can limit typed hosts. |
| TLS | Per cluster: on or off, verify or skip, CA file. A user may skip verification unless the server forbids it. |
| Client certificates | Four sources: files on the server, a Vault KV secret, Vault PKI, or an upload by the user. Checked for matching and expiry before use. |
| Engines | `cassandra`, `postgres` and `kubernetes`, each a small implementation of one interface. |
| Kubernetes | Service account tokens from the Kubernetes secrets engine for a chosen namespace. The console is a shell with kubectl and k9s and a private kubeconfig. |
| Console users | With `console-uid-base` set, every console runs as its own unprivileged user. The server runs as root with `SETUID`, `SETGID`, `CHOWN` and `KILL` only, and Kubernetes consoles are refused without it. |
| Image | Multi-stage Dockerfile, non-root by default (root with four capabilities when console users are on), `tini` as init, `cqlai` 0.4.5, kubectl 1.37.3 and k9s 0.51.0 checked against pinned hashes, `psql` included. |

## Plan tasks

| Task | State |
|------|-------|
| 0.1 `cqlai` behaviour | Done. Version pinned to 0.4.5. |
| 0.2 Name | Done. Renamed from Keyhole to Leaseway. |
| 1 Scaffold | Done. |
| 2 Dev stack | Done. Also holds PostgreSQL and a mutual TLS front for Cassandra. |
| 3 CI | **Not started.** |
| 4 Session store | Done. |
| 5 Login and logout | Done, with LDAP and OIDC. |
| 6 Discovery | Done, with typed fallback. |
| 7 Credentials | Done. |
| 8 `cqlai` image | Done. |
| 9 Process manager | Done. |
| 10 Tickets | Done. |
| 11 WebSocket bridge | Done. |
| 12 Reaper | **Done.** Every 30 seconds expired sessions are ended like a sign-out (consoles stop, token revoked, which takes its credentials), and credentials Vault already expired are forgotten. `-console-idle` (default 15m, 0 turns it off) closes a console nobody types in and gives the credential back. Typing counts as session activity. |
| 13 Logout cascade | Done in effect: sign-out stops consoles, forgets credentials and revokes the token. |
| 14 Hardening | **Not started.** No security headers or content security policy yet. |
| 15 Web app | Done, including the cluster picker and certificate forms. |
| 16 README and release | **Not started.** The image is built locally only. |

## Tests

- 247 BDD scenarios (godog) against a fake Vault and fake client programs, run with `go test -race -tags bdd ./tests/bdd/...`.
- Unit tests for the session store, credential store, process manager, tickets, registry, clusters, certificates and the Vault client.
- 60 browser scenarios (Playwright and playwright-bdd) against a mock backend in `web/mock`, run with `pnpm e2e` in `web/`.
- Each risky behaviour was checked by breaking the code and seeing a test fail.
- Checked by hand against the real dev stack with a browser: sign-in, credentials, Cassandra and PostgreSQL consoles, cluster matching and the picker, all four client certificate sources, and revoke.

## Running it

- Dev stack: `dev/certs.sh`, then `docker compose up -d`, then `dev/init.sh`. Add `--profile app` to run Leaseway itself (`docker compose --profile app up -d --build leaseway`; without `--build` compose reuses an old image).
- Dev logins: `alice` (full access) and `carol` (cannot list roles or read connections), both userpass; see `dev/init.sh`.
- Local run against a real cluster: `run.sh` with `clusters.yaml`.
- Binary: `make build` builds the web app and the Go binary with it embedded. A plain `go build` has no web app.
- Settings are flags or `LEASEWAY_*` environment variables; see `internal/config/config.go`.

## Decisions worth remembering

- Nothing is persisted. A restart signs everyone out and forgets all credentials; Vault revokes them when they expire.
- Credentials reach the client program through its environment, never its arguments. Each console has a private directory that is also its `$HOME` and is removed afterwards.
- A user never supplies a file path. The server reads files only from the administrator's cluster file.
- Non-loopback listening needs TLS or `-allow-insecure-listen`. An `https` public URL makes cookies `Secure`.
- OIDC binds each attempt to one browser with a nonce and a `SameSite=Lax` cookie.
- Uploads of client certificates are off unless the server or a cluster allows them.

## Known limits

- `cqlai` 0.4.4 checks the server certificate against the IP it connects to, never the host name, and ignores `hostVerification`. Verified TLS needs an IP SAN; otherwise use `verify: false`. The cluster at `10.0.0.10` has no SANs, so it is set to `verify: false`.
- Without `console-uid-base`, every console runs as the server's own unix user, so one user's process can read another's environment, and Kubernetes consoles are off unless `kube-allow-shared-uid` is set, which is for development only. A shell (as is `\!` in psql) makes this easy to do. With it, a console is a user of its own and cannot read other consoles or the server.
- Console users share the container's network, so a console can reach Vault and anything else the pod can. It holds no Vault token, but a network policy is the only thing that stops it reaching the API server or other services. Files the server mounts that are readable by all users, such as CA files, can be read by a console.
- A console can fill `/tmp` or start many processes; only the container's own limits stop that. The number of users in the pool also limits how many consoles are open at once.
- Revoking a Kubernetes lease deletes what Vault created. A role with a fixed `service_account_name` creates only a token, which stays valid until its own TTL.
- Leaseway has no setting for a CA file for the Vault connection itself, so a Vault behind a private CA will be refused.
- Expired Vault tokens and missing policy both come back from Vault as 403, so the page can show the typed-entry form for an expired token.
- PostgreSQL has no client certificate support yet, and no cluster YAML coverage beyond the shared parts.
- OIDC through a tunnel needs the tunnel's callback address in the Vault role and in the identity provider. A quick `trycloudflare.com` address changes on every start.

## Next

1. Hardening: security headers, content security policy, token renewal while a session is active.
2. CI.
3. README in the project style, and a published image.
4. A CA file setting for the Vault connection.
5. PostgreSQL client certificates and a real test against a PostgreSQL server that requires them, then further engines.
