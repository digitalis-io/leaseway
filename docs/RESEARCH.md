# Leaseway: research notes

Leaseway is a browser-based client for OpenBao and HashiCorp Vault. A user signs in with their Vault credentials, requests dynamic database credentials, and opens a terminal session in the browser that is already authenticated to the database. The UI and all tools run inside one container.

The proof of concept targets Apache Cassandra with the `cqlai` CLI. It is a sibling of Transikey (Flutter desktop client) and reuses its behaviour, not its code.

## Scope

In scope for the PoC:

- Single-user deployment: one person runs the container for themselves.
- Userpass and LDAP login against OpenBao or Vault.
- Dynamic Cassandra credentials from the database secrets engine.
- One browser console per credential, running `cqlai`.
- Lease revocation when the console or session ends.

Out of scope for the PoC: multi-tenant isolation, OIDC login, other database engines, SSH and Kubernetes engines, secret sharing.

## Architecture

```
Browser (SPA + xterm.js)
   |  HTTPS + WebSocket, HttpOnly session cookie
Backend (Go)
   |-- Vault client: login, mount discovery, creds, lease revoke
   |-- Session store: cookie -> Vault token (memory only)
   `-- PTY manager: spawns cqlai per console
```

The browser never receives the Vault token or the database password. The backend keeps the token in memory and hands the browser an opaque session cookie.

### Flow

1. **Login.** The browser posts credentials to the backend. The backend calls the Vault auth method and stores the token against a new session.
2. **Discovery.** The backend lists database mounts from `sys/internal/ui/mounts` and roles from `<mount>/roles`, as Transikey does.
3. **Credentials.** The backend reads `<mount>/creds/<role>` with the user's token. It keeps username, password and lease ID server-side and shows the browser only the username, TTL and expiry.
4. **Console link.** The backend creates a single-use ticket bound to the session, valid for about 30 seconds. The UI opens `/console/<ticket>`. The ticket is redeemed during the WebSocket upgrade.
5. **Console.** The backend starts `cqlai` in a PTY with credentials injected, and bridges PTY and WebSocket. xterm.js renders it.
6. **Cleanup.** On console close, logout, idle timeout or lease expiry the backend kills the process, removes any temp files and revokes the lease.

## Findings

### cqlai accepts credentials without argv

`cqlai` (Apache-2.0, `github.com/axonops/cqlai`) reads connection settings with this precedence, lowest to highest: cqlshrc, `cqlai.json`, environment variables, command-line flags.

| Setting | Environment variable | Flag |
|---------|----------------------|------|
| Host | `CQLAI_HOST` / `CASSANDRA_HOST` | `--host` |
| Port | `CQLAI_PORT` / `CASSANDRA_PORT` | `--port` |
| Keyspace | `CQLAI_KEYSPACE` / `CASSANDRA_KEYSPACE` | `-k` |
| Username | `CQLAI_USERNAME` / `CASSANDRA_USERNAME` | `-u` |
| Password | `CQLAI_PASSWORD` / `CASSANDRA_PASSWORD` | `-p` (visible in process list, avoid) |
| Config file | `CQLAI_CONFIG_FILE` | `--config-file` |

Decision: inject `CQLAI_USERNAME`, `CQLAI_PASSWORD`, `CQLAI_HOST` and `CQLAI_PORT` through the child process environment. Never use `-p`. Environment is readable by the same unix user via `/proc/<pid>/environ`, which matters for the isolation section below.

TLS is configured in `cqlai.json` (`ssl.enabled`, `caPath`, `certPath`, `keyPath`, `hostVerification`, `insecureSkipVerify`) or with `--ssl`. The backend should write a per-console `cqlai.json` with TLS settings only (no credentials) and point `CQLAI_CONFIG_FILE` at it.

`cqlai` also has non-interactive modes (`--execute`, `--file`, piped stdin), which is useful for integration tests.

Not verified: behaviour of the interactive prompt when `-u` is set without `-p` under a PTY, and the current release version. Both need a quick test when scaffolding.

### OpenBao supports the Cassandra plugin

OpenBao's database secrets engine documents `cassandra-database-plugin` (docs for 2.5.x). The Cassandra user that OpenBao connects as needs CREATE, ALTER, DROP and AUTHORIZE on roles. Static roles and username customization are supported.

Consequence for the dev stack: Cassandra needs `authenticator: PasswordAuthenticator` and `authorizer: CassandraAuthorizer` enabled, and an admin role for OpenBao to use.

### Name check

The original name "Keyhole" collided with unrelated projects, so the project is called Leaseway. See `DECISIONS.md`.

## Design decisions

| Topic | Decision | Reason |
|-------|----------|--------|
| Backend language | Go | Single static binary, `creack/pty`, mature websocket libraries, same language as `cqlai`. |
| Frontend | Small SPA, xterm.js for the terminal | No server-side rendering needed. Keep dependencies few. |
| Token location | Backend memory only | Browser compromise (XSS) cannot exfiltrate a Vault token. |
| Session cookie | `HttpOnly`, `Secure`, `SameSite=Strict` | Standard hardening. |
| Console auth | Single-use ticket, 30s TTL, bound to session | Credentials never appear in URLs or history. |
| Credential injection | Child process environment | Keeps the password out of argv and logs. |
| Lease handling | Revoke on console close and logout | Short-lived credentials stay short-lived. |
| Config | Environment variables and flags | Container-friendly. No config file required to start. |
| Persistence | None | Nothing to back up or leak. |

## Threat model and hardening

| Risk | Mitigation |
|------|------------|
| Cross-site WebSocket hijacking | Check `Origin` on upgrade. Require a valid ticket. |
| CSRF on REST endpoints | `SameSite=Strict` plus a CSRF header check on state-changing calls. |
| Ticket replay | Single use, 30s TTL, deleted on redeem. |
| Credentials in logs | Redaction type for every struct holding secrets, as in Transikey. Log through one logger only. |
| Orphaned PTY or lease | Reaper goroutine. Kill PTY and revoke the lease on idle timeout and on session end. |
| Runaway consoles | Cap consoles per session. Set CPU and memory limits on the container. |
| Plain HTTP | Terminate TLS in front of the container, or serve TLS directly. Refuse non-loopback binds without TLS. |
| Vault token lifetime | Honour token TTL. Renew only while the session is active. Do not revoke a token the user supplied themselves. |

### Isolation (the main limitation)

Every console runs as a child of the same backend process in one container. Child processes can read each other's `/proc/<pid>/environ` if they share a unix user, so one user could read another's database password. This is acceptable for a single-user PoC. Options for a multi-user version, in order of effort:

1. One unix user per session, with `hidepid=2` on `/proc`.
2. One ephemeral container per console, started by the backend through a container runtime socket. This adds a privileged dependency.
3. One Kubernetes Job per console with a network policy to the database only.

Pick one before any shared deployment.

## Dev stack

A `docker-compose.yml` bound to `127.0.0.1`:

- OpenBao in dev mode.
- Cassandra with password authentication enabled.
- Init script that enables userpass and the database engine, configures the connection, creates a read-only role with a short TTL, and creates a least-privilege policy for the app. Transikey's `dev/init.sh` is the reference.

## Testing

Follow the BDD guidelines used in Transikey and the Go stack skill: Gherkin features with a thin step layer (godog). Cover the happy path plus invalid input.

Scenarios to start with:

- Valid login shows database roles. Invalid login shows an error and no session.
- Requesting credentials shows username and TTL, never the password.
- A console ticket works once. A second use is refused. An expired ticket is refused.
- Closing the console revokes the lease (verify against OpenBao).
- Logout revokes leases and kills all consoles.
- A role denied by policy shows a clear error.

## Milestones

1. Scaffold repo, Go module, compose dev stack, CI.
2. Auth: userpass login, session cookie, logout.
3. Discovery and credentials endpoints.
4. PTY bridge, ticket flow, `cqlai` in the image.
5. Lease lifecycle: reaper, revoke on close.
6. SPA, hardening pass, README and release image.

## Open questions

- Which `cqlai` version to pin, and whether it is built from source or downloaded as a release binary in the image.
- Whether the container should serve TLS itself for the PoC or document a reverse proxy.
- Whether LDAP is needed on day one or userpass is enough.
- How to present expiry in the console (banner when the lease is about to end).

## Sources

- `cqlai` README: <https://github.com/axonops/cqlai>
- OpenBao Cassandra secrets engine: <https://openbao.org/docs/secrets/databases/cassandra/>
- OpenBao database secrets engine: <https://openbao.org/docs/secrets/databases/>
