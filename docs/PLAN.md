# Leaseway: implementation plan

Status of each task is in `PROGRESS.md`. Work added since this plan: LDAP and OIDC sign-in, typed mounts and roles, PostgreSQL, cluster profiles, client certificates, and a web app served by the Go binary.

Derived from `docs/RESEARCH.md`. Single-user PoC: login to OpenBao/Vault, dynamic Cassandra credentials, browser console running `cqlai`, lease revocation on close.

## Architecture decisions

- Go backend, one static binary. SPA with xterm.js served by the same binary.
- Vault token and DB password stay in backend memory. Browser gets an opaque session cookie only.
- `cqlai` gets credentials through the child process environment, never argv.
- Console access uses a single-use 30s ticket bound to the session.
- No persistence. Config through env vars and flags.
- Tests: godog features with a thin step layer. Each task covers the happy path and invalid input.

## Dependency graph

```
1 scaffold ── 2 dev stack ── 3 CI
     │
     └── 4 session store ── 5 login/logout ── 6 discovery ── 7 credentials
                                                                  │
              8 cqlai in image ── 9 PTY manager ─────────────────┤
                                                                  │
                                   10 tickets ── 11 WS bridge ───┘
                                                       │
                                   12 reaper + revoke ─┘── 13 logout cascade
                                                       │
                                   14 hardening ── 15 SPA ── 16 README + release
```

## Phase 0: Spikes (run first, fail fast)

### Task 0.1: Verify cqlai behaviour under a PTY

**Description:** Resolve the two unverified items in the research: interactive prompt behaviour when only `CQLAI_USERNAME`/`CQLAI_PASSWORD` are set, and the current release version.

**Acceptance criteria:**
- [ ] `cqlai` connects with env-only credentials, no prompt, under a PTY
- [ ] Pinned version and install method (release binary or source build) written to `docs/DECISIONS.md`
- [ ] Per-console `cqlai.json` with TLS only is honoured via `CQLAI_CONFIG_FILE`

**Verification:** manual run against the dev stack from task 2 (or a throwaway Cassandra container).
**Dependencies:** None. **Scope:** XS.

### Task 0.2: Name check

**Acceptance criteria:**
- [ ] `github.com/digitalis-io/leaseway` and registry namespace are free or the name is revised

**Dependencies:** None. **Scope:** XS.

## Phase 1: Foundation

### Task 1: Scaffold repo

**Description:** Go module, directory layout (`cmd/leaseway`, `internal/{config,vault,session,pty,web}`), config from env/flags, structured logger with a redaction type, `/healthz`.

**Acceptance criteria:**
- [ ] `go build ./...` produces a binary that serves `/healthz`
- [ ] Non-loopback bind without TLS is refused at startup
- [ ] Redaction type prints `[redacted]` in `%v`, `%+v` and JSON

**Verification:** `go test ./...`; godog feature for startup refusal.
**Dependencies:** None. **Files:** `go.mod`, `cmd/leaseway/main.go`, `internal/config/`, `internal/logging/`. **Scope:** M.

### Task 2: Dev stack

**Description:** `docker-compose.yml` bound to 127.0.0.1 with OpenBao dev mode and Cassandra (`PasswordAuthenticator`, `CassandraAuthorizer`). `dev/init.sh` enables userpass and the database engine, configures the Cassandra connection, creates a read-only role with short TTL and an app policy.

**Acceptance criteria:**
- [ ] `docker compose up` then `dev/init.sh` yields a working userpass user
- [ ] `bao read database/creds/<role>` returns credentials that can log in to Cassandra
- [ ] Init script is idempotent

**Verification:** run the two commands above; run init twice.
**Dependencies:** None. **Files:** `docker-compose.yml`, `dev/init.sh`, `dev/cassandra/`. **Scope:** M.

### Task 3: CI

**Acceptance criteria:**
- [ ] Pipeline runs vet, lint, race tests, coverage
- [ ] Integration job brings up the dev stack

**Dependencies:** 1, 2. **Scope:** S.

### Checkpoint: Foundation
- [ ] Binary builds, dev stack up, CI green, spikes recorded

## Phase 2: Auth and credentials (vertical slices)

### Task 4: Session store

**Description:** In-memory store mapping opaque session ID to Vault token, with idle and absolute timeouts and token TTL awareness.

**Acceptance criteria:**
- [ ] IDs are 256-bit random
- [ ] Expired and unknown IDs are rejected
- [ ] Concurrent access is race-free

**Verification:** `go test -race ./internal/session/...`
**Dependencies:** 1. **Scope:** S.

### Task 5: Login and logout

**Description:** `POST /api/login` (userpass; LDAP behind the same interface, decision from open questions), `POST /api/logout`. Cookie `HttpOnly; Secure; SameSite=Strict`. CSRF header required on state-changing calls.

**Acceptance criteria:**
- [ ] Valid login sets cookie, response body has no token
- [ ] Invalid login returns 401, no cookie, no session
- [ ] State-changing call without CSRF header returns 403
- [ ] Logout drops the session

**Verification:** godog features for valid, invalid, missing CSRF.
**Dependencies:** 2, 4. **Files:** `internal/vault/auth.go`, `internal/web/auth.go`, `features/auth.feature`. **Scope:** M.

### Task 6: Discovery

**Description:** `GET /api/mounts` lists database mounts from `sys/internal/ui/mounts`; `GET /api/mounts/{m}/roles` lists roles.

**Acceptance criteria:**
- [ ] Only database-type mounts returned
- [ ] Policy-denied listing returns a clear error, not an empty list
- [ ] Unauthenticated call returns 401

**Dependencies:** 5. **Scope:** S.

### Task 7: Credentials

**Description:** `POST /api/mounts/{m}/roles/{r}/creds` reads `<mount>/creds/<role>`, stores username, password and lease ID server-side, returns credential handle, username, TTL, expiry.

**Acceptance criteria:**
- [ ] Response and logs never contain the password
- [ ] Role denied by policy returns a clear error
- [ ] Handle is scoped to the creating session

**Dependencies:** 6. **Scope:** M.

### Checkpoint: Auth and credentials
- [ ] Login, list roles, get creds works with curl against the dev stack
- [ ] Password grep over logs and responses finds nothing

## Phase 3: Console

### Task 8: cqlai in the image

**Description:** Dockerfile, multi-stage, non-root user, pinned `cqlai` per task 0.1.

**Acceptance criteria:**
- [ ] `docker run leaseway cqlai --version` prints the pinned version
- [ ] Container runs as non-root

**Dependencies:** 0.1, 1. **Scope:** S.

### Task 9: PTY manager

**Description:** Spawn `cqlai` with `creack/pty`, env-injected credentials, per-console TLS-only `cqlai.json` in a temp dir, resize support, cleanup of the process and temp files.

**Acceptance criteria:**
- [ ] Password not present in argv (`/proc/<pid>/cmdline`)
- [ ] Kill removes process and temp dir
- [ ] Per-session console cap enforced

**Verification:** integration test using `--execute`-style query through the PTY.
**Dependencies:** 7, 8. **Scope:** M.

### Task 10: Console tickets

**Acceptance criteria:**
- [ ] Ticket works once
- [ ] Second use is refused
- [ ] Ticket older than 30s is refused
- [ ] Ticket from another session is refused

**Dependencies:** 7. **Scope:** S.

### Task 11: WebSocket bridge

**Description:** `/console/<ticket>` upgrade, Origin check, bidirectional PTY bridge, resize messages.

**Acceptance criteria:**
- [ ] Bad Origin refused before upgrade
- [ ] Query typed over WS returns rows from Cassandra
- [ ] WS close kills the PTY

**Dependencies:** 9, 10. **Scope:** M.

### Checkpoint: Console
- [ ] Using a WS client, run `SELECT` as the dynamic user end-to-end

## Phase 4: Lease lifecycle

### Task 12: Reaper and revoke

**Description:** Goroutine that kills PTYs and revokes leases on console close, idle timeout and lease expiry. Revoke via `sys/leases/revoke` with the user's token.

**Acceptance criteria:**
- [ ] Closing a console revokes its lease (checked against OpenBao)
- [ ] Idle timeout kills console and revokes
- [ ] Revoke failure is logged and retried, never silent

**Dependencies:** 11. **Scope:** M.

### Task 13: Logout cascade

**Acceptance criteria:**
- [ ] Logout kills all consoles and revokes all leases of the session
- [ ] A token the user supplied is not revoked

**Dependencies:** 12. **Scope:** S.

### Checkpoint: Lifecycle
- [ ] After any exit path, `bao list sys/leases/lookup/<mount>/creds/<role>` is empty

## Phase 5: Hardening and UI

### Task 14: Hardening pass

**Acceptance criteria:**
- [ ] Security headers (CSP, frame-ancestors, nosniff)
- [ ] Token renewal only while session active
- [ ] Secrets-auditor and a log grep for credential patterns are clean
- [ ] Isolation limitation documented in README

**Dependencies:** 13. **Scope:** M.

### Task 15: SPA

**Description:** Login view, role list, credential card (username, TTL countdown), open-console button, xterm.js tab per console, expiry banner.

**Acceptance criteria:**
- [ ] Password never rendered in DOM
- [ ] Banner shown before lease expiry
- [ ] Playwright BDD covers login, invalid login, open and close console

**Dependencies:** 11, 12. **Scope:** L, split into 15a (login and roles) and 15b (creds and terminal).

### Task 16: README and release image

**Acceptance criteria:**
- [ ] README follows Digitalis.io template: logo, quick start under 2 min, 2-3 examples, config table, contact block
- [ ] Tagged image published

**Dependencies:** 14, 15. **Scope:** S.

### Checkpoint: Complete
- [ ] All scenarios from the research testing section pass in CI
- [ ] Quick start verified on a clean machine

## Risks

| Risk | Impact | Mitigation |
|------|--------|------------|
| `cqlai` prompts or ignores env credentials under PTY | High | Task 0.1 first |
| Same-user `/proc` exposure | Med | Accepted for single-user PoC, documented in task 14 |
| Lease leaks on crash | Med | Short TTL on dev role, reaper retry, startup does nothing (no persistence) so document it |
| Name collision | Low | Task 0.2 |

## Open questions

- Pin `cqlai`: release binary or source build (task 0.1 decides).
- TLS served by container or reverse proxy (affects tasks 1 and 14).
- LDAP on day one or userpass only (affects task 5).
- Expiry banner wording and threshold (task 15).
