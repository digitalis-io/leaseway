# Leaseway: HTTP API

Contract between the SPA and the backend. The backend tasks implement it, the SPA and `web/mock/server.mjs` follow it.

All paths are under one origin. The session cookie is `HttpOnly; Secure; SameSite=Strict`. Every non-GET request must carry `X-Leaseway-CSRF: 1`, otherwise the backend answers 403. Errors are JSON: `{"error": "<message for the user>"}`.

| Method and path | Request | Success | Errors |
|-----------------|---------|---------|--------|
| `GET /api/auth/methods` | none, no session needed | 200 `[{"id","type","path"}]`, type is `userpass`, `ldap` or `oidc`, `id` is the mount path | 502 Vault unreachable |
| `POST /api/login` | `{"method","username","password"}` for `userpass` and `ldap`; `method` is an `id` from the list, and when missing the first password method is used | 200 `{"username"}` and session cookie | 400 malformed body, empty field, unknown method, or an `oidc` method, 401 bad credentials, 413 body over 16 KB, 502 Vault unreachable |
| `POST /api/login/oidc` | `{"method"}` for an `oidc` method | 200 `{"auth_url"}` and a short-lived `leaseway_oidc` cookie; the browser goes to `auth_url` | 400 unknown or non-`oidc` method, 429 too many in progress, 502 Vault refused |
| `GET /oidc/callback` | `state` and `code` from the identity provider, plus the `leaseway_oidc` cookie | 303 to `/` with the session cookie set | 303 to `/?login_error=<expired\|state\|denied\|failed>` |
| `POST /api/logout` | none | 204, session dropped, Vault token revoked, cookie cleared; also 204 when not signed in | 403 missing CSRF header |
| `GET /api/session` | none | 200 `{"username"}` | 401 no session |
| `GET /api/clusters` | none | 200 `[{"name","engine","address","tls","verify","client_source"}]`, the clusters an administrator defined; `client_source` is `files`, `vault_kv`, `vault_pki` or `upload` (the user brings the certificate) when the cluster has a client certificate | 401 |
| `GET /api/features` | none | 200 `{"cert_upload":bool}` | 401 |
| `GET /api/mounts` | none | 200 `[{"path":"database","type":"database"}]`, database and Kubernetes mounts only; `type` is `database` or `kubernetes` | 401, 403 |
| `GET /api/mounts/{mount}/roles` | none | 200 `["readonly"]` | 401, 403 policy denied |
| `POST /api/mounts/{mount}/roles/{role}/leases` | none for a database mount; `{"type":"kubernetes","namespace"}` for a Kubernetes mount, where `namespace` may be left out when the role allows only one | 201 lease | 400 bad body or namespace, or Vault refused the namespace (its message is passed on), 401, 403 policy denied, 404 unknown role, 502 database or Vault error |
| `GET /api/leases` | none | 200 `[lease]`, this session only | 401 |
| `DELETE /api/leases/{id}` | none | 204, consoles on the lease killed, lease revoked | 401, 404 |
| `POST /api/leases/{id}/console` | optional `{"cluster"}` or `{"engine","database","host","port","tls","skip_verify"}` to say where the database or API server is, plus optional `"client"` (see below) (`engine` is `cassandra` or `postgres`, default what the credential already has, else `cassandra`; a Kubernetes credential always uses `kubernetes` with TLS on and takes no `client`; the cluster must be of the credential's kind; `database` only for `postgres`; `port` defaults to the engine's own) (wins over everything else; `skip_verify` needs `tls`) | 201 `{"ticket"}` single use, valid 30 s | 400 bad address, 401, 403 host not allowed or skip not allowed, 404, 422 `{"needs_target":true}` address unknown, 429 console cap |
| `GET /console/{ticket}` | WebSocket upgrade with the session cookie; `Origin` must be present and name this server (its Host or the public URL) | 101, binary frames both ways | 401 no session, 403 missing or wrong Origin, 404 unknown, used, expired or foreign ticket, 429 console limit |

`{mount}` is one URL-encoded path segment.

A lease is `{"id","mount","role","kind","username","namespace","ttl_seconds","expires_at","target"}`. `kind` is `database` or `kubernetes`. For Kubernetes, `username` is the service account and `namespace` the namespace it works in (the field is absent for a database lease); the token is never sent. `target` is `{"engine","database","host","port","tls","skip_verify","source"}` or `null` when the address is not known; `source` is `server` (the `-cql-host` setting), `vault` (read from the role's connection) or `user`. `ttl_seconds` is what remains now. The SPA counts down from it so clock skew does not matter. The password is never sent to the browser.

## Console WebSocket

- Server to browser: binary frames with terminal output.
- Browser to server: binary frames with keystrokes, and text frames with JSON `{"type":"resize","cols":N,"rows":N}`.
- The server closes the socket when the process exits, the credential expires or is revoked, or the session ends. Closing the socket from the browser kills the process and revokes the credential. A console that cannot start leaves the credential alone.
- A ticket is single use and lasts 30 seconds. Any attempt to redeem it uses it up, so a wrong session or Origin also burns it.

## Sign-in methods

The methods come from, in order: the `-auth-mounts` setting, the auth mounts Vault shows without a token (mounts tuned with `listing_visibility=unauth`), then plain `userpass`.

Single sign-on needs `-public-url` to be the address the browser uses to reach Leaseway. The redirect address registered on the Vault OIDC role (`allowed_redirect_uris`) must be that address plus `/oidc/callback`. Leaseway binds each attempt to one browser with a random `client_nonce` and the `leaseway_oidc` cookie (`SameSite=Lax`, because the identity provider returns the browser with a cross-site navigation).

## Database address

For each credential the address comes from, in order: the address the user typed when opening the console, the server's `-cql-host`, the connection behind the role in Vault (`<mount>/roles/<role>` then `<mount>/config/<db>`, which needs read permission most users lack), otherwise the page asks. `-cql-allowed-hosts` limits what a user may type (names, `*.suffix`, CIDR ranges; a name is never matched against a range). `-cql-disallow-skip-verify` stops users skipping the certificate check.

### Client certificates in the console request

`client` is `{"source":"vault_kv","mount","path"[,"version","cert_field","key_field","ca_field"]}`, `{"source":"vault_pki","mount","role"[,"common_name","ttl"]}` or `{"source":"upload","certificate","private_key"[,"ca"]}`. Rules:

- It needs TLS (400 otherwise). `files` is never accepted from a user.
- For a typed address, `vault_kv` and `vault_pki` are always allowed and use the user's own Vault token. `upload` needs `-allow-cert-upload` (403 otherwise).
- A cluster decides for itself where its certificate comes from. Only a cluster whose `client_source` is `upload` takes one from the user (400 otherwise).
- The certificate and key are checked before the ticket is issued: they must belong together and be in date. Problems come back as 400 with a message to show.
- The key is held in memory with the credential, written to the console's private directory (mode 0600) and removed with it. It is never in a response, a log or the environment.
