# Leaseway: decisions

## cqlai version and install method

Pin `cqlai` v0.4.4 (latest release at 2026-11-19, Apache-2.0). Install it in the image from the official release tarball (`cqlai-0.4.4-linux-<arch>.tar.gz`) and verify it against `SHA256SUMS.txt` from the same release during the build. No source build needed.

## Verified behaviour (v0.4.4, Cassandra 5.0.9 with PasswordAuthenticator)

| Check | Result |
|-------|--------|
| `CQLAI_HOST`, `CQLAI_PORT`, `CQLAI_USERNAME`, `CQLAI_PASSWORD` only, `--execute` | Connects and queries |
| Same env, interactive under a PTY | Starts the TUI with no prompt, query returns rows |
| Process argv in that case | Bare `cqlai`, no credentials visible |
| Wrong password | Exits with "Provided username ... and/or password are incorrect" |
| No credentials | Exits with "authentication required" |
| `-u <user>` with `CQLAI_PASSWORD` set | Connects, no prompt |
| `-u <user>` with no password anywhere, under a PTY | Prompts `Password:` |
| `CQLAI_CONFIG_FILE` with `{"ssl":{"enabled":true,...}}` | Honoured (TLS handshake attempted) |
| `CQLAI_CONFIG_FILE` with `{}` | Works, no side effects |

## Consequences

- Inject all four `CQLAI_*` variables and do not pass `-u` or `-p`.
- A missing password hangs on a `Password:` prompt rather than failing. The PTY manager must always set `CQLAI_PASSWORD`, and tests should assert it.
- Per-console `cqlai.json` carrying TLS settings only works as planned.
- The cqlai on the dev machine is v0.2.6. Do not use it to test; use the pinned version.

## Not verified

- Files cqlai writes to `$HOME` (history, caches). Check in task 9 and give each console its own `HOME` if it writes anything.
- Real certificate and `hostVerification` behaviour against a TLS-enabled Cassandra.

## Name

Renamed from "keyhole" to **Leaseway** on 2026-11-19. "Keyhole" is used by several unrelated projects (for example `simagix/keyhole`, a MongoDB tool with 392 stars). No GitHub repo name matches `leaseway`. `github.com/digitalis-io/leaseway`, `ghcr.io/digitalis-io/leaseway` and Docker Hub `digitalisio/leaseway` are free. Searches are not exhaustive.
