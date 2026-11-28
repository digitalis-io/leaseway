# Contributing to Leaseway

Issues and pull requests are welcome. For a large change, open an issue first so we can agree on the approach.

## Development

You need Go, Node 22 with pnpm, Docker and `openssl`. `make help` lists every target.

```sh
make start-dev   # OpenBao, Cassandra and PostgreSQL on loopback
make run-image   # Leaseway on :8080, sign in as alice / alice-dev-password
make check       # vet, unit tests, BDD scenarios, type check and browser tests
```

## Pull requests

- Branch from `main` and keep one change per pull request.
- Describe new behaviour as a scenario: Go features live in `tests/bdd/features`, browser features in `web/e2e/features`.
- Run `make check` before you push. CI runs the same checks.
- Use [Conventional Commits](https://www.conventionalcommits.org) for commit subjects, for example `fix(web): keep the console open on resize`.
- Sign off every commit (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org).

By contributing you agree that your work is licensed under the [Apache License 2.0](LICENSE).
