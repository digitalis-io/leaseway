<p align="center">
  <a href="https://digitalis.io">
    <img src="../../docs/img/digitalis.png" alt="Digitalis.io" width="300">
  </a>
</p>

<p align="center">
  <em>Built and maintained by <a href="https://digitalis.io">Digitalis.io</a></em>
</p>

# Leaseway Helm chart

Deploys Leaseway to Kubernetes: one pod, a Service, and optionally an Ingress and a NetworkPolicy.

## Quick start

The chart pulls `ghcr.io/digitalis-io/leaseway` by default:

```sh
helm install leaseway charts/leaseway -n leaseway --create-namespace \
  --set config.vaultAddr=https://vault.example.com:8200

kubectl -n leaseway port-forward service/leaseway 8080:80
```

To run your own build, push it and set `image.repository` and `image.tag`:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t registry.example.com/leaseway:0.1.0 --push .
```

Open <http://localhost:8080>. `helm test leaseway -n leaseway` checks the pod answers on `/healthz`.

## Examples

### Behind ingress-nginx with single sign-on

```yaml
image:
  repository: registry.example.com/leaseway
  tag: "0.1.0"
config:
  vaultAddr: https://vault.example.com:8200
  publicUrl: https://leaseway.example.com
  authMounts: oidc,ldap
  oidcRole: leaseway
  cql:
    allowedHosts: "*.cassandra.example.com,10.0.0.0/8"
ingress:
  enabled: true
  className: nginx
  host: leaseway.example.com
  tlsSecretName: leaseway-example-com
```

Add `https://leaseway.example.com/oidc/callback` to `allowed_redirect_uris` on the Vault OIDC role and to the identity provider. The chart prints this URI after install.

### Clusters with mutual TLS certificates

```sh
kubectl -n leaseway create secret generic leaseway-certs \
  --from-file=ca.crt --from-file=client.crt --from-file=client.key
```

```yaml
certs:
  existingSecret: leaseway-certs
clusters:
  - name: prod-cassandra
    engine: cassandra
    address: 10.0.0.10:9042
    tls:
      enabled: true
      verify: true
      ca_file: /certs/ca.crt
      client:
        source: files
        cert_file: /certs/client.crt
        key_file: /certs/client.key
```

With both an ingress and `tls.existingSecret`, ingress-nginx must talk HTTPS to the pod: add the annotation `nginx.ingress.kubernetes.io/backend-protocol: HTTPS`.

The clusters format is described in [docs/CLUSTERS.md](../../docs/CLUSTERS.md).

### Vault with a private CA

```yaml
extraVolumes:
  - name: vault-ca
    configMap:
      name: vault-ca
extraVolumeMounts:
  - name: vault-ca
    mountPath: /etc/vault-ca
    readOnly: true
extraEnv:
  - name: SSL_CERT_FILE
    value: /etc/vault-ca/ca.crt
```

`SSL_CERT_FILE` replaces the system roots, so the bundle must hold every CA Leaseway needs to trust.

## Configuration

| Value | Type | Default | Example |
|-------|------|---------|---------|
| `image.repository` | string | `ghcr.io/digitalis-io/leaseway` | `registry.example.com/leaseway` |
| `image.tag` | string | chart `appVersion` | `"0.1.0"` |
| `config.vaultAddr` | string | required | `https://vault.example.com:8200` |
| `config.publicUrl` | string | none; required with ingress | `https://leaseway.example.com` |
| `config.authMounts` | string | discovered from Vault | `oidc,ldap:corp` |
| `config.oidcRole` | string | mount's default role | `leaseway` |
| `config.logLevel` | string | `info` | `debug` |
| `config.sessionIdle`, `config.sessionMax` | duration | `30m`, `8h` | `1h` |
| `config.consoleIdle` | duration | `15m` | `0` (off) |
| `config.maxConsoles` | int | `5` | `3` |
| `config.allowCertUpload` | bool | `false` | `true` |
| `config.cql.host`, `config.cql.port` | string, int | none, `9042` | `cassandra.example.com` |
| `config.cql.allowedHosts` | string | any host | `*.example.com,10.0.0.0/8` |
| `config.cql.tls`, `config.cql.caFile` | bool, string | `false`, none | `true`, `/certs/ca.crt` |
| `config.cql.disallowSkipVerify` | bool | `true` (the binary defaults to `false`) | `false` |
| `clusters` | list | none | see above |
| `clustersExistingConfigMap` | string | none | `leaseway-clusters` |
| `certs.existingSecret` | string | none | `leaseway-certs` |
| `tls.existingSecret` | string | none (plain HTTP in the pod) | `leaseway-tls` |
| `tmp.medium`, `tmp.sizeLimit` | string | `Memory`, `64Mi` | `""`, `256Mi` |
| `consoleIsolation.enabled` | bool | `false` | `true`. Runs each console as its own user, and is needed for Kubernetes consoles. Runs the pod as root with only `SETUID`, `SETGID`, `CHOWN` and `KILL`, so the namespace must allow the baseline Pod Security level. |
| `consoleIsolation.uidBase`, `consoleIsolation.uidCount` | int | `20000`, `1000` | `30000`, `200`. The count is also the most consoles open at once. |
| `ingress.enabled`, `ingress.host` | bool, string | `false`, none | `true`, `leaseway.example.com` |
| `ingress.className`, `ingress.tlsSecretName` | string | none | `nginx`, `leaseway-tls` |
| `networkPolicy.enabled`, `networkPolicy.from`, `networkPolicy.egress` | bool, list, list | `false`, any, unrestricted | `true` |
| `extraEnv`, `extraVolumes`, `extraVolumeMounts` | list | none | see above |
| `testImage` | string | `busybox:1.37` | `registry.example.com/busybox:1.37` |
| `resources` | object | 50m / 128Mi request, 512Mi limit | |

Every value is described in [values.yaml](values.yaml).

## Notes

- Kubernetes consoles keep kubectl's discovery cache and k9s's settings under `/tmp`, a few MB each. Raise `tmp.sizeLimit` if many run at once.
- Sessions, leases and consoles live in memory, so the chart runs exactly one replica and replaces it with the `Recreate` strategy. An upgrade or restart signs everyone out and closes open consoles.
- Without `tls.existingSecret` the pod serves plain HTTP and relies on the ingress for TLS. Set `config.publicUrl` to an `https://` address so the session cookie is marked Secure.
- Consoles use WebSockets. The default ingress annotations raise the ingress-nginx timeouts to an hour; other controllers need the equivalent.
- Each console writes its credentials to a private directory under `/tmp`, which is a memory-backed volume counted against the memory limit. Console processes share the same limit; raise `resources.limits.memory` with `config.maxConsoles` and the number of users, because an out-of-memory kill signs everyone out.

## Contact and licence

Maintained by [Digitalis.io](https://digitalis.io), support at [digitalis.io/contact](https://digitalis.io/contact).

Licence: not yet chosen. It will be set before the repository is made public.
