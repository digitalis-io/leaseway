#!/usr/bin/env bash
# Configure the dev stack: Cassandra roles, OpenBao userpass login, database
# and Kubernetes secrets engines, short-lived roles and the application policy.
# Safe to run repeatedly. Usage: dev/init.sh (after `docker compose up -d`).
set -euo pipefail

cd "$(dirname "$0")/.."

# Dev-only values. They match docker-compose.yml and are not secrets.
BAO_ROOT_TOKEN="${BAO_ROOT_TOKEN:-dev-root-token}"
BAO_ADMIN_ROLE="bao_admin"
BAO_ADMIN_PASSWORD="${BAO_ADMIN_PASSWORD:-bao-admin-dev-password}"
DB_MOUNT="database"
DB_ROLE="readonly"
PG_ROLE="pg-readonly"
LOGIN_USER="${LOGIN_USER:-alice}"
LOGIN_PASSWORD="${LOGIN_PASSWORD:-alice-dev-password}"
POLICY="leaseway"
KUBE_MOUNT="kubernetes"
KUBE_ROLE="viewer"
KUBE_ADMIN_ROLE="dev-admin"

log() { printf '%s\n' "$*" >&2; }

# Certificates for the mutual TLS front of Cassandra.
"$(dirname "$0")/certs.sh" >/dev/null

bao() {
  docker compose exec -T -e BAO_TOKEN="${BAO_ROOT_TOKEN}" openbao bao "$@"
}

cql() {
  docker compose exec -T cassandra cqlsh -u cassandra -p cassandra -e "$1"
}

kube() {
  docker compose exec -T k3s kubectl "$@"
}

pgadmin() {
  docker compose exec -T -e PGPASSWORD=pg-admin-dev-password postgres psql -U postgres -tAc "$1"
}

wait_for() {
  local name=$1 tries=$2
  shift 2
  for _ in $(seq 1 "$tries"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 3
  done
  log "timed out waiting for ${name}"
  return 1
}

log "waiting for OpenBao"
wait_for openbao 40 bao status
docker compose up -d cassandra-mtls >/dev/null 2>&1
# cqlai verifies against the IP it connects to, so the server certificate has to name nginx's address.
MTLS_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q cassandra-mtls)")"
SERVER_IPS="${MTLS_IP}" "$(dirname "$0")/certs.sh" --reissue-server >/dev/null
docker compose restart cassandra-mtls >/dev/null 2>&1
log "waiting for PostgreSQL"
wait_for postgres 40 pgadmin "SELECT 1"
log "waiting for Cassandra"
wait_for cassandra 80 cql "SELECT release_version FROM system.local"

log "configuring Cassandra"
# OpenBao needs CREATE, ALTER, DROP and AUTHORIZE on roles. It also needs
# SELECT and AUTHORIZE on keyspaces to hand SELECT to the roles it creates.
# Cassandra rate-limits password changes per role, so run exactly one of
# CREATE or ALTER.
if cql "LIST ROLES" | grep -qw "${BAO_ADMIN_ROLE}"; then
  cql "ALTER ROLE ${BAO_ADMIN_ROLE} WITH PASSWORD = '${BAO_ADMIN_PASSWORD}' AND LOGIN = true;"
else
  cql "CREATE ROLE ${BAO_ADMIN_ROLE} WITH LOGIN = true AND PASSWORD = '${BAO_ADMIN_PASSWORD}';"
fi
cql "GRANT CREATE ON ALL ROLES TO ${BAO_ADMIN_ROLE}; \
GRANT ALTER ON ALL ROLES TO ${BAO_ADMIN_ROLE}; \
GRANT DROP ON ALL ROLES TO ${BAO_ADMIN_ROLE}; \
GRANT AUTHORIZE ON ALL ROLES TO ${BAO_ADMIN_ROLE}; \
GRANT SELECT ON ALL KEYSPACES TO ${BAO_ADMIN_ROLE}; \
GRANT AUTHORIZE ON ALL KEYSPACES TO ${BAO_ADMIN_ROLE};"

log "configuring OpenBao auth"
if ! bao auth list -format=json | grep -q '"userpass/"'; then
  bao auth enable userpass
fi

# Let the sign-in page discover this method without a token.
bao auth tune -listing-visibility=unauth userpass/ >/dev/null

bao policy write "${POLICY}" - <<POLICY_EOF
path "sys/internal/ui/mounts" { capabilities = ["read"] }
path "sys/internal/ui/mounts/*" { capabilities = ["read"] }
path "${DB_MOUNT}/roles" { capabilities = ["list"] }
path "${DB_MOUNT}/creds/${DB_ROLE}" { capabilities = ["read"] }
# Lets the console find the database address; a restricted user lacks these.
path "${DB_MOUNT}/roles/${DB_ROLE}" { capabilities = ["read"] }
path "${DB_MOUNT}/config/cassandra" { capabilities = ["read"] }
path "${DB_MOUNT}/creds/${PG_ROLE}" { capabilities = ["read"] }
path "${DB_MOUNT}/roles/${PG_ROLE}" { capabilities = ["read"] }
path "${DB_MOUNT}/config/postgres" { capabilities = ["read"] }
path "${KUBE_MOUNT}/roles" { capabilities = ["list"] }
path "${KUBE_MOUNT}/creds/${KUBE_ROLE}" { capabilities = ["update"] }
path "${KUBE_MOUNT}/creds/${KUBE_ADMIN_ROLE}" { capabilities = ["update"] }
# Lets the console find the API server; a restricted user lacks it.
path "${KUBE_MOUNT}/config" { capabilities = ["read"] }
# Client certificates for the mutual TLS clusters.
path "secret/data/cassandra/client" { capabilities = ["read"] }
path "pki/issue/cassandra-client" { capabilities = ["update"] }
path "sys/leases/revoke" { capabilities = ["update"] }
path "sys/leases/renew" { capabilities = ["update"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
POLICY_EOF

# A restricted account: it can get credentials but cannot list roles or read
# the connection, so the page asks for the role and the database address.
bao policy write "${POLICY}-restricted" - <<POLICY_EOF
path "sys/internal/ui/mounts" { capabilities = ["read"] }
path "${DB_MOUNT}/creds/${DB_ROLE}" { capabilities = ["read"] }
path "${DB_MOUNT}/creds/${PG_ROLE}" { capabilities = ["read"] }
path "${KUBE_MOUNT}/creds/${KUBE_ROLE}" { capabilities = ["update"] }
path "secret/data/cassandra/client" { capabilities = ["read"] }
path "pki/issue/cassandra-client" { capabilities = ["update"] }
path "sys/leases/revoke" { capabilities = ["update"] }
path "sys/leases/renew" { capabilities = ["update"] }
path "auth/token/lookup-self" { capabilities = ["read"] }
path "auth/token/renew-self" { capabilities = ["update"] }
POLICY_EOF
bao write "auth/userpass/users/carol" password="carol-dev-password" \
  token_policies="${POLICY}-restricted" token_ttl=1h token_max_ttl=8h >/dev/null

bao write "auth/userpass/users/${LOGIN_USER}" \
  password="${LOGIN_PASSWORD}" \
  token_policies="${POLICY}" \
  token_ttl=1h token_max_ttl=8h >/dev/null

log "configuring database secrets engine"
if ! bao secrets list -format=json | grep -q "\"${DB_MOUNT}/\""; then
  bao secrets enable -path="${DB_MOUNT}" database
fi

bao write "${DB_MOUNT}/config/cassandra" \
  plugin_name=cassandra-database-plugin \
  hosts=cassandra \
  port=9042 \
  protocol_version=4 \
  username="${BAO_ADMIN_ROLE}" \
  password="${BAO_ADMIN_PASSWORD}" \
  allowed_roles="${DB_ROLE}" >/dev/null

bao write "${DB_MOUNT}/roles/${DB_ROLE}" \
  db_name=cassandra \
  creation_statements="CREATE USER '{{username}}' WITH PASSWORD '{{password}}' NOSUPERUSER; GRANT SELECT ON ALL KEYSPACES TO '{{username}}';" \
  revocation_statements="DROP USER '{{username}}';" \
  default_ttl=2m max_ttl=10m >/dev/null

log "configuring the PostgreSQL connection"
bao write "${DB_MOUNT}/config/postgres" \
  plugin_name=postgresql-database-plugin \
  connection_url='postgresql://{{username}}:{{password}}@postgres:5432/postgres?sslmode=disable' \
  username=postgres password=pg-admin-dev-password \
  allowed_roles="${PG_ROLE}" >/dev/null

bao write "${DB_MOUNT}/roles/${PG_ROLE}" \
  db_name=postgres \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT pg_read_all_data TO \"{{name}}\"; GRANT CONNECT ON DATABASE postgres TO \"{{name}}\";" \
  revocation_statements="DROP OWNED BY \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl=2m max_ttl=10m >/dev/null

log "configuring client certificates"
CERTS="$(cd "$(dirname "$0")/certs" && pwd)"
# The client certificate, as a Vault secret (KV version 2, mounted at secret/ in dev mode).
bao kv put secret/cassandra/client \
  certificate="$(cat "${CERTS}/client.pem")" \
  private_key="$(cat "${CERTS}/client.key")" \
  ca="$(cat "${CERTS}/ca.pem")" >/dev/null
# The PKI engine signs with the same CA the nginx front trusts, so issued certificates are accepted.
if ! bao secrets list -format=json | grep -q '"pki/"'; then
  bao secrets enable pki >/dev/null
fi
cat "${CERTS}/ca.key" "${CERTS}/ca.pem" | bao write pki/config/ca pem_bundle=- >/dev/null
bao write pki/roles/cassandra-client allow_any_name=true client_flag=true server_flag=false \
  max_ttl=1h ttl=10m key_type=rsa key_bits=2048 >/dev/null

log "configuring Kubernetes"
wait_for k3s 60 kube get --raw /readyz
kube create namespace dev --dry-run=client -o yaml | kube apply -f - >/dev/null
kube create namespace staging --dry-run=client -o yaml | kube apply -f - >/dev/null
# OpenBao creates service accounts, tokens and role bindings. Cluster admin
# keeps the dev setup short; a real cluster should use the narrower ClusterRole
# from the Kubernetes secrets engine documentation.
kube apply -f - >/dev/null <<KUBE_EOF
apiVersion: v1
kind: ServiceAccount
metadata: {name: openbao, namespace: kube-system}
---
apiVersion: v1
kind: Secret
metadata:
  name: openbao-token
  namespace: kube-system
  annotations: {kubernetes.io/service-account.name: openbao}
type: kubernetes.io/service-account-token
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: openbao-dev}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: openbao, namespace: kube-system}]
KUBE_EOF
wait_for "the OpenBao service account token" 20 sh -c "docker compose exec -T k3s kubectl -n kube-system get secret openbao-token -o jsonpath='{.data.token}' | grep -q ."
KUBE_JWT="$(kube -n kube-system get secret openbao-token -o jsonpath='{.data.token}' | base64 -d)"
KUBE_CA="$(docker compose exec -T k3s cat /var/lib/rancher/k3s/server/tls/server-ca.crt)"
printf '%s\n' "${KUBE_CA}" > "${CERTS}/k3s-ca.pem"

if ! bao secrets list -format=json | grep -q "\"${KUBE_MOUNT}/\""; then
  bao secrets enable -path="${KUBE_MOUNT}" kubernetes >/dev/null
fi
bao write "${KUBE_MOUNT}/config" \
  kubernetes_host=https://k3s:6443 \
  kubernetes_ca_cert="${KUBE_CA}" \
  service_account_jwt="${KUBE_JWT}" \
  disable_local_ca_jwt=true >/dev/null
bao write "${KUBE_MOUNT}/roles/${KUBE_ROLE}" \
  allowed_kubernetes_namespaces="dev,staging" \
  kubernetes_role_type=ClusterRole \
  kubernetes_role_name=view \
  token_default_ttl=10m token_max_ttl=30m >/dev/null
# Full control of the dev namespace only: the admin ClusterRole is bound with a
# RoleBinding in dev, so it grants nothing in other namespaces.
bao write "${KUBE_MOUNT}/roles/${KUBE_ADMIN_ROLE}" \
  allowed_kubernetes_namespaces="dev" \
  kubernetes_role_type=ClusterRole \
  kubernetes_role_name=admin \
  token_default_ttl=10m token_max_ttl=30m >/dev/null

cat >&2 <<DONE

Dev stack ready.
  OpenBao:    http://127.0.0.1:8200  (root token: ${BAO_ROOT_TOKEN})
  Cassandra:  127.0.0.1:9042
  App login:  userpass ${LOGIN_USER} / ${LOGIN_PASSWORD}  (full access)
              userpass carol / carol-dev-password  (cannot list roles or read the connection)
  Roles:      ${DB_MOUNT}/creds/${DB_ROLE} (Cassandra), ${DB_MOUNT}/creds/${PG_ROLE} (PostgreSQL), TTL 2m, max 10m
              ${KUBE_MOUNT}/creds/${KUBE_ROLE} (Kubernetes view, namespaces dev and staging), TTL 10m
              ${KUBE_MOUNT}/creds/${KUBE_ADMIN_ROLE} (Kubernetes admin, namespace dev), TTL 10m
  Kubernetes: https://127.0.0.1:6443 (k3s)
DONE
