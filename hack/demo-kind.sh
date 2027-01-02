#!/usr/bin/env bash
# Offline-capable kind demo for Vault PostgreSQL rotation.
# Uses synthetic credentials only.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER="${KIND_CLUSTER:-secret-rotator-demo}"
IMG="${IMG:-example.com/secret-rotator:demo}"
VAULT_IMAGE="hashicorp/vault:2.2.3@sha256:e72199e73da8a01306465791ab879b7793136c05c02cac6ed991b6ef3f621820"
POSTGRES_IMAGE="postgres:16.11@sha256:ed5a1fad193768f89265c7c297999bab9aa116e82142f6e38bc33b8587b2f2da"

need() { command -v "$1" >/dev/null || { echo "missing $1"; exit 1; }; }
need kind
need kubectl
need docker

if ! kind get clusters | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
fi

echo "building operator image"
make -C "$ROOT" docker-build IMG="$IMG"
kind load docker-image "$IMG" --name "$CLUSTER"
docker pull "$VAULT_IMAGE"
docker tag "$VAULT_IMAGE" hashicorp/vault:2.2.3
kind load docker-image hashicorp/vault:2.2.3 --name "$CLUSTER"
docker pull "$POSTGRES_IMAGE"
docker tag "$POSTGRES_IMAGE" postgres:16.11
kind load docker-image postgres:16.11 --name "$CLUSTER"

kubectl apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: vault
---
apiVersion: v1
kind: Namespace
metadata:
  name: demo
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres
  namespace: demo
spec:
  selector:
    matchLabels: {app: postgres}
  template:
    metadata:
      labels: {app: postgres}
    spec:
      containers:
        - name: postgres
          image: postgres:16.11
          imagePullPolicy: IfNotPresent
          env:
            - {name: POSTGRES_PASSWORD, value: synthetic-admin}
            - {name: POSTGRES_DB, value: payments}
          ports:
            - containerPort: 5432
          readinessProbe:
            exec:
              command: ["pg_isready", "-U", "postgres", "-d", "payments"]
            periodSeconds: 2
            timeoutSeconds: 3
            failureThreshold: 30
          startupProbe:
            exec:
              command: ["pg_isready", "-U", "postgres", "-d", "payments"]
            periodSeconds: 2
            timeoutSeconds: 3
            failureThreshold: 30
---
apiVersion: v1
kind: Service
metadata:
  name: postgres
  namespace: demo
spec:
  selector: {app: postgres}
  ports:
    - port: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vault
  namespace: vault
spec:
  selector:
    matchLabels: {app: vault}
  template:
    metadata:
      labels: {app: vault}
    spec:
      containers:
        - name: vault
          image: hashicorp/vault:2.2.3
          imagePullPolicy: IfNotPresent
          args: ["server", "-dev", "-dev-listen-address=0.0.0.0:8200"]
          env:
            - {name: VAULT_DEV_ROOT_TOKEN_ID, value: synthetic-root}
            - {name: VAULT_ADDR, value: http://127.0.0.1:8200}
          ports:
            - containerPort: 8200
          securityContext:
            allowPrivilegeEscalation: false
---
apiVersion: v1
kind: Service
metadata:
  name: vault
  namespace: vault
spec:
  selector: {app: vault}
  ports:
    - port: 8200
EOF

kubectl -n demo rollout status deploy/postgres --timeout=180s
kubectl -n vault rollout status deploy/vault --timeout=180s
# Deployment rollout can succeed before Postgres accepts TCP. Wait for Ready,
# then poll a real connection before Vault creates the database object.
kubectl -n demo wait --for=condition=Ready pod -l app=postgres --timeout=180s

echo "configuring Vault database engine with synthetic admin credentials"
kubectl create clusterrolebinding vault-auth-delegator \
  --clusterrole=system:auth-delegator \
  --serviceaccount=vault:default \
  --dry-run=client -o yaml | kubectl apply -f -

PG_HOST="postgres.demo.svc"
VAULT_ADDR_FOR_OPERATOR="http://vault.vault.svc:8200"
KUBE_HOST="https://kubernetes.default.svc:443"
if ! kubectl -n vault exec deploy/vault -- wget -q -O- --timeout=3 http://vault.vault.svc:8200/v1/sys/health >/dev/null 2>&1; then
  echo "cluster DNS/ClusterIP unavailable; falling back to pod and endpoint IPs"
  PG_HOST="$(kubectl -n demo get pod -l app=postgres -o jsonpath='{.items[0].status.podIP}')"
  VAULT_POD_IP="$(kubectl -n vault get pod -l app=vault -o jsonpath='{.items[0].status.podIP}')"
  VAULT_ADDR_FOR_OPERATOR="http://${VAULT_POD_IP}:8200"
  APISERVER_IP="$(kubectl get endpoints kubernetes -o jsonpath='{.subsets[0].addresses[0].ip}')"
  KUBE_HOST="https://${APISERVER_IP}:6443"
fi

echo "waiting for Postgres to accept connections on ${PG_HOST}:5432"
pg_ready=false
for i in $(seq 1 60); do
  if kubectl -n demo exec deploy/postgres -- pg_isready -h "$PG_HOST" -p 5432 -U postgres -d payments >/dev/null 2>&1; then
    pg_ready=true
    break
  fi
  sleep 2
done
if [ "$pg_ready" != "true" ]; then
  echo "postgres did not accept connections on ${PG_HOST}:5432"
  kubectl -n demo get pod -l app=postgres -o wide
  exit 1
fi

kubectl -n vault exec -i deploy/vault -- env \
  VAULT_ADDR=http://127.0.0.1:8200 \
  VAULT_TOKEN=synthetic-root \
  KUBE_HOST="$KUBE_HOST" \
  PG_HOST="$PG_HOST" \
  sh -s <<'EOF'
set -eu
vault secrets enable database || true
vault auth enable kubernetes || true
vault write auth/kubernetes/config \
  kubernetes_host="${KUBE_HOST}" \
  kubernetes_ca_cert=@/var/run/secrets/kubernetes.io/serviceaccount/ca.crt \
  token_reviewer_jwt=@/var/run/secrets/kubernetes.io/serviceaccount/token \
  disable_iss_validation=true
vault write database/config/payments \
  plugin_name=postgresql-database-plugin \
  allowed_roles="app-a,app-b" \
  connection_url="postgresql://{{username}}:{{password}}@${PG_HOST}:5432/payments?sslmode=disable" \
  username="postgres" \
  password="synthetic-admin"
vault write database/roles/app-a \
  db_name=payments \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT ALL PRIVILEGES ON DATABASE payments TO \"{{name}}\";" \
  revocation_statements="REVOKE ALL PRIVILEGES ON DATABASE payments FROM \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl=1h max_ttl=24h
vault write database/roles/app-b \
  db_name=payments \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT ALL PRIVILEGES ON DATABASE payments TO \"{{name}}\";" \
  revocation_statements="REVOKE ALL PRIVILEGES ON DATABASE payments FROM \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl=1h max_ttl=24h
vault policy write secret-rotator - <<POLICY
path "database/creds/app-a" { capabilities = ["read"] }
path "database/creds/app-b" { capabilities = ["read"] }
path "sys/leases/revoke" { capabilities = ["update"] }
POLICY
vault write auth/kubernetes/role/secret-rotator \
  bound_service_account_names=secret-rotator-controller-manager \
  bound_service_account_namespaces=secret-rotator-system \
  policies=secret-rotator \
  ttl=20m
EOF

make -C "$ROOT" install
bash "$ROOT/hack/ensure-webhook-certs.sh"
make -C "$ROOT" deploy IMG="$IMG"
bash "$ROOT/hack/ensure-webhook-certs.sh" --patch-ca
kubectl -n secret-rotator-system rollout status deploy/secret-rotator-controller-manager --timeout=180s

echo "waiting for the validating webhook"
webhook_ready=false
for i in $(seq 1 60); do
  if kubectl apply --dry-run=server -f - <<'EOF' >/dev/null 2>&1
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: webhook-ready
  namespace: demo
spec:
  targetSecret:
    name: webhook-ready
  provider:
    type: mock
  schedule:
    interval: 24h
  gracePeriod: 10s
  rollout:
    strategy: none
EOF
  then
    webhook_ready=true
    break
  fi
  sleep 2
done
if [ "$webhook_ready" != "true" ]; then
  echo "validating webhook did not become ready"
  exit 1
fi

kubectl apply -f - <<EOF
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: payments-db
  namespace: demo
spec:
  targetSecret:
    name: payments-db
  provider:
    type: vaultPostgres
    vaultPostgres:
      address: ${VAULT_ADDR_FOR_OPERATOR}
      role: secret-rotator
      credentialsType: dynamic
      currentRole: app-a
      nextRole: app-b
  schedule:
    interval: 24h
  gracePeriod: 10s
  rollout:
    strategy: none
  canary:
    type: sql
    sql:
      host: ${PG_HOST}
      port: 5432
      database: payments
      sslMode: disable
    timeout: 15s
  verification:
    type: secretKeys
    timeout: 30s
EOF

echo "waiting for bootstrap credential"
for i in $(seq 1 60); do
  if kubectl -n demo get secret payments-db >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
if ! kubectl -n demo get secret payments-db >/dev/null 2>&1; then
  echo "bootstrap failed: target Secret was not created"
  kubectl -n demo get rotationpolicy payments-db -o yaml
  exit 1
fi
kubectl -n demo get rotationpolicy payments-db
echo "bootstrap complete; requesting rotation"
kubectl -n demo annotate rotationpolicy payments-db secret-rotator.io/rotate-now=true --overwrite
rotated=false
for i in $(seq 1 60); do
  phase="$(kubectl -n demo get rotationpolicy payments-db -o jsonpath='{.status.phase}')"
  if [ "$phase" = "Idle" ] && [ "$i" -gt 3 ]; then
    rotated=true
    break
  fi
  sleep 2
done
if [ "$rotated" != "true" ]; then
  echo "rotation did not return to Idle"
  kubectl -n demo get rotationpolicy payments-db -o yaml
  exit 1
fi
kubectl -n demo get rotationpolicy payments-db
echo "kind demo finished; secret values were not printed"
