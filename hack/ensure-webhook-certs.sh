#!/usr/bin/env bash
# Create a serving certificate for the validating webhook.
# Used by kind e2e and the Vault demo. Synthetic material only.
set -euo pipefail

NAMESPACE="${WEBHOOK_NAMESPACE:-secret-rotator-system}"
SECRET_NAME="${WEBHOOK_SECRET:-webhook-server-cert}"
SERVICE_NAME="${WEBHOOK_SERVICE:-secret-rotator-webhook-service}"
CONFIG_NAME="${WEBHOOK_CONFIG:-secret-rotator-validating-webhook-configuration}"
PATCH_CA="${PATCH_WEBHOOK_CA:-false}"

if [ "${1:-}" = "--patch-ca" ]; then
  PATCH_CA=true
fi

need() { command -v "$1" >/dev/null || { echo "missing $1"; exit 1; }; }
need kubectl
need openssl

kubectl get ns "$NAMESPACE" >/dev/null 2>&1 || kubectl create ns "$NAMESPACE"

if ! kubectl -n "$NAMESPACE" get secret "$SECRET_NAME" >/dev/null 2>&1; then
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT

  openssl req -x509 -newkey rsa:2048 -days 3650 -nodes \
    -keyout "$tmpdir/ca.key" -out "$tmpdir/ca.crt" \
    -subj "/CN=secret-rotator-webhook-ca" >/dev/null 2>&1

  cat >"$tmpdir/san.cnf" <<EOF
subjectAltName = DNS:${SERVICE_NAME}.${NAMESPACE}.svc,DNS:${SERVICE_NAME}.${NAMESPACE}.svc.cluster.local
EOF

  openssl req -newkey rsa:2048 -nodes \
    -keyout "$tmpdir/tls.key" -out "$tmpdir/tls.csr" \
    -subj "/CN=${SERVICE_NAME}.${NAMESPACE}.svc" >/dev/null 2>&1

  openssl x509 -req -in "$tmpdir/tls.csr" -CA "$tmpdir/ca.crt" -CAkey "$tmpdir/ca.key" \
    -CAcreateserial -out "$tmpdir/tls.crt" -days 3650 -extfile "$tmpdir/san.cnf" >/dev/null 2>&1

  kubectl -n "$NAMESPACE" create secret generic "$SECRET_NAME" \
    --from-file=tls.crt="$tmpdir/tls.crt" \
    --from-file=tls.key="$tmpdir/tls.key" \
    --from-file=ca.crt="$tmpdir/ca.crt"
fi

if [ "$PATCH_CA" = "true" ]; then
  ca_bundle="$(kubectl -n "$NAMESPACE" get secret "$SECRET_NAME" -o jsonpath='{.data.ca\.crt}')"
  if [ -z "$ca_bundle" ]; then
    echo "webhook CA bundle is empty"
    exit 1
  fi
  if kubectl get validatingwebhookconfiguration "$CONFIG_NAME" -o jsonpath='{.webhooks[0].clientConfig.caBundle}' | grep -q .; then
    kubectl patch validatingwebhookconfiguration "$CONFIG_NAME" --type='json' \
      -p="[{\"op\":\"replace\",\"path\":\"/webhooks/0/clientConfig/caBundle\",\"value\":\"${ca_bundle}\"}]"
  else
    kubectl patch validatingwebhookconfiguration "$CONFIG_NAME" --type='json' \
      -p="[{\"op\":\"add\",\"path\":\"/webhooks/0/clientConfig/caBundle\",\"value\":\"${ca_bundle}\"}]"
  fi
  patched="$(kubectl get validatingwebhookconfiguration "$CONFIG_NAME" -o jsonpath='{.webhooks[0].clientConfig.caBundle}')"
  if [ -z "$patched" ]; then
    echo "webhook CA bundle was not applied"
    exit 1
  fi
fi
