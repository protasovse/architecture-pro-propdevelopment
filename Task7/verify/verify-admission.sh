#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

echo "[1/6] Create namespace (PodSecurity restricted)"
kubectl apply -f "${ROOT_DIR}/01-create-namespace.yaml"

echo "[2/6] (Optional) Install Gatekeeper if not installed"
if ! kubectl get ns gatekeeper-system >/dev/null 2>&1; then
  echo "Gatekeeper not found, installing..."
  kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/master/deploy/gatekeeper.yaml
  echo "Waiting for gatekeeper..."
  kubectl -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager --timeout=180s
fi

echo "[3/6] Apply ConstraintTemplates + Constraints"
kubectl apply -f "${ROOT_DIR}/gatekeeper/constraint-templates/"
kubectl apply -f "${ROOT_DIR}/gatekeeper/constraints/"

echo "[4/6] Verify insecure manifests are rejected (server-side dry-run)"
set +e
kubectl apply --dry-run=server -f "${ROOT_DIR}/insecure-manifests/" >/dev/null 2>&1
RC=$?
set -e
if [[ $RC -eq 0 ]]; then
  echo "ERROR: insecure manifests unexpectedly passed validation"
  exit 1
fi
echo "OK: insecure manifests rejected"

echo "[5/6] Verify secure manifests are accepted (server-side dry-run)"
kubectl apply --dry-run=server -f "${ROOT_DIR}/secure-manifests/" >/dev/null
echo "OK: secure manifests accepted"

echo "[6/6] (Optional) Apply secure pods for real"
kubectl apply -f "${ROOT_DIR}/secure-manifests/"
kubectl -n audit-zone get pods -o wide
