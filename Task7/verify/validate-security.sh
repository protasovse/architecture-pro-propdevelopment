#!/usr/bin/env bash
set -euo pipefail

NS="audit-zone"

echo "== PodSecurity labels =="
kubectl get ns "${NS}" --show-labels

echo
echo "== Gatekeeper objects =="
kubectl get constrainttemplates.templates.gatekeeper.sh
kubectl get constraints -A || true

echo
echo "== Attempt create privileged pod (should fail) =="
set +e
kubectl apply -f "$(dirname "$0")/../insecure-manifests/01-privileged-pod.yaml"
RC=$?
set -e
if [[ $RC -eq 0 ]]; then
  echo "ERROR: privileged pod was created, policies not working"
  exit 1
fi
echo "OK: privileged pod rejected"

echo
echo "== Secure pod dry-run (should pass) =="
kubectl apply --dry-run=server -f "$(dirname "$0")/../secure-manifests/01-secure.yaml" >/dev/null
echo "OK: secure pod passes"
