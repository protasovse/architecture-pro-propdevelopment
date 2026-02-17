set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

# 0) подчистить
minikube delete -p audit >/dev/null 2>&1 || true

# 1) положить policy в file-sync (minikube сам затащит на ноду)
mkdir -p ~/.minikube/files/etc/ssl/certs
cp -f ./audit/audit-policy.yaml ~/.minikube/files/etc/ssl/certs/audit-policy.yaml

# 2) старт: policy читается из /etc/ssl/certs, лог пишем в stdout (самый стабильный вариант)
minikube start -p audit --driver=docker \
  --extra-config=apiserver.audit-policy-file=/etc/ssl/certs/audit-policy.yaml \
  --extra-config=apiserver.audit-log-path=- \
  --extra-config=apiserver.audit-log-format=json

# 3) нагенерить событий
bash "${SCRIPT_DIR}/sim-incident.sh"

# 4) экспортнуть audit-лог в файл на хосте
APISERVER_POD="$(kubectl -n kube-system get pods -o name | grep kube-apiserver | head -n1 | cut -d/ -f2)"
kubectl -n kube-system logs "$APISERVER_POD" > ./audit.log

# 5) (опционально) положить этот же лог на ноду как /var/log/audit.log
minikube -p audit ssh -- "sudo tee /var/log/audit.log >/dev/null" < ./audit.log
minikube -p audit ssh -- "sudo tail -n 20 /var/log/audit.log"
