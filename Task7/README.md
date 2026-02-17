# Task7 — PodSecurity + OPA Gatekeeper (Audit & Compliance)

## Что сделано
- Создан namespace `audit-zone` с PodSecurity Admission уровнем `restricted`.
- Подготовлены 3 небезопасных манифеста (privileged/hostPath/root UID 0) — должны блокироваться.
- Подготовлены исправленные манифесты, соответствующие restricted-политике.
- Настроен OPA Gatekeeper:
  - запрещён `privileged: true`
  - запрещён `hostPath`
  - обязателен `runAsNonRoot: true`
  - обязателен `readOnlyRootFilesystem: true`
  - запрещён `runAsUser: 0`
- Добавлен audit-policy.yaml для аудита действий с Pod в `audit-zone`.

## Как проверить
1) Создать namespace:
```bash
kubectl apply -f Task7/01-create-namespace.yaml
```

2) Установить Gatekeeper (если ещё нет):
```bash
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/master/deploy/gatekeeper.yaml
kubectl -n gatekeeper-system rollout status deployment/gatekeeper-controller-manager --timeout=180s
```

3) Применить templates/constraints:
```bash
kubectl apply -f Task7/gatekeeper/constraint-templates/
kubectl apply -f Task7/gatekeeper/constraints/
```

4) Проверить, что небезопасные манифесты отклоняются:
```bash
kubectl apply --dry-run=server -f Task7/insecure-manifests/
# ожидаем ошибку admission
```

5) Проверить, что безопасные проходят:
```bash
kubectl apply --dry-run=server -f Task7/secure-manifests/
kubectl apply -f Task7/secure-manifests/
kubectl -n audit-zone get pods
```

6) Автопроверка скриптами:
```bash
bash Task7/verify/verify-admission.sh
bash Task7/verify/validate-security.sh
```

## Примечание по PodSecurity restricted
- `hostPath` запрещён
- `privileged` запрещён
- часто требуется `allowPrivilegeEscalation=false`, drop caps, seccomp
Поэтому secure-manifests включают hardening securityContext.
