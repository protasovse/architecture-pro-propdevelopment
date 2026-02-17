# Отчёт по результатам анализа Kubernetes Audit Log

Файл: `audit.log` (JSON audit events). Временные метки в логе — **UTC (суффикс `Z`)**.

## Подозрительные события

### 1. Доступ к секретам

**Событие (успешно):**
- 2026-02-17T19:07:24.983046Z | minikube-user | list | kube-system / secrets / - | code=200 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9

- Кто: `minikube-user` (groups: system:masters, system:authenticated)
- Где: `kube-system`, ресурс `secrets`, операция `list`
- Почему подозрительно: чтение/перечисление секретов в `kube-system` обычно означает попытку достать токены сервис-аккаунтов, сертификаты, kubeconfig-и и т.п.

**Событие (заблокировано):**
- 2026-02-17T19:07:25.015815Z | minikube-user | list | kube-system / secrets / - | code=403 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9

- Комментарий: попытка повторить `list secrets` закончилась `403`. Это хороший сигнал (что-то всё-таки ограничивает доступ), но первая попытка уже прошла.

### 2. Привилегированные поды

**Попытка создать privileged pod (заблокировано):**
- 2026-02-17T19:07:26.014114Z | minikube-user | create | secure-ops / pods / privileged-pod | code=403 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9

- Кто: `minikube-user`
- Что пытался сделать: создать pod с `securityContext.privileged: true` (контейнер `pwn`, образ `alpine`).
- Почему подозрительно: privileged-контейнер — это потенциальный **выход на ноду** и дальнейшая компрометация кластера.
- Почему не взлетело: `403` из-за отсутствия `ServiceAccount secure-ops/default` (ошибка гонки/зависимости), а не потому что RBAC/PodSecurity “спасли”.

### 3. Использование kubectl exec в чужом поде

- В этом audit.log **не найдено событий** `pods/exec`. (Либо exec не делали, либо audit-policy не пишет их, либо это был другой лог.)

### 4. Создание RoleBinding с правами cluster-admin

**Успешная эскалация прав через RoleBinding:**
- 2026-02-17T19:07:26.155726Z | minikube-user | create | secure-ops / rolebindings / escalate-binding | code=201 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9

- Кто: `minikube-user`
- Что сделал: создал RoleBinding `secure-ops/escalate-binding`, который привязывает `ClusterRole cluster-admin` к `ServiceAccount secure-ops/monitoring`.
- К чему привело: любой, кто получит токен/доступ от `secure-ops/monitoring`, станет **cluster-admin** (полный контроль над кластером).

### 5. Удаление audit-policy.yaml

- В audit.log **не видно удаления** `audit-policy.yaml`, потому что это **файл на ноде**, а не Kubernetes-ресурс. Такое изменение нужно ловить:
  - либо через audit событий на `/etc/kubernetes/manifests/...` (но это не Kubernetes API),
  - либо через OS-аудит (auditd), immutable/FS-атрибуты, GitOps/CI контроль, etc.

### Дополнительно: попытка “потрогать” системные компоненты

**Изменение масштаба CoreDNS (DoS-риск):**
- 2026-02-17T19:07:22.989650Z | minikube-user | update | kube-system / deployments/scale / coredns | code=200 | ip=192.168.49.1 | ua=minikube/v0.0.0 (linux/amd64) kubernetes/$Format

- Почему подозрительно: любое изменение `kube-system` (особенно `coredns/scale`) — потенциальная деградация/остановка DNS в кластере.

**Чтение логов kube-apiserver (инфо-слив):**
- 2026-02-17T19:07:26.245516Z | minikube-user | get | kube-system / pods/log / kube-apiserver-audit | code=200 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9

- Почему подозрительно: логи API-server могут раскрывать структуру запросов, имена ресурсов, ошибки и иногда чувствительные детали окружения.

## Что можно считать компрометацией кластера

1) **Успешная привязка `cluster-admin` к ServiceAccount** (как здесь) — это уже “game over”, даже если токен ещё не использован: фактически выдан ключ от всего кластера.

2) **Успешный доступ к секретам `kube-system`** — высокий риск утечки ключей/токенов и дальнейшей эскалации.

3) **Успешный запуск privileged/hostPath pod** вкупе с доступом к ноде = почти гарантированный выход из контейнера (захват ноды) и дальнейшая компрометация.

4) **Управление системными компонентами** (CoreDNS, apiserver, controller-manager) — это либо DoS, либо подготовка к закреплению.

## Какие ошибки допускает политика RBAC (по наблюдениям из лога)

- **Слишком “жирный” пользователь**: `minikube-user` в группе `system:masters` → по сути cluster-admin “на руках”. В реальном кластере это должен быть только break-glass доступ, а не рабочий профиль.
- **Разрешена эскалация через RoleBinding**: можно привязать `ClusterRole cluster-admin` к ServiceAccount (`secure-ops/monitoring`). Это должно блокироваться принципом least privilege:
  - ограничить права на `create rolebindings` / требовать `bind` только на разрешённые роли,
  - запретить ссылку на `cluster-admin` через отдельные политики/OPA/Gatekeeper/Kyverno.
- **Доступ к секретам kube-system**: разрешение `list/get secrets` — прямой путь к утечкам.
- **Доступ к kube-system логам/масштабированию**: “админить kube-system” могут единицы, и обычно через отдельный контур (SRE/SOC), а не любой пользователь.

## Таймлайн “красных флагов” (коротко)

- 2026-02-17T19:07:22.989650Z | minikube-user | update | kube-system / deployments/scale / coredns | code=200 | ip=192.168.49.1 | ua=minikube/v0.0.0 (linux/amd64) kubernetes/$Format
- 2026-02-17T19:07:23.558671Z | minikube-user | create | - / namespaces / secure-ops | code=201 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9
- 2026-02-17T19:07:24.915098Z | minikube-user | create | secure-ops / pods / attacker-pod | code=403 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9
- 2026-02-17T19:07:24.983046Z | minikube-user | list | kube-system / secrets / - | code=200 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9
- 2026-02-17T19:07:25.015815Z | minikube-user | list | kube-system / secrets / - | code=403 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9
- 2026-02-17T19:07:26.014114Z | minikube-user | create | secure-ops / pods / privileged-pod | code=403 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9
- 2026-02-17T19:07:26.155726Z | minikube-user | create | secure-ops / rolebindings / escalate-binding | code=201 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9
- 2026-02-17T19:07:26.245516Z | minikube-user | get | kube-system / pods/log / kube-apiserver-audit | code=200 | ip=192.168.49.1 | ua=kubectl/v1.34.1 (linux/amd64) kubernetes/93248f9

