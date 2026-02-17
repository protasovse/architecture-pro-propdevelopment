| Роль (K8s RBAC)                                                | Права роли                                                                                                                                                                                                                                                       | Группы пользователей (оргструктура)                                                                          |
|----------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| **Role `viewer` (namespace-scoped)**                           | `get/list/watch` на основные ресурсы в своём namespace: pods, services, deployments, ingresses, configmaps, events, pvc + `pods/log`. **Без secrets.**                                                                                                           | `tenant-viewers`, `sales-viewers`, `finance-viewers`, `data-viewers` (аналитики/саппорт/наблюдатели домена)  |
| **Role `operator` (namespace-scoped)**                         | Управление приложениями в своём namespace: `get/list/watch/create/update/patch/delete` на deployments, pods, services, ingresses, configmaps, jobs; `pods/exec` (create), `pods/log` (get). Secrets: **только create/update/patch/delete** (без get/list/watch). | `tenant-operators`, `sales-operators`, `finance-operators`, `data-operators` (команды доменов/DevOps домена) |
| **Role `secret-reader` (namespace-scoped, привилегированная)** | `get/list/watch` на `secrets` в namespace                                                                                                                                                                                                                        | `security-auditors` (ИБ/безопасники)                                                                         |
| **ClusterRole `platform-operator` (cluster-scoped)**           | “Настройка кластера”: namespaces (CRUD), nodes/pv (read), storageclasses/ingressclasses (CRUD). **Без secrets.**                                                                                                                                                 | `platform-operators` (платформенная команда/SRE)                                                             |



```sh
kubectl apply -f Task4/create_users.yaml
kubectl apply -f Task4/create_roles.yaml
kubectl apply -f Task4/bindings.yaml
```
