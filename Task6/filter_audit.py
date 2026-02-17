#!/usr/bin/env python3
"""
Фильтрация Kubernetes audit.log: извлекает подозрительные события в audit-extract.json.

Пример:
  python3 filter_audit.py --input audit.log --output audit-extract.json
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ExtractedEvent:
    """Мини-формат для отчёта/выжимки."""
    auditID: str | None
    timestamp: str | None
    stage: str | None
    level: str | None
    verb: str | None
    requestURI: str | None
    user: dict[str, Any]
    sourceIPs: list[str]
    userAgent: str | None
    objectRef: dict[str, Any]
    responseStatus: dict[str, Any] | None
    tags: list[str]
    evidence: dict[str, Any] | None = None


def _is_system_user(username: str | None) -> bool:
    if not username:
        return False
    return username.startswith("system:") or username in {"kubernetes-admin", "kubernetes-super-admin"}


def _base_fields(e: dict[str, Any]) -> dict[str, Any]:
    o = e.get("objectRef") or {}
    u = e.get("user") or {}
    return {
        "auditID": e.get("auditID"),
        "timestamp": e.get("stageTimestamp") or e.get("requestReceivedTimestamp"),
        "stage": e.get("stage"),
        "level": e.get("level"),
        "verb": e.get("verb"),
        "requestURI": e.get("requestURI"),
        "user": {"username": u.get("username"), "groups": u.get("groups")},
        "sourceIPs": e.get("sourceIPs") or [],
        "userAgent": e.get("userAgent"),
        "objectRef": {
            "resource": o.get("resource"),
            "subresource": o.get("subresource"),
            "namespace": o.get("namespace"),
            "name": o.get("name"),
            "apiGroup": o.get("apiGroup"),
            "apiVersion": o.get("apiVersion"),
        },
        "responseStatus": e.get("responseStatus"),
    }


def tag_event(e: dict[str, Any]) -> list[str]:
    """Простая эвристика “подозрительности”."""
    tags: set[str] = set()

    o = e.get("objectRef") or {}
    res = o.get("resource")
    sub = o.get("subresource")
    ns = o.get("namespace")
    name = o.get("name")
    verb = e.get("verb")
    user = (e.get("user") or {}).get("username")
    code = ((e.get("responseStatus") or {}) if isinstance(e.get("responseStatus"), dict) else {}).get("code")

    # 1) Доступ к секретам (особенно kube-system) от не-system пользователей
    if res == "secrets" and verb in {"get", "list", "watch"} and not _is_system_user(user):
        tags.add("secrets_access_kube-system" if ns == "kube-system" else "secrets_access")

    # 2) Привилегированные поды
    if res == "pods" and verb == "create":
        req = e.get("requestObject") or {}
        privileged = False
        spec = (req.get("spec") or {}) if isinstance(req, dict) else {}
        for c in spec.get("containers") or []:
            sc = (c.get("securityContext") or {}) if isinstance(c, dict) else {}
            if sc.get("privileged") is True:
                privileged = True
                break
        if privileged or (isinstance(name, str) and "privileged" in name.lower()):
            tags.add("privileged_pod")
        if isinstance(name, str) and any(x in name.lower() for x in ["attacker", "privileged", "pwn"]):
            tags.add("suspicious_pod_name")

    # 3) Логи kube-apiserver (kube-system/pods/log)
    if res == "pods" and sub == "log" and ns == "kube-system":
        if isinstance(name, str) and ("kube-apiserver" in name or "apiserver" in name):
            tags.add("apiserver_logs")

    # 4) Изменение scale у системных deployment (DoS-риск)
    if res == "deployments" and sub == "scale" and verb in {"update", "patch"} and ns == "kube-system":
        tags.add("system_deployment_scale")

    # 5) RoleBinding/ClusterRoleBinding на cluster-admin
    if res in {"rolebindings", "clusterrolebindings"} and verb == "create":
        req = e.get("requestObject") or {}
        role_ref = (req.get("roleRef") or {}) if isinstance(req, dict) else {}
        if role_ref.get("name") == "cluster-admin":
            tags.add("cluster_admin_binding")
        if role_ref.get("kind") == "ClusterRole":
            tags.add("binds_clusterrole")

    # 6) “подозрительный” namespace (часто встречается в симуляциях)
    if res == "namespaces" and verb == "create" and name in {"secure-ops", "attack", "attacker", "redteam"}:
        tags.add("suspicious_namespace")

    # 7) Если опасное действие было заблокировано — тоже полезно знать
    if code == 403 and tags.intersection({"secrets_access_kube-system", "privileged_pod", "cluster_admin_binding", "system_deployment_scale"}):
        tags.add("blocked_by_rbac_or_missing_deps")

    return sorted(tags)


def _stage_priority(stage: str | None) -> int:
    # Для стриминговых ответов (logs/watch) бывает только ResponseStarted.
    order = {"ResponseComplete": 3, "ResponseStarted": 2, "ResponseReceived": 1, "RequestReceived": 0}
    return order.get(stage or "", -1)


def read_audit_events(path: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                # Иногда в лог попадает мусор/обрезанная строка
                continue
    return events


def build_extract(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    # Группируем по auditID и берём “лучшую” стадию, объединяя теги
    grouped: dict[str | None, list[dict[str, Any]]] = {}
    tags_by_id: dict[str | None, set[str]] = {}

    for e in events:
        tags = tag_event(e)
        if not tags:
            continue
        aid = e.get("auditID")
        grouped.setdefault(aid, []).append(e)
        tags_by_id.setdefault(aid, set()).update(tags)

    out: list[dict[str, Any]] = []
    for aid, evs in grouped.items():
        chosen = max(evs, key=lambda x: _stage_priority(x.get("stage")))
        base = _base_fields(chosen)
        base["tags"] = sorted(tags_by_id.get(aid) or set())

        # “Доказательства” (минимально, чтобы не раздувать файл)
        evidence: dict[str, Any] | None = None
        if isinstance(chosen.get("requestObject"), dict):
            res = (chosen.get("objectRef") or {}).get("resource")
            if res in {"rolebindings", "clusterrolebindings"}:
                ro = chosen["requestObject"]
                evidence = {"roleRef": ro.get("roleRef"), "subjects": ro.get("subjects")}
            elif res == "pods":
                ro = chosen["requestObject"]
                spec = (ro.get("spec") or {})
                containers = spec.get("containers") or []
                evidence = {
                    "containers": [
                        {
                            "name": c.get("name"),
                            "image": c.get("image"),
                            "securityContext": c.get("securityContext"),
                        }
                        for c in containers
                        if isinstance(c, dict)
                    ]
                }

        if evidence:
            base["evidence"] = evidence

        out.append(base)

    # Сортировка по времени (лексикографически по ISO обычно ок)
    out.sort(key=lambda x: (x.get("timestamp") or ""))
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="audit.log", help="Путь до audit.log (json-lines)")
    parser.add_argument("--output", default="audit-extract.json", help="Куда сохранить выжимку (JSON array)")
    args = parser.parse_args()

    events = read_audit_events(args.input)
    extract = build_extract(events)

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(extract, f, ensure_ascii=False, indent=2)

    print(f"OK: найдено подозрительных запросов: {len(extract)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
