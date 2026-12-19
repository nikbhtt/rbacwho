"""Load RBAC objects from YAML/JSON exports and resolve who gets which rules."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

RBAC_KINDS = {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}


@dataclass(frozen=True)
class Rule:
    verbs: tuple[str, ...]
    resources: tuple[str, ...] = ()
    api_groups: tuple[str, ...] = ("",)
    resource_names: tuple[str, ...] = ()
    non_resource_urls: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        return cls(
            verbs=tuple(d.get("verbs") or ()),
            resources=tuple(d.get("resources") or ()),
            api_groups=tuple(d.get("apiGroups") if d.get("apiGroups") is not None else ("",)),
            resource_names=tuple(d.get("resourceNames") or ()),
            non_resource_urls=tuple(d.get("nonResourceURLs") or ()),
        )

    def allows(self, verb: str, resource: str, group: str = "") -> bool:
        if not ("*" in self.verbs or verb in self.verbs):
            return False
        if not ("*" in self.api_groups or group in self.api_groups):
            return False
        base = resource.split("/")[0]
        return ("*" in self.resources or resource in self.resources
                or (f"{base}/*" in self.resources and "/" in resource))

    def text(self) -> str:
        res = ",".join(self.resources) or ",".join(self.non_resource_urls)
        names = f" names={','.join(self.resource_names)}" if self.resource_names else ""
        groups = ",".join(g or "core" for g in self.api_groups)
        return f"{','.join(self.verbs)} on {res} ({groups}){names}"


@dataclass
class RoleDef:
    kind: str  # Role | ClusterRole
    name: str
    namespace: str | None
    rules: list[Rule]
    labels: dict[str, str] = field(default_factory=dict)
    aggregation_selectors: list[dict[str, str]] = field(default_factory=list)
    source: str = ""

    @property
    def key(self) -> tuple[str, str | None, str]:
        return (self.kind, self.namespace if self.kind == "Role" else None, self.name)


@dataclass(frozen=True)
class Subject:
    kind: str  # User | Group | ServiceAccount
    name: str
    namespace: str | None = None

    def text(self) -> str:
        if self.kind == "ServiceAccount":
            return f"ServiceAccount {self.namespace}/{self.name}"
        return f"{self.kind} {self.name}"


@dataclass
class Binding:
    kind: str  # RoleBinding | ClusterRoleBinding
    name: str
    namespace: str | None
    role_kind: str
    role_name: str
    subjects: list[Subject]
    source: str = ""

    def ref(self) -> str:
        return f"{self.kind} {self.namespace + '/' if self.namespace else ''}{self.name}"


@dataclass
class Cluster:
    roles: dict[tuple, RoleDef] = field(default_factory=dict)
    bindings: list[Binding] = field(default_factory=list)
    skipped: int = 0

    def role_for(self, b: Binding) -> RoleDef | None:
        ns = b.namespace if b.role_kind == "Role" else None
        return self.roles.get((b.role_kind, ns, b.role_name))


def _objects(data: Any) -> Iterable[dict]:
    if isinstance(data, dict):
        if data.get("kind", "").endswith("List") and isinstance(data.get("items"), list):
            for item in data["items"]:
                yield from _objects(item)
        else:
            yield data
    elif isinstance(data, list):
        for item in data:
            yield from _objects(item)


def _load_file(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return list(_objects(json.loads(text)))
    out: list[dict] = []
    for doc in yaml.safe_load_all(text):
        if doc:
            out.extend(_objects(doc))
    return out


def load(paths: Iterable[str | Path]) -> Cluster:
    cluster = Cluster()
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            files.extend(sorted(x for x in p.rglob("*") if x.suffix in (".yaml", ".yml", ".json")))
        else:
            files.append(p)
    for f in files:
        for obj in _load_file(f):
            add(cluster, obj, str(f))
    _aggregate(cluster)
    return cluster


def add(cluster: Cluster, obj: dict, source: str = "") -> None:
    kind = obj.get("kind")
    if kind not in RBAC_KINDS:
        cluster.skipped += 1
        return
    meta = obj.get("metadata") or {}
    name = meta.get("name", "")
    ns = meta.get("namespace") if kind in ("Role", "RoleBinding") else None
    if kind in ("Role", "RoleBinding") and not ns:
        ns = "default"
    if kind in ("Role", "ClusterRole"):
        agg = (obj.get("aggregationRule") or {}).get("clusterRoleSelectors") or []
        role = RoleDef(kind, name, ns, [Rule.from_dict(r) for r in obj.get("rules") or []],
                       dict(meta.get("labels") or {}),
                       [dict(s.get("matchLabels") or {}) for s in agg], source)
        cluster.roles[role.key] = role
    else:
        ref = obj.get("roleRef") or {}
        subjects = []
        for s in obj.get("subjects") or []:
            sns = s.get("namespace")
            if s.get("kind") == "ServiceAccount" and not sns:
                sns = ns or "default"
            subjects.append(Subject(s.get("kind", ""), s.get("name", ""), sns))
        cluster.bindings.append(Binding(kind, name, ns, ref.get("kind", ""), ref.get("name", ""), subjects, source))


def _aggregate(cluster: Cluster) -> None:
    """Fill aggregated ClusterRoles (like admin/edit/view) from roles whose labels match."""
    for role in cluster.roles.values():
        if not role.aggregation_selectors:
            continue
        for other in cluster.roles.values():
            if other is role or other.kind != "ClusterRole":
                continue
            if any(sel and all(other.labels.get(k) == v for k, v in sel.items())
                   for sel in role.aggregation_selectors):
                for r in other.rules:
                    if r not in role.rules:
                        role.rules.append(r)


@dataclass
class Grant:
    subject: Subject
    binding: Binding
    role: RoleDef
    scope: str  # "cluster-wide" or a namespace


def grants(cluster: Cluster) -> list[Grant]:
    out = []
    for b in cluster.bindings:
        role = cluster.role_for(b)
        if role is None:
            continue
        scope = "cluster-wide" if b.kind == "ClusterRoleBinding" else b.namespace
        for s in b.subjects:
            out.append(Grant(s, b, role, scope))
    return out


def who_can(cluster: Cluster, verb: str, resource: str, namespace: str | None = None,
            group: str = "") -> list[tuple[Subject, str, str]]:
    """Subjects allowed to do verb on resource in namespace (None = cluster-wide only)."""
    found = {}
    for g in grants(cluster):
        if namespace is None and g.scope != "cluster-wide":
            continue
        if namespace is not None and g.scope not in ("cluster-wide", namespace):
            continue
        for r in g.role.rules:
            if r.allows(verb, resource, group) and not r.resource_names:
                found.setdefault(g.subject, (g.binding.ref(), g.role.name))
                break
    return sorted(((s, b, r) for s, (b, r) in found.items()), key=lambda x: (x[0].kind, x[0].text()))
