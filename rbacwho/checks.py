"""Risk checks over the resolved grants."""
from __future__ import annotations

from dataclasses import dataclass

from .model import Cluster, Grant, Rule, grants

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
PUBLIC_GROUPS = {"system:anonymous", "system:unauthenticated", "system:authenticated"}


@dataclass
class Finding:
    check: str
    severity: str
    subject: str
    binding: str
    role: str
    scope: str
    detail: str
    fix: str

    def row(self) -> dict:
        return self.__dict__.copy()


def is_system(g: Grant) -> bool:
    """Built-in bindings shipped by Kubernetes itself (system: prefix)."""
    return g.binding.name.startswith("system:") or g.role.name.startswith("system:")


def _rule_findings(g: Grant, r: Rule) -> list[tuple[str, str, str, str]]:
    out = []
    write = {"create", "update", "patch", "delete", "*"}
    if "*" in r.verbs and "*" in r.resources and "*" in r.api_groups:
        out.append(("full-wildcard", "critical", "all verbs on all resources in all API groups",
                    "Replace with the specific resources and verbs this subject needs."))
    else:
        if "*" in r.verbs:
            out.append(("wildcard-verbs", "medium", f"verbs '*' on {','.join(r.resources)}",
                        "List the verbs explicitly; '*' also grants future verbs and escalate/bind."))
        if "*" in r.resources:
            broad = "*" in r.api_groups or "" in r.api_groups
            groups = "all API groups" if "*" in r.api_groups else "API groups " + ",".join(g or "core" for g in r.api_groups)
            out.append(("wildcard-resources", "high" if broad else "medium",
                        f"{','.join(r.verbs)} on all resources in {groups}",
                        "List the resources explicitly; '*' also covers resources added later"
                        + (", including secrets and RBAC objects." if broad else ".")))
    reads = {"get", "list", "watch", "*"}
    if (set(r.verbs) & reads) and (r.allows("get", "secrets") or r.allows("list", "secrets")):
        if r.resource_names:
            out.append(("secret-read-named", "low", f"can read secrets {','.join(r.resource_names)}",
                        "Fine if these are the subject's own secrets; check they are."))
        else:
            sev = "critical" if g.scope == "cluster-wide" else "high"
            out.append(("secret-read", sev, f"can read all secrets ({'every namespace' if g.scope == 'cluster-wide' else g.scope})",
                        "Restrict with resourceNames, or mount only the secrets the workload needs."))
    for verb, targets in (("escalate", {"roles", "clusterroles"}), ("bind", {"roles", "clusterroles"}),
                          ("impersonate", {"users", "groups", "serviceaccounts"})):
        explicit = verb in r.verbs and set(r.resources) & (targets | {"*"})
        via_star = "*" in r.verbs and set(r.resources) & targets
        if explicit or via_star:
            out.append((f"privilege-{verb}", "critical", f"can {verb} ({r.text()})",
                        f"Remove '{verb}'; it lets the subject give itself more access."))
    if set(r.verbs) & write and (r.allows("create", "rolebindings", "rbac.authorization.k8s.io")
                                  or r.allows("create", "clusterrolebindings", "rbac.authorization.k8s.io")):
        if "*" not in r.resources:
            out.append(("rbac-write", "high", f"can change role bindings ({r.text()})",
                        "Only cluster admins and GitOps controllers should write RBAC objects."))
    if r.allows("create", "pods/exec") or r.allows("get", "pods/exec"):
        if "*" not in r.resources:
            out.append(("pod-exec", "high", "can exec into pods", "Remove pods/exec outside break-glass roles."))
    if g.subject.kind == "ServiceAccount" and "*" not in r.resources and any(
            r.allows("create", res, grp) for res, grp in (("pods", ""), ("deployments", "apps"),
                                                          ("daemonsets", "apps"), ("jobs", "batch"), ("cronjobs", "batch"))):
        out.append(("sa-create-workloads", "medium",
                    "service account can create workloads (and so mount any secret in scope)",
                    "Check this is a deploy controller; otherwise remove create on workloads."))
    if r.allows("get", "nodes/proxy") or r.allows("create", "nodes/proxy"):
        if "*" not in r.resources:
            out.append(("nodes-proxy", "high", "can use nodes/proxy (kubelet API, can run commands in pods)",
                        "Remove nodes/proxy; monitoring rarely needs more than nodes/metrics."))
    return out


def run(cluster: Cluster, include_system: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    seen = set()

    def add(g: Grant | None, check, sev, detail, fix, subject="", binding="", role="", scope=""):
        f = Finding(check, sev, g.subject.text() if g else subject, g.binding.ref() if g else binding,
                    (f"{g.role.kind} {g.role.name}") if g else role, g.scope if g else scope, detail, fix)
        key = (f.check, f.subject, f.binding, f.detail)
        if key not in seen:
            seen.add(key)
            findings.append(f)

    for g in grants(cluster):
        if is_system(g) and not include_system:
            continue
        s = g.subject
        if g.role.kind == "ClusterRole" and g.role.name == "cluster-admin":
            sev = "critical" if g.scope == "cluster-wide" else "high"
            add(g, "cluster-admin", sev, f"bound to cluster-admin ({g.scope})",
                "Use a narrower role; keep cluster-admin for a small break-glass group.")
        if s.kind == "Group" and s.name in PUBLIC_GROUPS:
            add(g, "public-subject", "critical", f"grants access to {s.name}",
                "Remove this subject; it covers anonymous or every authenticated user.")
        if s.kind == "ServiceAccount" and s.name == "default":
            add(g, "default-service-account", "medium",
                f"default service account in {s.namespace} has a role; every pod there gets it",
                "Create a dedicated service account for the workload and bind that instead.")
        if g.role.name == "cluster-admin":
            continue  # its rules would repeat the same finding
        for r in g.role.rules:
            for check, sev, detail, fix in _rule_findings(g, r):
                add(g, check, sev, detail, fix)

    for b in cluster.bindings:
        if cluster.role_for(b) is None and not (b.role_kind == "ClusterRole" and b.role_name in ("cluster-admin", "admin", "edit", "view")):
            add(None, "dangling-binding", "medium", f"refers to missing {b.role_kind} {b.role_name}",
                "Delete the binding or recreate the role; a later role with that name gets these subjects silently.",
                subject=", ".join(s.text() for s in b.subjects), binding=b.ref(), role=f"{b.role_kind} {b.role_name}",
                scope=b.namespace or "cluster-wide")
        if not b.subjects:
            add(None, "empty-binding", "low", "binding has no subjects", "Delete it.",
                binding=b.ref(), role=f"{b.role_kind} {b.role_name}", scope=b.namespace or "cluster-wide")

    used = {(b.role_kind, b.namespace if b.role_kind == "Role" else None, b.role_name) for b in cluster.bindings}
    for key, role in cluster.roles.items():
        if key not in used and not role.name.startswith("system:") and not role.aggregation_selectors \
                and role.name not in ("cluster-admin", "admin", "edit", "view") and not role.labels:
            add(None, "unused-role", "low", "role is not bound to anyone", "Delete it if nothing will bind it.",
                role=f"{role.kind} {role.name}", scope=role.namespace or "cluster-wide")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.check, f.subject))
    return findings


def score(findings: list[Finding]) -> int:
    """0-100, 100 = no findings. Each finding costs by severity, capped at 0."""
    cost = {"critical": 15, "high": 8, "medium": 3, "low": 1}
    return max(0, 100 - sum(cost[f.severity] for f in findings))
