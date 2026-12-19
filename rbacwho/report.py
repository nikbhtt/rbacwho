"""Markdown, CSV and JSON reports."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter

from .checks import Finding, score
from .model import Cluster, grants


def counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {k: c.get(k, 0) for k in ("critical", "high", "medium", "low")}


def text(findings: list[Finding], cluster: Cluster) -> str:
    c = counts(findings)
    lines = [f"{len(cluster.roles)} roles, {len(cluster.bindings)} bindings, {len(grants(cluster))} grants. "
             f"Findings: {c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low. "
             f"Score {score(findings)}/100"]
    for f in findings:
        who = f.subject or f.role
        lines.append(f"  {f.severity.upper():<9}{f.check:<24}{who:<42} {f.detail}")
    return "\n".join(lines)


def markdown(findings: list[Finding], cluster: Cluster, matrix: list[tuple[str, list[str]]] | None = None) -> str:
    c = counts(findings)
    out = ["# Kubernetes RBAC audit", "",
           f"{len(cluster.roles)} roles, {len(cluster.bindings)} bindings. Score **{score(findings)}/100**.", "",
           "| Severity | Count |", "| --- | --- |"]
    out += [f"| {k} | {v} |" for k, v in c.items()]
    out += ["", "## Findings", "", "| Severity | Check | Subject | Binding | Role | Scope | Detail | Fix |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for f in findings:
        out.append("| " + " | ".join(str(x).replace("|", "\\|") for x in
                                      (f.severity, f.check, f.subject, f.binding, f.role, f.scope, f.detail, f.fix)) + " |")
    if matrix:
        out += ["", "## Who can do what", "", "| Action | Subjects |", "| --- | --- |"]
        for action, subs in matrix:
            out.append(f"| {action} | {', '.join(subs) or 'nobody'} |")
    return "\n".join(out) + "\n"


def to_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(Finding.__dataclass_fields__))
    w.writeheader()
    for f in findings:
        w.writerow(f.row())
    return buf.getvalue()


def to_json(findings: list[Finding], cluster: Cluster) -> str:
    return json.dumps({"score": score(findings), "counts": counts(findings),
                       "roles": len(cluster.roles), "bindings": len(cluster.bindings),
                       "findings": [f.row() for f in findings]}, indent=2)
