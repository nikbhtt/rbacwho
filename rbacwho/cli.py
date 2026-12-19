"""rbacwho: audit exported Kubernetes RBAC (Roles, ClusterRoles and their bindings).

  rbacwho audit PATH... [-o out] [--fail-on high] [--include-system]
  rbacwho who-can VERB RESOURCE [-n NAMESPACE] PATH...
"""
from __future__ import annotations

import argparse
from pathlib import Path

from . import checks, report
from .model import load, who_can

MATRIX = [("get", "secrets", ""), ("create", "pods/exec", ""), ("create", "rolebindings", "rbac.authorization.k8s.io"),
          ("delete", "namespaces", ""), ("create", "pods", ""), ("impersonate", "users", "")]


def matrix(cluster, namespaces):
    rows = []
    for verb, res, grp in MATRIX:
        for ns in [None] + namespaces:
            subs = [s.text() for s, _, _ in who_can(cluster, verb, res, ns, grp)]
            rows.append((f"{verb} {res} ({ns or 'cluster-wide'})", subs))
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rbacwho", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="find risky grants")
    a.add_argument("paths", nargs="+", help="YAML/JSON files or folders (kubectl get ... -o yaml exports)")
    a.add_argument("-o", "--out", help="write report.md, findings.csv and findings.json here")
    a.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="high",
                   help="exit 1 if any finding at this severity or worse (default high)")
    a.add_argument("--include-system", action="store_true", help="also check built-in system: bindings")
    w = sub.add_parser("who-can", help="list subjects allowed to do something")
    w.add_argument("verb")
    w.add_argument("resource", help="e.g. secrets, pods/exec, deployments")
    w.add_argument("paths", nargs="+")
    w.add_argument("-n", "--namespace", help="namespace (default: cluster-wide grants only)")
    w.add_argument("-g", "--group", default="", help="API group, e.g. apps (default core)")
    args = ap.parse_args(argv)

    cluster = load(args.paths)
    if args.cmd == "who-can":
        rows = who_can(cluster, args.verb, args.resource, args.namespace, args.group)
        where = args.namespace or "cluster-wide"
        print(f"{len(rows)} subject(s) can {args.verb} {args.resource} ({where}):")
        for s, b, r in rows:
            print(f"  {s.text():<40} via {b} -> {r}")
        return 0

    findings = checks.run(cluster, include_system=args.include_system)
    print(report.text(findings, cluster))
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        nss = sorted({b.namespace for b in cluster.bindings if b.namespace})
        (out / "report.md").write_text(report.markdown(findings, cluster, matrix(cluster, nss)), encoding="utf-8")
        (out / "findings.csv").write_text(report.to_csv(findings), encoding="utf-8")
        (out / "findings.json").write_text(report.to_json(findings, cluster), encoding="utf-8")
    if args.fail_on == "never":
        return 0
    limit = checks.SEVERITY_ORDER[args.fail_on]
    return 1 if any(checks.SEVERITY_ORDER[f.severity] <= limit for f in findings) else 0
