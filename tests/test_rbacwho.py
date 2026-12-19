import json
from pathlib import Path

import pytest

from rbacwho import checks, report
from rbacwho.cli import main
from rbacwho.model import Cluster, Rule, add, load, who_can, _aggregate

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "cluster"


def cr(name, rules, labels=None, agg=None):
    o = {"kind": "ClusterRole", "metadata": {"name": name, "labels": labels or {}}, "rules": rules}
    if agg:
        o["aggregationRule"] = {"clusterRoleSelectors": [{"matchLabels": agg}]}
    return o


def role(name, ns, rules):
    return {"kind": "Role", "metadata": {"name": name, "namespace": ns}, "rules": rules}


def crb(name, role_name, subjects):
    return {"kind": "ClusterRoleBinding", "metadata": {"name": name},
            "roleRef": {"kind": "ClusterRole", "name": role_name}, "subjects": subjects}


def rb(name, ns, kind, role_name, subjects):
    return {"kind": "RoleBinding", "metadata": {"name": name, "namespace": ns},
            "roleRef": {"kind": kind, "name": role_name}, "subjects": subjects}


def cluster(*objs):
    c = Cluster()
    for o in objs:
        add(c, o)
    _aggregate(c)
    return c


def found(c, **kw):
    return {(f.check, f.severity, f.subject) for f in checks.run(c, **kw)}


def test_rule_matching_handles_wildcards_groups_and_subresources():
    r = Rule.from_dict({"apiGroups": [""], "resources": ["pods", "pods/log"], "verbs": ["get"]})
    assert r.allows("get", "pods") and r.allows("get", "pods/log")
    assert not r.allows("get", "pods/exec") and not r.allows("list", "pods")
    assert not r.allows("get", "deployments", "apps")
    star = Rule.from_dict({"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]})
    assert star.allows("create", "pods/exec") and star.allows("delete", "clusterroles", "rbac.authorization.k8s.io")


def test_cluster_admin_scope_and_public_group():
    c = cluster(cr("cluster-admin", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]),
                crb("ops", "cluster-admin", [{"kind": "Group", "name": "ops"}]),
                rb("dev", "team-a", "ClusterRole", "cluster-admin", [{"kind": "User", "name": "dev@x"}]),
                cr("reader", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]),
                crb("all", "reader", [{"kind": "Group", "name": "system:unauthenticated"}]))
    f = found(c)
    assert ("cluster-admin", "critical", "Group ops") in f
    assert ("cluster-admin", "high", "User dev@x") in f        # namespaced use of cluster-admin
    assert ("public-subject", "critical", "Group system:unauthenticated") in f
    assert not any(ch == "full-wildcard" for ch, _, _ in f)    # cluster-admin reported once, not again per rule


def test_secret_read_named_vs_all_and_scope():
    c = cluster(role("app", "pay", [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["db"], "verbs": ["get"]}]),
                rb("app", "pay", "Role", "app", [{"kind": "ServiceAccount", "name": "api"}]),
                role("lister", "pay", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]),
                rb("lister", "pay", "Role", "lister", [{"kind": "User", "name": "u"}]),
                cr("all-secrets", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]),
                crb("as", "all-secrets", [{"kind": "User", "name": "v"}]))
    f = found(c)
    assert ("secret-read-named", "low", "ServiceAccount pay/api") in f   # SA namespace defaults to the binding's
    assert ("secret-read", "high", "User u") in f
    assert ("secret-read", "critical", "User v") in f


def test_privilege_escalation_verbs_and_rbac_write():
    c = cluster(cr("esc", [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["escalate"]},
                           {"apiGroups": [""], "resources": ["users"], "verbs": ["impersonate"]},
                           {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["rolebindings"], "verbs": ["create"]}]),
                crb("esc", "esc", [{"kind": "User", "name": "a"}]))
    checks_found = {ch for ch, _, _ in found(c)}
    assert {"privilege-escalate", "privilege-impersonate", "rbac-write"} <= checks_found
    assert "privilege-bind" not in checks_found


def test_aggregated_clusterrole_gets_rules_from_labelled_roles():
    c = cluster(cr("view", [], agg={"agg/view": "true"}),
                cr("part", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}], labels={"agg/view": "true"}),
                crb("v", "view", [{"kind": "Group", "name": "devs"}]))
    assert [s.text() for s, _, _ in who_can(c, "get", "secrets")] == ["Group devs"]


def test_dangling_empty_unused_and_default_sa():
    c = cluster(rb("ghost", "ns1", "Role", "missing", [{"kind": "User", "name": "x"}]),
                crb("empty", "view", []),
                cr("orphan", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]),
                role("r", "ns2", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]),
                rb("d", "ns2", "Role", "r", [{"kind": "ServiceAccount", "name": "default"}]))
    names = {ch for ch, _, _ in found(c)}
    assert {"dangling-binding", "empty-binding", "unused-role", "default-service-account"} <= names


def test_who_can_respects_namespace_and_resource_names():
    c = cluster(role("r", "a", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]),
                rb("r", "a", "Role", "r", [{"kind": "User", "name": "in-a"}]),
                role("n", "a", [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["one"], "verbs": ["get"]}]),
                rb("n", "a", "Role", "n", [{"kind": "User", "name": "named-only"}]))
    assert [s.name for s, _, _ in who_can(c, "get", "secrets", "a")] == ["in-a"]
    assert who_can(c, "get", "secrets", "b") == []
    assert who_can(c, "get", "secrets") == []   # no cluster-wide grant


def test_system_bindings_skipped_unless_asked():
    c = cluster(cr("system:node", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]),
                crb("system:node", "system:node", [{"kind": "Group", "name": "system:nodes"}]))
    assert found(c) == set()
    assert ("secret-read", "critical", "Group system:nodes") in found(c, include_system=True)


def test_example_cluster_end_to_end(tmp_path):
    c = load([EXAMPLE])
    assert len(c.roles) == 12 and len(c.bindings) == 11 and c.skipped == 1   # the ConfigMap is ignored
    fs = checks.run(c)
    counts = report.counts(fs)
    assert counts == {"critical": 8, "high": 6, "medium": 4, "low": 2}
    assert checks.score(fs) == 0
    code = main(["audit", str(EXAMPLE), "-o", str(tmp_path)])
    assert code == 1
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["counts"] == counts
    md = (tmp_path / "report.md").read_text()
    assert "## Who can do what" in md and "get secrets (payments)" in md
    assert (tmp_path / "findings.csv").read_text().splitlines()[0].startswith("check,severity,subject")


def test_fail_on_threshold(tmp_path):
    f = tmp_path / "ok.yaml"
    f.write_text("kind: ClusterRole\nmetadata: {name: r}\nrules: [{apiGroups: [''], resources: [secrets], resourceNames: [a], verbs: [get]}]\n"
                 "---\nkind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: {kind: ClusterRole, name: r}\n"
                 "subjects: [{kind: User, name: u}]\n")
    assert main(["audit", str(f)]) == 0                    # only a low finding
    assert main(["audit", str(f), "--fail-on", "low"]) == 1
    assert main(["who-can", "get", "secrets", str(f)]) == 0
