# rbacwho

Kubernetes access rights grow one binding at a time: a contractor gets `cluster-admin` "just for this
namespace", a CI runner can read every secret, `system:authenticated` is bound to a role that later gained
more rules, and nobody can answer "who can read the payments database password?" without an afternoon of
YAML.

rbacwho reads exported RBAC objects (Roles, ClusterRoles, RoleBindings, ClusterRoleBindings), resolves which
subject ends up with which rules (including aggregated ClusterRoles and ClusterRoles used inside a namespace),
flags risky grants with a fix for each, and answers who-can questions. It works offline on files you export,
so it needs no access to the cluster and changes nothing.

## What it flags

| Check | Severity | Example |
| --- | --- | --- |
| `cluster-admin` | critical (cluster-wide) / high (one namespace) | `sre-oncall` bound to cluster-admin |
| `public-subject` | critical | a binding to `system:authenticated`, `system:unauthenticated` or `system:anonymous` |
| `full-wildcard` | critical | `*` verbs on `*` resources in `*` API groups |
| `privilege-escalate` / `privilege-bind` / `privilege-impersonate` | critical | verbs that let a subject give itself more access |
| `secret-read` | critical (cluster-wide) / high (namespace) | get/list/watch on all secrets |
| `wildcard-resources` | high (core or all groups) / medium | `get,list,watch` on `*` |
| `rbac-write` | high | create/update on rolebindings or clusterrolebindings |
| `pod-exec` | high | create on `pods/exec` |
| `nodes-proxy` | high | `nodes/proxy`, which reaches the kubelet API |
| `wildcard-verbs` | medium | `*` verbs on a named resource |
| `sa-create-workloads` | medium | a service account that can create pods, deployments, jobs... |
| `default-service-account` | medium | a role bound to `default`, so every pod in that namespace gets it |
| `dangling-binding` | medium | a binding to a role that does not exist (a role created later with that name inherits the subjects) |
| `secret-read-named`, `unused-role`, `empty-binding` | low | housekeeping |

Built-in `system:` bindings are skipped unless you pass `--include-system`. The score is 100 minus a cost
per finding (critical 15, high 8, medium 3, low 1), floored at 0.

## Quick start

```bash
pip install -e ".[dev]"
# from your cluster (read-only commands):
#   kubectl get clusterroles,clusterrolebindings -o yaml > rbac/cluster.yaml
#   kubectl get roles,rolebindings -A -o yaml > rbac/namespaces.yaml
rbacwho audit examples/cluster -o out          # made-up export with planted problems
rbacwho who-can get secrets -n payments examples/cluster
```

Real output on the example export (shortened):

```
12 roles, 11 bindings, 11 grants. Findings: 8 critical, 6 high, 4 medium, 2 low. Score 0/100
  CRITICAL cluster-admin           Group sre-oncall                           bound to cluster-admin (cluster-wide)
  CRITICAL full-wildcard           ServiceAccount staging/default             all verbs on all resources in all API groups
  CRITICAL privilege-escalate      Group platform-team                        can escalate (bind,escalate on clusterroles (rbac.authorization.k8s.io))
  CRITICAL public-subject          Group system:authenticated                 grants access to system:authenticated
  CRITICAL secret-read             ServiceAccount ci/gitlab-runner            can read all secrets (every namespace)
  HIGH     cluster-admin           User contractor-ravi@shopfront.example     bound to cluster-admin (payments)
  HIGH     nodes-proxy             ServiceAccount monitoring/node-exporter    can use nodes/proxy (kubelet API, can run commands in pods)
  HIGH     pod-exec                Group support-l2                           can exec into pods
  MEDIUM   dangling-binding        ServiceAccount analytics/reports           refers to missing ClusterRole reporting-reader
  LOW      unused-role             ClusterRole old-batch-runner               role is not bound to anyone

6 subject(s) can get secrets (payments):
  Group platform-team                      via ClusterRoleBinding platform-ops -> platform-ops
  Group sre-oncall                         via ClusterRoleBinding cluster-admin-sre -> cluster-admin
  Group system:nodes                       via ClusterRoleBinding system:node -> system:node
  ServiceAccount ci/gitlab-runner          via ClusterRoleBinding ci-deployer -> ci-deployer
  User contractor-ravi@shopfront.example   via RoleBinding payments/dev-admin -> cluster-admin
  User priya@shopfront.example             via ClusterRoleBinding cluster-admin-sre -> cluster-admin
```

`-o out` writes `report.md` (findings plus a who-can-do-what table for secrets, pods/exec, rolebindings,
namespaces, pods and impersonation, cluster-wide and per namespace), `findings.csv` and `findings.json`.

## In CI

`rbacwho audit` exits 1 when there is a finding at `--fail-on` severity or worse (default `high`), so it can
gate a GitOps repo of RBAC manifests. Use `--fail-on never` for report-only runs.

## How it resolves access

* Files can be single objects, multi-document YAML, `kind: List` exports or JSON. Other kinds are skipped.
* A RoleBinding to a ClusterRole grants that ClusterRole's rules only inside the binding's namespace.
* ServiceAccount subjects without a namespace take the binding's namespace, as Kubernetes does.
* Aggregated ClusterRoles get the rules of every ClusterRole whose labels match their selectors.
* Rules with `resourceNames` are reported separately and do not count as access to every object in who-can.
* Subresources are matched exactly (`pods/exec` is not `pods`), and `*` matches everything.

Limits: it reads RBAC only. Admission policies, webhook authorizers and cloud IAM mappings are not modelled,
so treat results as what RBAC allows, not what a request will finally be allowed to do.

## Tests

```bash
pytest -q   # 10 tests
```

## License

MIT
