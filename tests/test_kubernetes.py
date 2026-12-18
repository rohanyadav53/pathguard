from __future__ import annotations

from pathlib import Path
from typing import Any

from pathguard.models import EdgeType, EntryPoint, ParseResult, SensitiveAsset, Workload
from pathguard.parsers.kubernetes import parse_kubernetes


def parse(write: Any, tmp_path: Path, yaml_text: str) -> ParseResult:
    return parse_kubernetes([write("m.yaml", yaml_text)], tmp_path)


def edges(result: ParseResult, kind: EdgeType) -> set[tuple[str, str]]:
    return {(e.source, e.target) for e in result.edges if e.edge_type is kind}


def node(result: ParseResult, node_id: str) -> Any:
    return next(n for n in result.nodes if n.id == node_id)


POD = """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns, labels: {app: p}}
spec:
  hostPID: true
  hostNetwork: true
  containers:
    - name: c
      image: img:1
      securityContext:
        runAsUser: 0
        allowPrivilegeEscalation: true
        capabilities: {add: [SYS_ADMIN]}
  volumes:
    - name: root
      hostPath: {path: /}
    - name: logs
      hostPath: {path: /var/log/app}
"""


def test_workload_misconfigurations_and_escape_edge(write: Any, tmp_path: Path) -> None:
    result = parse(write, tmp_path, POD)
    wl = node(result, "workload:k8s:ns/pod/p")
    assert isinstance(wl, Workload)
    assert wl.privileged and wl.host_pid and wl.host_network
    assert wl.host_path_mounts == ("/", "/var/log/app")
    assert "capability SYS_ADMIN added" in wl.misconfigurations
    assert "runs as UID 0" in wl.misconfigurations
    escape = next(e for e in result.edges if e.target == "asset:node-host")
    assert escape.likelihood == 0.9
    assert wl.source is not None and wl.source.line == 2


def test_non_sensitive_host_path_is_not_escape(write: Any, tmp_path: Path) -> None:
    text = POD.replace("hostPID: true", "hostPID: false").replace("SYS_ADMIN", "NET_BIND_SERVICE")
    text = text.replace("path: /}", "path: /data}")
    result = parse(write, tmp_path, text)
    assert "asset:node-host" not in {n.id for n in result.nodes}


AUTOMOUNT_CASES = """
apiVersion: v1
kind: ServiceAccount
metadata: {name: no-mount, namespace: ns}
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: a, namespace: ns}
spec:
  template:
    metadata: {labels: {app: a}}
    spec:
      serviceAccountName: no-mount
      containers: [{name: c, image: a:1}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: b, namespace: ns}
spec:
  template:
    metadata: {labels: {app: b}}
    spec:
      serviceAccountName: no-mount
      automountServiceAccountToken: true
      containers: [{name: c, image: b:1}]
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: c, namespace: ns}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          containers: [{name: c, image: c:1}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: d, namespace: ns}
spec:
  template:
    spec:
      containers: [{name: c, image: d:1}]
"""


def test_token_automount_precedence(write: Any, tmp_path: Path) -> None:
    assumes = edges(parse(write, tmp_path, AUTOMOUNT_CASES), EdgeType.ASSUMES_IDENTITY)
    assert assumes == {
        ("workload:k8s:ns/deployment/b", "identity:k8s-sa:ns/no-mount"),
        ("workload:k8s:ns/statefulset/d", "identity:k8s-sa:ns/default"),
    }


RBAC = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: god}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: god}
roleRef: {kind: ClusterRole, name: god}
subjects: [{kind: ServiceAccount, name: a, namespace: ns}, {kind: User, name: bob}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: god-ns, namespace: ns}
roleRef: {kind: ClusterRole, name: god}
subjects: [{kind: ServiceAccount, name: b}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: one-secret, namespace: ns}
rules:
  - {apiGroups: [""], resources: [secrets], resourceNames: [tls], verbs: [watch]}
  - {apiGroups: [""], resources: [secrets], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: one-secret, namespace: ns}
roleRef: {kind: Role, name: one-secret}
subjects: [{kind: ServiceAccount, name: c}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: admin-in-ns, namespace: ns}
roleRef: {kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: d}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: imp, namespace: ns}
rules: [{apiGroups: [""], resources: [serviceaccounts], verbs: [impersonate]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: imp, namespace: ns}
roleRef: {kind: Role, name: imp}
subjects: [{kind: ServiceAccount, name: e}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: dangling, namespace: ns}
roleRef: {kind: Role, name: does-not-exist}
subjects: [{kind: ServiceAccount, name: f}]
---
apiVersion: v1
kind: Secret
metadata: {name: tls, namespace: ns}
"""


def test_rbac_resolution(write: Any, tmp_path: Path) -> None:
    result = parse(write, tmp_path, RBAC)
    access = {(e.source, e.target): e.likelihood for e in result.edges}
    assert access[("identity:k8s-sa:ns/a", "asset:cluster-admin")] == 1.0
    # A ClusterRole with */*/* bound by a namespaced RoleBinding is namespace-scoped.
    assert access[("identity:k8s-sa:ns/b", "asset:k8s-secrets:ns")] == 1.0
    assert access[("identity:k8s-sa:ns/c", "asset:k8s-secret:ns/tls")] == 0.85
    assert access[("identity:k8s-sa:ns/d", "asset:k8s-secrets:ns")] == 1.0
    assert access[("identity:k8s-sa:ns/e", "asset:k8s-secrets:ns")] == 0.8
    assert not any(src == "identity:k8s-sa:ns/f" for src, _ in access)
    assert any("does-not-exist" in w for w in result.warnings)
    ns_secrets = node(result, "asset:k8s-secrets:ns")
    assert isinstance(ns_secrets, SensitiveAsset)
    assert "declared: ns/tls" in ns_secrets.detail


EXPOSURE = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: ns}
spec:
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: c, image: web:1}]
---
apiVersion: v1
kind: Service
metadata: {name: np, namespace: ns}
spec: {type: NodePort, selector: {app: web}}
---
apiVersion: v1
kind: Service
metadata:
  name: internal
  namespace: ns
  annotations: {networking.gke.io/load-balancer-type: Internal}
spec: {type: LoadBalancer, selector: {app: web}}
---
apiVersion: v1
kind: Service
metadata: {name: restricted, namespace: ns}
spec: {type: LoadBalancer, selector: {app: web}, loadBalancerSourceRanges: [203.0.113.0/24]}
---
apiVersion: v1
kind: Service
metadata: {name: empty-selector, namespace: ns}
spec: {type: LoadBalancer}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: ns}
spec: {selector: {app: web}}
---
apiVersion: networking.k8s.io/v1beta1
kind: Ingress
metadata: {name: legacy, namespace: ns}
spec:
  backend: {serviceName: web, servicePort: 80}
  rules:
    - host: a.example
      http:
        paths: [{backend: {serviceName: missing, servicePort: 80}}]
"""


def test_exposure(write: Any, tmp_path: Path) -> None:
    result = parse(write, tmp_path, EXPOSURE)
    entries = {n.id: n for n in result.nodes if isinstance(n, EntryPoint)}
    assert entries["entry:k8s-nodeport:ns/np"].exposure == 0.8
    assert entries["entry:k8s-nodeport:ns/np"].public
    assert not entries["entry:k8s-loadbalancer:ns/internal"].public
    assert not entries["entry:k8s-loadbalancer:ns/restricted"].public
    assert entries["entry:k8s-ingress:ns/legacy"].detail == "a.example"
    exposes = edges(result, EdgeType.EXPOSES)
    assert ("entry:k8s-ingress:ns/legacy", "workload:k8s:ns/deployment/web") in exposes
    assert not any(src == "entry:k8s-loadbalancer:ns/empty-selector" for src, _ in exposes)
    assert any("missing not found" in w for w in result.warnings)


def test_documents_lists_and_invalid_yaml(write: Any, tmp_path: Path) -> None:
    text = """# header comment
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: ServiceAccount
    metadata: {name: listed, namespace: ns}
---
key: [unclosed
---
- just
- a list
---
kind: NoApiVersion
---
"""
    result = parse(write, tmp_path, text)
    assert [n.id for n in result.nodes] == ["identity:k8s-sa:ns/listed"]
    assert any("invalid YAML" in w for w in result.warnings)
