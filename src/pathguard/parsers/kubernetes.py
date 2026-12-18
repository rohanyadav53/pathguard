"""Kubernetes manifest parser.

Turns Deployments / StatefulSets / DaemonSets / Jobs / CronJobs / Pods,
Services, Ingresses, ServiceAccounts, (Cluster)Roles, (Cluster)RoleBindings
and Secrets into graph nodes and edges:

* ``Ingress`` / ``LoadBalancer`` / ``NodePort`` Service  -EXPOSES->  Workload
* Workload  -ASSUMES_IDENTITY->  ServiceAccount      (only if a token is mounted)
* ServiceAccount  -CAN_ACCESS->  Secrets / cluster-admin   (resolved from RBAC)
* Workload  -CAN_ACCESS->  node-host   (privileged, hostPID, sensitive hostPath)

Only ``yaml.safe_load`` is used. Documents are split manually so each object
keeps the line it starts on, which feeds SARIF locations.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from pathguard.fsutil import display_path, read_text_bounded
from pathguard.models import (
    Edge,
    EdgeType,
    EntryPoint,
    Identity,
    ParseResult,
    SensitiveAsset,
    SourceRef,
    Workload,
)

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
SECRET_READ_VERBS = {"get", "list", "watch", "*"}
ESCALATION_VERBS = {"escalate", "bind", "impersonate"}
SENSITIVE_HOST_PATHS = (
    "/",
    "/etc",
    "/root",
    "/var/run/docker.sock",
    "/var/run/containerd",
    "/run/containerd",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/proc",
    "/sys",
    "/dev",
)
INTERNAL_LB_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-internal": {"true", "0.0.0.0/0"},
    "service.beta.kubernetes.io/aws-load-balancer-scheme": {"internal"},
    "service.beta.kubernetes.io/azure-load-balancer-internal": {"true"},
    "networking.gke.io/load-balancer-type": {"internal"},
    "cloud.google.com/load-balancer-type": {"internal"},
}
DOC_SEPARATOR = re.compile(r"^---\s*(#.*)?$")

CRITICALITY = {
    "cluster-admin": 1.0,
    "node-host": 0.95,
    "k8s-secrets-cluster": 0.95,
    "k8s-secrets-namespace": 0.9,
    "k8s-secret": 0.85,
}


@dataclass
class _Rule:
    api_groups: set[str]
    resources: set[str]
    verbs: set[str]
    resource_names: set[str]


@dataclass
class _Role:
    name: str
    namespace: str | None  # None => ClusterRole
    rules: list[_Rule] = field(default_factory=list)


@dataclass
class _Doc:
    obj: dict[str, Any]
    source: SourceRef


def _split_documents(text: str) -> list[tuple[int, str]]:
    """Split a multi-document YAML stream, remembering each document's first line."""
    chunks: list[tuple[int, str]] = []
    start = 1
    buf: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if DOC_SEPARATOR.match(line):
            if any(s.strip() and not s.lstrip().startswith("#") for s in buf):
                chunks.append((start, "\n".join(buf)))
            buf = []
            start = lineno + 1
            continue
        buf.append(line)
    if any(s.strip() and not s.lstrip().startswith("#") for s in buf):
        chunks.append((start, "\n".join(buf)))
    return chunks


def _first_content_line(start: int, chunk: str) -> int:
    for offset, line in enumerate(chunk.splitlines()):
        if line.strip() and not line.lstrip().startswith("#"):
            return start + offset
    return start


def load_documents(path: Path, root: Path) -> tuple[list[_Doc], list[str]]:
    text = read_text_bounded(path)
    rel = display_path(path, root)
    docs: list[_Doc] = []
    warnings: list[str] = []
    for start, chunk in _split_documents(text):
        try:
            obj = yaml.safe_load(chunk)
        except yaml.YAMLError as exc:
            warnings.append(f"{rel}:{start}: invalid YAML ({exc.__class__.__name__}); skipped")
            continue
        if not isinstance(obj, dict):
            continue
        line = _first_content_line(start, chunk)
        items = obj.get("items") if obj.get("kind") == "List" else [obj]
        for item in items or []:
            if isinstance(item, dict) and item.get("kind") and item.get("apiVersion"):
                docs.append(_Doc(item, SourceRef(file=rel, line=line)))
    return docs, warnings


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _meta(obj: dict[str, Any]) -> tuple[str, str]:
    meta = _d(obj.get("metadata"))
    return str(meta.get("name") or "unnamed"), str(meta.get("namespace") or "default")


def _pod_template(obj: dict[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Return (pod spec, pod labels) for any workload kind."""
    kind = obj.get("kind")
    spec = _d(obj.get("spec"))
    if kind == "Pod":
        return spec, {str(k): str(v) for k, v in _d(_d(obj.get("metadata")).get("labels")).items()}
    if kind == "CronJob":
        spec = _d(_d(spec.get("jobTemplate")).get("spec"))
    template = _d(spec.get("template"))
    labels = {str(k): str(v) for k, v in _d(_d(template.get("metadata")).get("labels")).items()}
    return _d(template.get("spec")), labels


def workload_id(namespace: str, kind: str, name: str) -> str:
    return f"workload:k8s:{namespace}/{kind.lower()}/{name}"


def sa_id(namespace: str, name: str) -> str:
    return f"identity:k8s-sa:{namespace}/{name}"


def _host_path_is_sensitive(path: str) -> bool:
    norm = path.rstrip("/") or "/"
    return any(norm == p or (p != "/" and norm.startswith(p + "/")) for p in SENSITIVE_HOST_PATHS)


def _parse_workload(doc: _Doc) -> Workload:
    obj = doc.obj
    name, ns = _meta(obj)
    kind = str(obj["kind"])
    pod, labels = _pod_template(obj)
    containers = [c for c in _l(pod.get("containers")) + _l(pod.get("initContainers")) if c]
    images = tuple(str(_d(c).get("image", "")) for c in containers if _d(c).get("image"))
    privileged = False
    misconfig: list[str] = []
    for c in containers:
        sc = _d(_d(c).get("securityContext"))
        if sc.get("privileged") is True:
            privileged = True
        caps = {str(x).upper() for x in _l(_d(sc.get("capabilities")).get("add"))}
        if caps & {"SYS_ADMIN", "ALL"}:
            privileged = True
            misconfig.append(f"capability {sorted(caps & {'SYS_ADMIN', 'ALL'})[0]} added")
        if sc.get("allowPrivilegeEscalation") is True:
            misconfig.append("allowPrivilegeEscalation: true")
        if sc.get("runAsUser") == 0:
            misconfig.append("runs as UID 0")
    if privileged:
        misconfig.append("privileged container")
    host_paths = tuple(
        str(_d(v.get("hostPath")).get("path", ""))
        for v in (_d(x) for x in _l(pod.get("volumes")))
        if v.get("hostPath")
    )
    host_pid = pod.get("hostPID") is True
    host_network = pod.get("hostNetwork") is True
    if host_pid:
        misconfig.append("hostPID: true")
    if host_network:
        misconfig.append("hostNetwork: true")
    misconfig.extend(f"hostPath mount {p}" for p in host_paths)
    automount = pod.get("automountServiceAccountToken")
    return Workload(
        id=workload_id(ns, kind, name),
        name=name,
        kind=kind,
        platform="kubernetes",
        namespace=ns,
        images=images,
        labels=labels,
        service_account=str(
            pod.get("serviceAccountName") or pod.get("serviceAccount") or "default"
        ),
        automount_token=automount if isinstance(automount, bool) else None,
        privileged=privileged,
        host_pid=host_pid,
        host_network=host_network,
        host_path_mounts=host_paths,
        misconfigurations=tuple(misconfig),
        source=doc.source,
    )


def _parse_rules(obj: dict[str, Any]) -> list[_Rule]:
    rules = []
    for raw_rule in _l(obj.get("rules")):
        r = _d(raw_rule)
        rules.append(
            _Rule(
                api_groups={str(x) for x in _l(r.get("apiGroups"))} or {""},
                resources={str(x) for x in _l(r.get("resources"))},
                verbs={str(x).lower() for x in _l(r.get("verbs"))},
                resource_names={str(x) for x in _l(r.get("resourceNames"))},
            )
        )
    return rules


class _Assets:
    """Creates sensitive-asset nodes on demand so only reachable ones exist."""

    def __init__(self) -> None:
        self.nodes: dict[str, SensitiveAsset] = {}

    def get(self, asset_id: str, name: str, kind: str, crit_key: str, detail: str) -> str:
        if asset_id not in self.nodes:
            self.nodes[asset_id] = SensitiveAsset(
                id=asset_id, name=name, kind=kind, criticality=CRITICALITY[crit_key], detail=detail
            )
        return asset_id

    def cluster_admin(self) -> str:
        return self.get(
            "asset:cluster-admin",
            "cluster-admin",
            "cluster-admin",
            "cluster-admin",
            "Full control of the Kubernetes API",
        )

    def node_host(self) -> str:
        return self.get(
            "asset:node-host",
            "node host (container escape)",
            "node-host",
            "node-host",
            "Root on the worker node: kubelet credentials and every pod's secrets",
        )

    def secrets(self, namespace: str | None, secret: str | None = None) -> str:
        if secret is not None and namespace is not None:
            return self.get(
                f"asset:k8s-secret:{namespace}/{secret}",
                f"Secret {namespace}/{secret}",
                "k8s-secret",
                "k8s-secret",
                "Single Kubernetes Secret",
            )
        if namespace is None:
            return self.get(
                "asset:k8s-secrets:*",
                "all Secrets (cluster-wide)",
                "k8s-secrets",
                "k8s-secrets-cluster",
                "Read access to Secrets in every namespace",
            )
        return self.get(
            f"asset:k8s-secrets:{namespace}",
            f"all Secrets in {namespace}",
            "k8s-secrets",
            "k8s-secrets-namespace",
            f"Read access to every Secret in namespace {namespace}",
        )


def _grants(role: _Role, scope_ns: str | None, assets: _Assets) -> list[tuple[str, float, str]]:
    """Resolve a role's rules to (asset id, likelihood, reason) when bound in ``scope_ns``.

    ``scope_ns`` is None for a ClusterRoleBinding (cluster-wide).
    """
    out: list[tuple[str, float, str]] = []
    for rule in role.rules:
        core = bool(rule.api_groups & {"", "*"})
        all_groups = "*" in rule.api_groups
        all_res = "*" in rule.resources
        all_verbs = "*" in rule.verbs
        if all_groups and all_res and all_verbs and scope_ns is None:
            out.append((assets.cluster_admin(), 1.0, f"RBAC wildcard */*/* via {role.name}"))
            continue
        if rule.verbs & ESCALATION_VERBS and (
            all_res or rule.resources & {"clusterroles", "roles", "users", "serviceaccounts"}
        ):
            verbs = ",".join(sorted(rule.verbs & ESCALATION_VERBS))
            target = assets.cluster_admin() if scope_ns is None else assets.secrets(scope_ns)
            out.append((target, 0.8, f"RBAC privilege escalation ({verbs}) via {role.name}"))
        if core and (all_res or "secrets" in rule.resources):
            read_verbs = rule.verbs & SECRET_READ_VERBS
            if not read_verbs:
                continue
            wildcard = all_res or all_verbs
            if wildcard:
                likelihood = 1.0
            elif read_verbs & {"get", "list"}:
                likelihood = 0.95
            else:
                likelihood = 0.85
            verbs_txt = ",".join(sorted(read_verbs))
            why = f"RBAC {'wildcard ' if wildcard else ''}secrets [{verbs_txt}] via {role.name}"
            if rule.resource_names and scope_ns is not None:
                for secret in sorted(rule.resource_names):
                    out.append((assets.secrets(scope_ns, secret), likelihood, why))
            else:
                out.append((assets.secrets(scope_ns), likelihood, why))
    return out


def parse_kubernetes(paths: list[Path], root: Path) -> ParseResult:
    result = ParseResult()
    docs: list[_Doc] = []
    for path in paths:
        loaded, warnings = load_documents(path, root)
        docs.extend(loaded)
        result.warnings.extend(warnings)

    workloads: list[Workload] = []
    services: list[_Doc] = []
    ingresses: list[_Doc] = []
    roles: dict[tuple[str | None, str], _Role] = {}
    bindings: list[_Doc] = []
    service_accounts: dict[tuple[str, str], Identity] = {}
    secrets: list[tuple[str, str]] = []

    for doc in docs:
        kind = doc.obj.get("kind")
        name, ns = _meta(doc.obj)
        if kind in WORKLOAD_KINDS:
            workloads.append(_parse_workload(doc))
        elif kind == "Service":
            services.append(doc)
        elif kind == "Ingress":
            ingresses.append(doc)
        elif kind in ("Role", "ClusterRole"):
            scope = ns if kind == "Role" else None
            roles[(scope, name)] = _Role(name=name, namespace=scope, rules=_parse_rules(doc.obj))
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            bindings.append(doc)
        elif kind == "ServiceAccount":
            annotations = _d(_d(doc.obj.get("metadata")).get("annotations"))
            automount = doc.obj.get("automountServiceAccountToken")
            service_accounts[(ns, name)] = Identity(
                id=sa_id(ns, name),
                name=f"{ns}/{name}",
                kind="k8s-serviceaccount",
                namespace=ns,
                automount_token=automount if isinstance(automount, bool) else None,
                linked_role_arn=annotations.get("eks.amazonaws.com/role-arn"),
                source=doc.source,
            )
        elif kind == "Secret":
            secrets.append((ns, name))

    assets = _Assets()
    result.nodes.extend(workloads)

    # Workloads -> ServiceAccounts (implicit "default" SAs are created on demand).
    for wl in workloads:
        ns = wl.namespace or "default"
        sa_name = wl.service_account or "default"
        sa = service_accounts.get((ns, sa_name))
        if sa is None:
            sa = Identity(
                id=sa_id(ns, sa_name),
                name=f"{ns}/{sa_name}",
                kind="k8s-serviceaccount",
                namespace=ns,
            )
            service_accounts[(ns, sa_name)] = sa
        # Pod-level setting wins over the ServiceAccount; Kubernetes default is True.
        mounted = wl.automount_token if wl.automount_token is not None else sa.automount_token
        if mounted is not False:
            result.edges.append(
                Edge(
                    source=wl.id,
                    target=sa.id,
                    edge_type=EdgeType.ASSUMES_IDENTITY,
                    likelihood=1.0,
                    reason="service account token automounted",
                )
            )
        escape_reasons: list[tuple[float, str]] = []
        if wl.privileged:
            escape_reasons.append((0.9, "privileged container"))
        sensitive = [p for p in wl.host_path_mounts if _host_path_is_sensitive(p)]
        if sensitive:
            escape_reasons.append((0.85, f"hostPath mount {sensitive[0]}"))
        if wl.host_pid:
            escape_reasons.append((0.8, "hostPID namespace sharing"))
        if escape_reasons:
            likelihood, why = max(escape_reasons)
            result.edges.append(
                Edge(
                    source=wl.id,
                    target=assets.node_host(),
                    edge_type=EdgeType.CAN_ACCESS,
                    likelihood=likelihood,
                    reason=f"container escape: {why}",
                )
            )

    # RBAC: bindings -> grants.
    for doc in bindings:
        name, ns = _meta(doc.obj)
        cluster_binding = doc.obj.get("kind") == "ClusterRoleBinding"
        ref = _d(doc.obj.get("roleRef"))
        ref_kind, ref_name = str(ref.get("kind", "")), str(ref.get("name", ""))
        scope_ns: str | None = None if cluster_binding else ns
        if ref_kind == "ClusterRole" and ref_name == "cluster-admin":
            grants = (
                [(assets.cluster_admin(), 1.0, f"bound to cluster-admin via {name}")]
                if cluster_binding
                else [(assets.secrets(ns), 1.0, f"cluster-admin bound in namespace via {name}")]
            )
        else:
            role = roles.get((None, ref_name) if ref_kind == "ClusterRole" else (ns, ref_name))
            if role is None:
                result.warnings.append(
                    f"{doc.source.file}:{doc.source.line}: {name} references unknown "
                    f"{ref_kind} {ref_name}; skipped"
                )
                continue
            grants = _grants(role, scope_ns, assets)
        for raw_subject in _l(doc.obj.get("subjects")):
            subject = _d(raw_subject)
            if subject.get("kind") != "ServiceAccount":
                continue
            s_ns = str(subject.get("namespace") or ns)
            s_name = str(subject.get("name") or "default")
            sa = service_accounts.get((s_ns, s_name))
            if sa is None:
                sa = Identity(
                    id=sa_id(s_ns, s_name),
                    name=f"{s_ns}/{s_name}",
                    kind="k8s-serviceaccount",
                    namespace=s_ns,
                )
                service_accounts[(s_ns, s_name)] = sa
            for asset_id, likelihood, why in grants:
                result.edges.append(
                    Edge(
                        source=sa.id,
                        target=asset_id,
                        edge_type=EdgeType.CAN_ACCESS,
                        likelihood=likelihood,
                        reason=why,
                    )
                )

    result.nodes.extend(service_accounts.values())

    # Exposure: Services and Ingresses -> workloads (selector match in namespace).
    def select(ns: str, selector: dict[str, Any]) -> list[Workload]:
        if not selector:
            return []
        return [
            w
            for w in workloads
            if w.namespace == ns
            and all(w.labels.get(str(k)) == str(v) for k, v in selector.items())
        ]

    svc_targets: dict[tuple[str, str], list[Workload]] = {}
    for doc in services:
        name, ns = _meta(doc.obj)
        spec = _d(doc.obj.get("spec"))
        targets = select(ns, _d(spec.get("selector")))
        svc_targets[(ns, name)] = targets
        svc_type = str(spec.get("type") or "ClusterIP")
        if svc_type not in ("LoadBalancer", "NodePort"):
            continue
        annotations = _d(_d(doc.obj.get("metadata")).get("annotations"))
        internal = any(
            str(annotations.get(key, "")).lower() in values
            for key, values in INTERNAL_LB_ANNOTATIONS.items()
        )
        ranges = [str(x) for x in _l(spec.get("loadBalancerSourceRanges"))]
        restricted = bool(ranges) and not any(r in ("0.0.0.0/0", "::/0") for r in ranges)
        public = not internal and not restricted
        entry = EntryPoint(
            id=f"entry:k8s-{svc_type.lower()}:{ns}/{name}",
            name=f"Service {ns}/{name} ({svc_type})",
            kind=f"k8s-{svc_type.lower()}",
            public=public,
            exposure=1.0 if svc_type == "LoadBalancer" else 0.8,
            detail="internal load balancer" if internal else ", ".join(ranges),
            source=doc.source,
        )
        result.nodes.append(entry)
        for wl in targets:
            result.edges.append(
                Edge(
                    source=entry.id,
                    target=wl.id,
                    edge_type=EdgeType.EXPOSES,
                    reason=f"{svc_type} Service selects workload",
                )
            )

    for doc in ingresses:
        name, ns = _meta(doc.obj)
        spec = _d(doc.obj.get("spec"))
        backends: set[str] = set()
        default_backend = _d(spec.get("defaultBackend") or spec.get("backend"))
        for backend in [default_backend] + [
            _d(_d(p).get("backend"))
            for rule in _l(spec.get("rules"))
            for p in _l(_d(_d(rule).get("http")).get("paths"))
        ]:
            svc_name = _d(backend.get("service")).get("name") or backend.get("serviceName")
            if svc_name:
                backends.add(str(svc_name))
        hosts = sorted(str(_d(r).get("host")) for r in _l(spec.get("rules")) if _d(r).get("host"))
        entry = EntryPoint(
            id=f"entry:k8s-ingress:{ns}/{name}",
            name=f"Ingress {ns}/{name}",
            kind="k8s-ingress",
            public=True,
            exposure=1.0,
            detail=", ".join(hosts),
            source=doc.source,
        )
        result.nodes.append(entry)
        for svc in sorted(backends):
            backend_targets = svc_targets.get((ns, svc))
            if backend_targets is None:
                result.warnings.append(
                    f"{doc.source.file}:{doc.source.line}: Ingress {name} backend Service "
                    f"{svc} not found"
                )
                continue
            for wl in backend_targets:
                result.edges.append(
                    Edge(
                        source=entry.id,
                        target=wl.id,
                        edge_type=EdgeType.EXPOSES,
                        reason=f"Ingress routes to Service {svc}",
                    )
                )

    # Annotate secret-scope assets with the concrete Secrets they cover.
    for asset in list(assets.nodes.values()):
        if asset.kind == "k8s-secrets":
            scope = asset.id.split(":", 2)[2]
            covered = sorted(f"{n}/{s}" for n, s in secrets if scope in ("*", n))
            if covered:
                assets.nodes[asset.id] = asset.model_copy(
                    update={"detail": f"{asset.detail}; declared: {', '.join(covered)}"}
                )
    result.nodes.extend(assets.nodes.values())
    return result
