"""Terraform parser for AWS attack-path primitives (``.tf`` and ``.tf.json``).

Extracted relationships:

* ``aws_security_group`` ingress from 0.0.0.0/0 or ::/0  -EXPOSES->  ``aws_instance``
* ``aws_lambda_function_url`` with ``authorization_type = "NONE"``  -EXPOSES->  Lambda
* public ``aws_s3_bucket`` (ACL or bucket policy) with no public access block -EXPOSES-> bucket
* ``aws_instance`` (instance profile) / Lambda (execution role) -ASSUMES_IDENTITY-> IAM role
* IAM role  -CAN_ACCESS->  S3 bucket / AWS account admin, resolved from inline
  policies, ``aws_iam_policy`` attachments, ``aws_iam_policy_document`` data
  sources and well-known AWS managed policies (explicit Deny is honoured).

Policy documents may be heredoc JSON, ``jsonencode({...})`` literals or data
source references. References like ``${aws_s3_bucket.data.arn}`` are resolved
against resources declared in the same scan.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import hcl2
from hcl2.utils import SerializationOptions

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
from pathguard.parsers.hcl_literal import HclLiteralError, unwrap_jsonencode

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
SENSITIVE_TAG_KEYS = {"classification", "data_classification", "data-classification", "sensitivity"}
SENSITIVE_TAG_VALUES = {"confidential", "restricted", "sensitive", "pii", "secret", "high"}
S3_READ_ACTIONS = ("s3:getobject", "s3:listbucket")
S3_WRITE_ACTIONS = ("s3:putobject", "s3:deleteobject")
REF = re.compile(r"\$\{\s*((?:data\.)?[A-Za-z0-9_]+\.[A-Za-z0-9_-]+)\.([A-Za-z0-9_]+)\s*\}")
SINGLE_REF = re.compile(
    r"^\$\{\s*((?:data\.)?[A-Za-z0-9_]+)\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_]+\s*\}$"
)

MANAGED_POLICIES: dict[str, list[dict[str, Any]]] = {
    "AdministratorAccess": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    "PowerUserAccess": [
        {
            "Effect": "Allow",
            "NotAction": ["iam:*", "organizations:*", "account:*"],
            "Resource": "*",
        }
    ],
    "AmazonS3FullAccess": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}],
    "AmazonS3ReadOnlyAccess": [
        {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"}
    ],
    "IAMFullAccess": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
}

_HCL_OPTIONS = SerializationOptions(
    with_comments=False,
    with_meta=True,
    explicit_blocks=False,
    preserve_heredocs=False,
    strip_string_quotes=True,
)


@dataclass
class TfResource:
    type: str
    name: str
    attrs: dict[str, Any]
    source: SourceRef

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _strip_meta(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _strip_meta(v) for k, v in value.items() if not k.startswith("__")}
    if isinstance(value, list):
        return [_strip_meta(v) for v in value]
    return value


def _iter_blocks(section: Any) -> list[tuple[str, str, dict[str, Any]]]:
    """Normalise ``resource``/``data`` sections from hcl2 (list) or tf.json (dict) form."""
    out: list[tuple[str, str, dict[str, Any]]] = []
    for group in _as_list(section):
        for rtype, named in _d(group).items():
            for named_group in _as_list(named):
                for rname, attrs in _d(named_group).items():
                    for body in _as_list(attrs):
                        if isinstance(body, dict):
                            out.append((str(rtype), str(rname), body))
    return out


def _find_line(text: str, kind: str, rtype: str, rname: str) -> int:
    pattern = re.compile(rf'^\s*{kind}\s+"{re.escape(rtype)}"\s+"{re.escape(rname)}"', re.M)
    m = pattern.search(text)
    if m:
        return text.count("\n", 0, m.start()) + 1
    m = re.search(rf'"{re.escape(rname)}"\s*:', text)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def load_terraform(
    paths: list[Path], root: Path
) -> tuple[list[TfResource], list[TfResource], list[str]]:
    resources: list[TfResource] = []
    data: list[TfResource] = []
    warnings: list[str] = []
    for path in paths:
        rel = display_path(path, root)
        text = read_text_bounded(path)
        try:
            if path.name.endswith(".tf.json"):
                doc = json.loads(text)
            else:
                doc = hcl2.loads(text, serialization_options=_HCL_OPTIONS)
        except Exception as exc:  # noqa: BLE001 - hcl2/lark raise many unrelated types
            warnings.append(f"{rel}: could not parse Terraform ({exc.__class__.__name__}); skipped")
            continue
        for kind, bucket in (("resource", resources), ("data", data)):
            for rtype, rname, body in _iter_blocks(_d(doc).get(kind)):
                line = body.get("__start_line__")
                if not isinstance(line, int):
                    line = _find_line(text, kind, rtype, rname)
                bucket.append(
                    TfResource(rtype, rname, _strip_meta(body), SourceRef(file=rel, line=line))
                )
    return resources, data, warnings


class _Model:
    """Index of parsed resources plus a reference resolver."""

    def __init__(self, resources: list[TfResource], data: list[TfResource]) -> None:
        self.by_addr: dict[str, TfResource] = {r.address: r for r in resources}
        self.by_addr.update({f"data.{d.address}": d for d in data})
        self.of_type: dict[str, list[TfResource]] = {}
        for r in resources:
            self.of_type.setdefault(r.type, []).append(r)
        self.warnings: list[str] = []

    def all(self, rtype: str) -> list[TfResource]:
        return self.of_type.get(rtype, [])

    def bucket_name(self, r: TfResource) -> str:
        return str(r.attrs.get("bucket") or r.attrs.get("bucket_prefix") or r.name)

    def role_name(self, r: TfResource) -> str:
        return str(r.attrs.get("name") or r.attrs.get("name_prefix") or r.name)

    def ref_target(self, value: Any, rtype: str | None = None) -> TfResource | None:
        """Resolve ``${type.name.attr}`` to the resource it points at."""
        if not isinstance(value, str):
            return None
        m = SINGLE_REF.match(value.strip())
        if not m:
            return None
        res = self.by_addr.get(f"{m.group(1)}.{m.group(2)}")
        if res is not None and (rtype is None or res.type == rtype):
            return res
        return None

    def interpolate(self, value: str) -> str:
        """Substitute known ARNs / names into a string (used for policy Resources)."""

        def sub(m: re.Match[str]) -> str:
            res = self.by_addr.get(m.group(1))
            attr = m.group(2)
            if res is None:
                return m.group(0)
            if res.type == "aws_s3_bucket":
                name = self.bucket_name(res)
                return f"arn:aws:s3:::{name}" if attr == "arn" else name
            if res.type == "aws_iam_role":
                name = self.role_name(res)
                return f"arn:aws:iam::*:role/{name}" if attr == "arn" else name
            return m.group(0)

        return REF.sub(sub, value)

    def find_role(self, value: Any) -> TfResource | None:
        res = self.ref_target(value, "aws_iam_role")
        if res is not None:
            return res
        if not isinstance(value, str):
            return None
        name = value.rsplit("/", 1)[-1] if value.startswith("arn:") else value
        return next((r for r in self.all("aws_iam_role") if self.role_name(r) == name), None)

    def find_bucket(self, value: Any) -> TfResource | None:
        res = self.ref_target(value, "aws_s3_bucket")
        if res is not None:
            return res
        return next((b for b in self.all("aws_s3_bucket") if self.bucket_name(b) == value), None)

    def policy_document(self, value: Any, where: str) -> list[dict[str, Any]]:
        """Turn any supported policy representation into a list of statements."""
        doc: Any = value
        if isinstance(value, str):
            ref = self.ref_target(value)
            if ref is not None and ref.type == "aws_iam_policy_document":
                return self._data_document(ref)
            if ref is not None and ref.type == "aws_iam_policy":
                return self.policy_document(ref.attrs.get("policy"), where)
            stripped = value.strip()
            try:
                if stripped.startswith("${jsonencode("):
                    doc = unwrap_jsonencode(stripped)
                elif stripped.startswith("{"):
                    doc = json.loads(stripped)
                else:
                    self.warnings.append(f"{where}: unresolved policy expression; ignored")
                    return []
            except (HclLiteralError, json.JSONDecodeError) as exc:
                self.warnings.append(f"{where}: unparsable policy ({exc}); ignored")
                return []
        statements = _d(doc).get("Statement")
        return [s for s in _as_list(statements) if isinstance(s, dict)]

    def _data_document(self, ref: TfResource) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for raw_st in _as_list(ref.attrs.get("statement")):
            st = _d(raw_st)
            converted: dict[str, Any] = {"Effect": str(st.get("effect", "Allow")).capitalize()}
            if "actions" in st:
                converted["Action"] = _as_list(st["actions"])
            if "not_actions" in st:
                converted["NotAction"] = _as_list(st["not_actions"])
            converted["Resource"] = _as_list(st.get("resources", ["*"]))
            if st.get("condition"):
                converted["Condition"] = st["condition"]
            out.append(converted)
        return out


def _action_matches(stmt: dict[str, Any], action: str) -> bool:
    action = action.lower()
    if "Action" in stmt:
        return any(fnmatch.fnmatchcase(action, str(a).lower()) for a in _as_list(stmt["Action"]))
    if "NotAction" in stmt:
        return not any(
            fnmatch.fnmatchcase(action, str(a).lower()) for a in _as_list(stmt["NotAction"])
        )
    return False


def _resource_matches(stmt: dict[str, Any], arn: str, model: _Model) -> bool:
    if "NotResource" in stmt:
        return True  # conservative: NotResource grants nearly everything
    for pattern in _as_list(stmt.get("Resource", [])):
        pat = model.interpolate(str(pattern))
        if fnmatch.fnmatchcase(arn, pat) or fnmatch.fnmatchcase(arn + "/*", pat):
            return True
    return False


def _is_sensitive_bucket(bucket: TfResource) -> bool:
    tags = {str(k).lower(): str(v).lower() for k, v in _d(bucket.attrs.get("tags")).items()}
    return any(tags.get(k) in SENSITIVE_TAG_VALUES for k in SENSITIVE_TAG_KEYS)


def _role_statements(model: _Model, role: TfResource) -> list[dict[str, Any]]:
    where = f"{role.source.file}:{role.source.line}"
    statements: list[dict[str, Any]] = []
    for inline in _as_list(role.attrs.get("inline_policy")):
        statements += model.policy_document(_d(inline).get("policy"), where)
    for arn in _as_list(role.attrs.get("managed_policy_arns")):
        statements += _managed(model, arn, where)
    for rp in model.all("aws_iam_role_policy"):
        if model.find_role(rp.attrs.get("role")) is role:
            statements += model.policy_document(
                rp.attrs.get("policy"), f"{rp.source.file}:{rp.source.line}"
            )
    for att in model.all("aws_iam_role_policy_attachment"):
        if model.find_role(att.attrs.get("role")) is role:
            statements += _managed(model, att.attrs.get("policy_arn"), where)
    for att in model.all("aws_iam_policy_attachment"):
        if any(model.find_role(r) is role for r in _as_list(att.attrs.get("roles"))):
            statements += _managed(model, att.attrs.get("policy_arn"), where)
    return statements


def _managed(model: _Model, arn: Any, where: str) -> list[dict[str, Any]]:
    policy = model.ref_target(arn, "aws_iam_policy")
    if policy is not None:
        return model.policy_document(policy.attrs.get("policy"), where)
    if isinstance(arn, str) and arn.startswith("arn:aws:iam::aws:policy/"):
        name = arn.rsplit("/", 1)[-1]
        if name in MANAGED_POLICIES:
            return MANAGED_POLICIES[name]
        model.warnings.append(f"{where}: AWS managed policy {name} not modelled; ignored")
    return []


def _role_grants(
    model: _Model, statements: list[dict[str, Any]], buckets: dict[str, TfResource]
) -> list[tuple[str, float, str]]:
    """Return (asset key, likelihood, reason); asset key is 'admin' or a bucket name."""
    allows = [s for s in statements if str(s.get("Effect", "Allow")) == "Allow"]
    denies = [s for s in statements if str(s.get("Effect")) == "Deny" and not s.get("Condition")]
    grants: list[tuple[str, float, str]] = []

    def denied(action: str, arn: str) -> bool:
        return any(_action_matches(d, action) and _resource_matches(d, arn, model) for d in denies)

    for stmt in allows:
        cond = 0.7 if stmt.get("Condition") else 1.0
        resources = {str(r) for r in _as_list(stmt.get("Resource"))}
        actions = {str(a) for a in _as_list(stmt.get("Action"))}
        # Admin = a literal "*" action on "*". NotAction grants (e.g. PowerUserAccess,
        # which excludes iam:*) are never treated as full admin.
        if actions & {"*", "*:*"} and "*" in resources:
            grants.append(("admin", 1.0 * cond, "IAM policy allows *:* on *"))
        elif (
            _action_matches(stmt, "iam:PutRolePolicy")
            and ("*" in resources or any(":role/*" in r for r in resources))
            and not denied("iam:PutRolePolicy", "arn:aws:iam::*:role/x")
        ):
            grants.append(("admin", 0.9 * cond, "IAM write access allows self-escalation"))
        for name, bucket in buckets.items():
            arn = f"arn:aws:s3:::{name}"
            read = [a for a in S3_READ_ACTIONS if _action_matches(stmt, a) and not denied(a, arn)]
            write = [a for a in S3_WRITE_ACTIONS if _action_matches(stmt, a) and not denied(a, arn)]
            if not (read or write) or not _resource_matches(stmt, arn, model):
                continue
            wildcard = _action_matches(stmt, "s3:zzzunlisted")  # only true for s3:* / *
            if wildcard:
                likelihood, why = 1.0, "s3:* (wildcard)"
            elif read:
                likelihood, why = 0.95, ", ".join(read)
            else:
                likelihood, why = 0.85, ", ".join(write)
            grants.append((name, likelihood * cond, f"IAM allows {why} on {bucket.address}"))
    return grants


def _bucket_public(model: _Model, bucket: TfResource) -> str | None:
    """Return a reason string if the bucket is publicly readable."""
    blocked = False
    for pab in model.all("aws_s3_bucket_public_access_block"):
        if model.find_bucket(pab.attrs.get("bucket")) is bucket and (
            pab.attrs.get("block_public_acls") is True
            or pab.attrs.get("ignore_public_acls") is True
        ):
            blocked = True
    reason: str | None = None
    acl = str(bucket.attrs.get("acl", ""))
    if acl in PUBLIC_ACLS:
        reason = f"bucket ACL {acl}"
    for acl_res in model.all("aws_s3_bucket_acl"):
        if model.find_bucket(acl_res.attrs.get("bucket")) is bucket:
            acl = str(acl_res.attrs.get("acl", ""))
            if acl in PUBLIC_ACLS:
                reason = f"aws_s3_bucket_acl {acl}"
    if reason and blocked:
        reason = None
    for pol in model.all("aws_s3_bucket_policy"):
        if model.find_bucket(pol.attrs.get("bucket")) is not bucket:
            continue
        restricted = any(
            model.find_bucket(p.attrs.get("bucket")) is bucket
            and p.attrs.get("restrict_public_buckets") is True
            for p in model.all("aws_s3_bucket_public_access_block")
        )
        for st in model.policy_document(pol.attrs.get("policy"), pol.address):
            principal = st.get("Principal")
            public = principal == "*" or _d(principal).get("AWS") in ("*", ["*"])
            if (
                public
                and st.get("Effect", "Allow") == "Allow"
                and _action_matches(st, "s3:GetObject")
                and not restricted
            ):
                reason = "bucket policy grants Principal *"
    return reason


def _sg_public_ports(model: _Model, sg: TfResource) -> list[str]:
    ports: list[str] = []

    def describe(rule: dict[str, Any]) -> str:
        lo, hi = rule.get("from_port"), rule.get("to_port")
        return str(lo) if lo == hi else f"{lo}-{hi}"

    for raw_rule in _as_list(sg.attrs.get("ingress")):
        rule = _d(raw_rule)
        cidrs = {str(c) for c in _as_list(rule.get("cidr_blocks"))}
        cidrs |= {str(c) for c in _as_list(rule.get("ipv6_cidr_blocks"))}
        if cidrs & PUBLIC_CIDRS:
            ports.append(describe(rule))
    for res in model.all("aws_security_group_rule"):
        if res.attrs.get("type") != "ingress":
            continue
        if model.ref_target(res.attrs.get("security_group_id"), "aws_security_group") is not sg:
            continue
        cidrs = {str(c) for c in _as_list(res.attrs.get("cidr_blocks"))}
        cidrs |= {str(c) for c in _as_list(res.attrs.get("ipv6_cidr_blocks"))}
        if cidrs & PUBLIC_CIDRS:
            ports.append(describe(res.attrs))
    for res in model.all("aws_vpc_security_group_ingress_rule"):
        if model.ref_target(res.attrs.get("security_group_id"), "aws_security_group") is not sg:
            continue
        if {str(res.attrs.get("cidr_ipv4")), str(res.attrs.get("cidr_ipv6"))} & PUBLIC_CIDRS:
            ports.append(describe(res.attrs))
    return ports


def role_id(name: str) -> str:
    return f"identity:aws-role:{name}"


def parse_terraform(paths: list[Path], root: Path) -> ParseResult:
    resources, data, warnings = load_terraform(paths, root)
    model = _Model(resources, data)
    result = ParseResult(warnings=warnings)

    buckets = {model.bucket_name(b): b for b in model.all("aws_s3_bucket")}
    bucket_assets: dict[str, SensitiveAsset] = {}

    def bucket_asset(name: str) -> str:
        if name not in bucket_assets:
            b = buckets[name]
            sensitive = _is_sensitive_bucket(b)
            bucket_assets[name] = SensitiveAsset(
                id=f"asset:aws-s3:{name}",
                name=f"S3 bucket {name}",
                kind="aws-s3-bucket",
                criticality=0.9 if sensitive else 0.7,
                detail="tagged sensitive" if sensitive else "",
                source=b.source,
            )
        return bucket_assets[name].id

    admin_needed = False

    # Roles and their grants.
    roles: dict[str, Identity] = {}
    for role in model.all("aws_iam_role"):
        name = model.role_name(role)
        ident = Identity(id=role_id(name), name=name, kind="aws-iam-role", source=role.source)
        roles[role.address] = ident
        result.nodes.append(ident)
        for key, likelihood, why in _role_grants(model, _role_statements(model, role), buckets):
            if key == "admin":
                admin_needed = True
                target = "asset:aws-admin"
            else:
                target = bucket_asset(key)
            result.edges.append(
                Edge(
                    source=ident.id,
                    target=target,
                    edge_type=EdgeType.CAN_ACCESS,
                    likelihood=round(likelihood, 3),
                    reason=why,
                )
            )

    # Instance profiles -> role.
    profile_role: dict[str, TfResource] = {}
    for prof in model.all("aws_iam_instance_profile"):
        prof_role = model.find_role(prof.attrs.get("role"))
        if prof_role is not None:
            profile_role[prof.address] = prof_role
            profile_role[str(prof.attrs.get("name") or prof.name)] = prof_role

    sg_public = {sg.address: _sg_public_ports(model, sg) for sg in model.all("aws_security_group")}
    sg_entries: dict[str, EntryPoint] = {}

    for inst in model.all("aws_instance"):
        tags = {str(k): str(v) for k, v in _d(inst.attrs.get("tags")).items()}
        wl = Workload(
            id=f"workload:aws-ec2:{inst.name}",
            name=tags.get("Name", inst.name),
            kind="aws_instance",
            platform="aws",
            labels={"tf_name": inst.name, **tags},
            source=inst.source,
        )
        result.nodes.append(wl)
        prof_ref = inst.attrs.get("iam_instance_profile")
        prof_res = model.ref_target(prof_ref, "aws_iam_instance_profile")
        inst_role = profile_role.get(prof_res.address if prof_res else str(prof_ref or ""))
        if inst_role is not None:
            result.edges.append(
                Edge(
                    source=wl.id,
                    target=roles[inst_role.address].id,
                    edge_type=EdgeType.ASSUMES_IDENTITY,
                    reason="instance profile credentials via IMDS",
                )
            )
        public_ip = inst.attrs.get("associate_public_ip_address")
        sg_refs = _as_list(inst.attrs.get("vpc_security_group_ids")) + _as_list(
            inst.attrs.get("security_groups")
        )
        for ref in sg_refs:
            sg = model.ref_target(ref, "aws_security_group")
            if sg is None or not sg_public.get(sg.address):
                continue
            if public_ip is False:
                result.warnings.append(
                    f"{inst.source.file}:{inst.source.line}: {inst.address} uses world-open "
                    f"{sg.address} but has no public IP; not treated as internet-exposed"
                )
                continue
            if sg.address not in sg_entries:
                sg_entries[sg.address] = EntryPoint(
                    id=f"entry:aws-sg:{sg.name}",
                    name=f"Security group {sg.name}",
                    kind="aws-security-group",
                    exposure=1.0,
                    detail="ingress from 0.0.0.0/0 on ports " + ", ".join(sg_public[sg.address]),
                    source=sg.source,
                )
            result.edges.append(
                Edge(
                    source=sg_entries[sg.address].id,
                    target=wl.id,
                    edge_type=EdgeType.EXPOSES,
                    reason=sg_entries[sg.address].detail,
                )
            )
    result.nodes.extend(sg_entries.values())

    lambdas: dict[str, Workload] = {}
    for fn in model.all("aws_lambda_function"):
        wl = Workload(
            id=f"workload:aws-lambda:{fn.name}",
            name=str(fn.attrs.get("function_name") or fn.name),
            kind="aws_lambda_function",
            platform="aws",
            labels={"tf_name": fn.name},
            source=fn.source,
        )
        lambdas[fn.address] = wl
        result.nodes.append(wl)
        fn_role = model.find_role(fn.attrs.get("role"))
        if fn_role is not None:
            result.edges.append(
                Edge(
                    source=wl.id,
                    target=roles[fn_role.address].id,
                    edge_type=EdgeType.ASSUMES_IDENTITY,
                    reason="Lambda execution role",
                )
            )
    for url in model.all("aws_lambda_function_url"):
        url_fn = model.ref_target(url.attrs.get("function_name"), "aws_lambda_function")
        if url_fn is None or str(url.attrs.get("authorization_type", "")).upper() != "NONE":
            continue
        entry = EntryPoint(
            id=f"entry:aws-lambda-url:{url.name}",
            name=f"Lambda function URL {url.name}",
            kind="aws-lambda-url",
            exposure=1.0,
            detail="authorization_type = NONE",
            source=url.source,
        )
        result.nodes.append(entry)
        result.edges.append(
            Edge(
                source=entry.id,
                target=lambdas[url_fn.address].id,
                edge_type=EdgeType.EXPOSES,
                reason="unauthenticated function URL",
            )
        )

    for name, bucket in buckets.items():
        reason = _bucket_public(model, bucket)
        if reason is None:
            continue
        entry = EntryPoint(
            id=f"entry:aws-s3-public:{name}",
            name=f"Public S3 bucket {name}",
            kind="aws-s3-public",
            exposure=1.0,
            detail=reason,
            source=bucket.source,
        )
        result.nodes.append(entry)
        result.edges.append(
            Edge(
                source=entry.id,
                target=bucket_asset(name),
                edge_type=EdgeType.EXPOSES,
                reason=reason,
            )
        )

    if admin_needed:
        result.nodes.append(
            SensitiveAsset(
                id="asset:aws-admin",
                name="AWS account administrator",
                kind="aws-admin",
                criticality=1.0,
                detail="Unrestricted IAM permissions in the AWS account",
            )
        )
    result.nodes.extend(bucket_assets.values())
    result.warnings.extend(model.warnings)
    return result
