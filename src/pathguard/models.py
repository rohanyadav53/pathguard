"""Typed domain model for PathGuard.

Every entity that ends up in the attack graph is a pydantic model. The graph
builder stores ``model_dump()`` of each node as networkx node attributes, so the
analyzer, policy engine and reporters all work from the same validated shapes.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field


class NodeType(StrEnum):
    ENTRY_POINT = "entry_point"
    WORKLOAD = "workload"
    PACKAGE = "package"
    VULNERABILITY = "vulnerability"
    IDENTITY = "identity"
    SENSITIVE_ASSET = "sensitive_asset"


class EdgeType(StrEnum):
    EXPOSES = "EXPOSES"
    USES_PACKAGE = "USES_PACKAGE"
    HAS_VULN = "HAS_VULN"
    ASSUMES_IDENTITY = "ASSUMES_IDENTITY"
    CAN_ACCESS = "CAN_ACCESS"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @classmethod
    def from_score(cls, score: float) -> Severity:
        """Bands for the 0-100 composite risk score."""
        if score >= 80:
            return cls.CRITICAL
        if score >= 60:
            return cls.HIGH
        if score >= 40:
            return cls.MEDIUM
        return cls.LOW

    @property
    def rank(self) -> int:
        return {"critical": 3, "high": 2, "medium": 1, "low": 0}[self.value]


class SourceRef(BaseModel):
    """Where an entity was declared, used for SARIF locations."""

    model_config = ConfigDict(frozen=True)

    file: str
    line: int = 1


class _Node(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    source: SourceRef | None = None


class EntryPoint(_Node):
    node_type: Literal[NodeType.ENTRY_POINT] = NodeType.ENTRY_POINT
    kind: str  # k8s-ingress, k8s-loadbalancer, k8s-nodeport, aws-security-group, ...
    public: bool = True
    exposure: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    detail: str = ""


class Workload(_Node):
    node_type: Literal[NodeType.WORKLOAD] = NodeType.WORKLOAD
    kind: str  # Deployment, Pod, aws_instance, aws_lambda_function, ...
    platform: Literal["kubernetes", "aws"]
    namespace: str | None = None
    images: tuple[str, ...] = ()
    labels: dict[str, str] = Field(default_factory=dict)
    service_account: str | None = None
    automount_token: bool | None = None
    privileged: bool = False
    host_pid: bool = False
    host_network: bool = False
    host_path_mounts: tuple[str, ...] = ()
    misconfigurations: tuple[str, ...] = ()


class Package(_Node):
    node_type: Literal[NodeType.PACKAGE] = NodeType.PACKAGE
    version: str = ""
    purl: str | None = None


class Vulnerability(_Node):
    node_type: Literal[NodeType.VULNERABILITY] = NodeType.VULNERABILITY
    cvss: Annotated[float, Field(ge=0.0, le=10.0)] = 0.0
    severity: str = "unknown"
    known_exploited: bool = False
    description: str = ""


class Identity(_Node):
    node_type: Literal[NodeType.IDENTITY] = NodeType.IDENTITY
    kind: str  # k8s-serviceaccount, aws-iam-role
    namespace: str | None = None
    automount_token: bool | None = None
    linked_role_arn: str | None = None


class SensitiveAsset(_Node):
    node_type: Literal[NodeType.SENSITIVE_ASSET] = NodeType.SENSITIVE_ASSET
    kind: str  # cluster-admin, k8s-secrets, k8s-secret, node-host, aws-s3-bucket, aws-admin
    criticality: Annotated[float, Field(ge=0.0, le=1.0)]
    detail: str = ""


Node = EntryPoint | Workload | Package | Vulnerability | Identity | SensitiveAsset


class Edge(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: str
    target: str
    edge_type: EdgeType
    likelihood: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    reason: str = ""


class ParseResult(BaseModel):
    """Output of a single parser: nodes, edges and non-fatal warnings."""

    nodes: list[Node] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def extend(self, other: ParseResult) -> None:
        self.nodes.extend(other.nodes)
        self.edges.extend(other.edges)
        self.warnings.extend(other.warnings)


class Foothold(BaseModel):
    """Why the first workload on a path is considered exploitable."""

    workload: str | None
    max_cvss: float = 0.0
    cves: list[str] = Field(default_factory=list)
    known_exploited: bool = False
    misconfigurations: list[str] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    exploitability: float
    exposure: float
    criticality: float
    likelihood: float
    hop_factor: float


class PathStep(BaseModel):
    node: str
    node_type: NodeType
    name: str
    via: EdgeType | None = None
    reason: str = ""


class AttackPath(BaseModel):
    id: str
    entry: str
    target: str
    target_kind: str
    target_criticality: float
    entry_public: bool
    hops: int
    steps: list[PathStep]
    foothold: Foothold
    score: float
    severity: Severity
    breakdown: ScoreBreakdown
    source: SourceRef | None = None


class PolicyViolation(BaseModel):
    rule: str
    message: str
    level: Literal["deny", "warn"]
    path_id: str | None = None


class PolicyDecision(BaseModel):
    allow: bool
    evaluated: bool = True
    deny: list[PolicyViolation] = Field(default_factory=list)
    warn: list[PolicyViolation] = Field(default_factory=list)
    engine: str = "opa"


class GraphStats(BaseModel):
    nodes: int
    edges: int
    by_type: dict[str, int]
    entry_points: int
    sensitive_assets: int
    truncated: bool = False


class ScanReport(BaseModel):
    tool: str = "pathguard"
    version: str
    target: str
    inputs: list[str]
    graph: GraphStats
    paths: list[AttackPath]
    min_score: float = 40.0
    reportable_count: int = 0
    policy: PolicyDecision | None = None
    warnings: list[str] = Field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def reportable_paths(self) -> list[AttackPath]:
        """Paths at or above ``min_score``; lower-scored paths stay in ``paths`` as context."""
        return [p for p in self.paths if p.score >= self.min_score]
