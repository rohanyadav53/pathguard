# PathGuard

**CI/CD supply-chain and attack-path analyzer.** PathGuard reads a repository's
CycloneDX SBOMs, Kubernetes manifests and Terraform, joins them into one attack
graph, finds the paths an attacker could walk from the internet to your crown
jewels, scores each path from 0 to 100, and blocks the build with an Open Policy
Agent (Rego) gate. It runs as a CLI, a Docker image and a reusable GitHub
Action, and writes JSON, SARIF 2.1.0 (GitHub Code Scanning) and a self-contained
HTML report.

```text
$ pathguard scan examples/vulnerable-demo          (output trimmed)
 Score  Sev       Path                                                         Foothold CVEs
  95.0  critical  Ingress payments/api → api → payments/api
                  → all Secrets (cluster-wide)                                 CVE-2021-44228
  90.0  critical  Public S3 bucket acme-db-backups → S3 bucket acme-db-backups -
  80.2  critical  Ingress reporting/report-api → report-api → reporting/report-api
                  → report-api-irsa → S3 bucket acme-finance-exports           CVE-2020-14343
DENY PG002-public-cve-to-cluster-credentials: public workload with CVSS 10 (CVE-2021-44228) reaches k8s-secrets: …
Policy gate (opa 0.70.0): FAIL                                                 → exit code 1
```

---

## 1. Problem statement and threat model

Dependency scanners list CVEs; IaC scanners list misconfigurations. Neither
says which findings line up into an actual breach, so teams either drown in
alerts or ignore them. The question a release gate should answer is narrower:
**can someone on the internet chain what this repository declares into access
to something that matters?**

PathGuard models one concrete attacker:

1. **Entry.** The attacker reaches a publicly exposed workload: a Kubernetes
   `Ingress`, a `LoadBalancer`/`NodePort` Service, an EC2 instance behind a
   `0.0.0.0/0` security group, an unauthenticated Lambda function URL, or a
   public S3 bucket.
2. **Foothold.** The workload runs a vulnerable dependency (a CVE from the SBOM
   or the offline vulnerability map) that gives code execution.
3. **Pivot.** From inside the workload the attacker uses whatever identity it
   carries: an automounted Kubernetes ServiceAccount token, an IRSA-mapped IAM
   role, an EC2 instance profile, a Lambda execution role, or a container escape
   (privileged, `hostPID`, sensitive `hostPath`).
4. **Impact.** That identity reaches a sensitive asset: Kubernetes Secrets,
   `cluster-admin` (directly, via `*/*/*`, or via `bind`/`escalate`/`impersonate`),
   the worker node, AWS account admin, or a sensitive S3 bucket.

Anything that breaks the chain (no public route, no exploitable CVE, a VEX
`not_affected` statement, no token mounted, RBAC scoped to one Secret, an
explicit IAM `Deny`) removes or downgrades the path. That is how PathGuard keeps
false positives down without hiding the underlying findings.

## 2. Architecture

```mermaid
flowchart LR
    subgraph S1["1 · Ingest"]
        A1["CycloneDX JSON<br/>1.4 / 1.5 / 1.6 + VEX"]
        A2["Kubernetes YAML<br/>workloads · Services · Ingress · RBAC"]
        A3["Terraform .tf / .tf.json<br/>IAM · S3 · SGs · EC2 · Lambda"]
        A4[("offline vuln map<br/>purl → CVE, CVSS, KEV")]
    end
    subgraph S2["2 · Attack graph (networkx.DiGraph)"]
        G["EntryPoint -EXPOSES-> Workload<br/>Workload -USES_PACKAGE-> Package -HAS_VULN-> Vulnerability<br/>Workload -ASSUMES_IDENTITY-> Identity (SA, IRSA role)<br/>Identity / Workload -CAN_ACCESS-> SensitiveAsset"]
    end
    subgraph S3["3 · Analyze"]
        P["bounded simple-path search<br/>public entry → asset<br/>max_depth, max_paths"]
        R["Composite Risk Score 0-100<br/>E × X × C × L × H"]
    end
    subgraph S4["4 · Gate and report"]
        O{"opa eval<br/>policies/*.rego"}
        J["JSON"]
        F["SARIF 2.1.0"]
        H["HTML + Mermaid"]
    end
    A1 & A2 & A3 --> G
    A4 -.enrich.-> A1
    G --> P --> R --> O
    R --> J & F & H
    O -->|"allow → exit 0<br/>deny → exit 1"| CI(["CI job"])
```

| Module | Responsibility |
|---|---|
| `parsers/sbom.py` | CycloneDX components (nested), embedded vulnerabilities, CVSS selection across rating methods, VEX suppression, purl-based offline enrichment |
| `parsers/kubernetes.py` | Deployments/StatefulSets/DaemonSets/Jobs/CronJobs/Pods, Services, Ingresses (v1 and v1beta1), ServiceAccounts, Roles/ClusterRoles and bindings, Secrets; privileged/`hostPath`/`hostPID`, token automount precedence, RBAC wildcards and escalation verbs, internal load-balancer annotations |
| `parsers/terraform.py` | IAM roles, inline/attached/managed policies, `aws_iam_policy_document`, explicit `Deny`, conditions, S3 buckets (ACL, bucket policy, public access block), security groups and standalone ingress rules, EC2 instance profiles, Lambda roles and function URLs; resolves `${aws_s3_bucket.x.arn}`-style references |
| `parsers/hcl_literal.py` | Parses `jsonencode({...})` HCL literals into Python without evaluating code |
| `graph/builder.py` | Merges all sources; links SBOM subjects to workloads by image, and IRSA ServiceAccounts to Terraform roles |
| `graph/analyzer.py` | Path enumeration with depth/count bounds, foothold extraction, deterministic scoring and path IDs |
| `policy/opa_engine.py` | Runs `opa eval` (argument vector, no shell, timeout, temp-file input) and parses the decision |
| `reporters/` | JSON, SARIF 2.1.0, HTML |

### Composite Risk Score

```
score = 100 × E × X × C × L × H          (rounded to 0.1, clamped to 0-100)
```

| Factor | Meaning | Values |
|---|---|---|
| **E** exploitability | How good the foothold is | `0.35 + 0.65 × maxCVSS/10`, +0.05 if CISA KEV, max 1.0. No CVE leaves the 0.35 floor. Directly exposed assets (public bucket) get 1.0 |
| **X** exposure | How reachable the entry point is | Ingress / LoadBalancer / `0.0.0.0/0` / unauthenticated URL = 1.0, NodePort = 0.8 |
| **C** criticality | What the attacker gets | cluster-admin, AWS admin 1.0 · node host, all Secrets 0.95 · namespace Secrets, sensitive bucket 0.9 · single Secret 0.85 · other bucket 0.7 |
| **L** likelihood | Product of edge likelihoods | e.g. RBAC wildcard 1.0, `get`/`list` 0.95, `watch` only 0.85, privileged escape 0.9, sensitive hostPath 0.85, `bind`/`escalate` 0.8, IAM condition × 0.7 |
| **H** hop factor | Longer chains are harder | 1.0 up to 3 hops, −0.05 per extra hop, floor 0.6 |

Bands: **critical ≥ 80**, high ≥ 60, medium ≥ 40, low < 40. Paths below
`--min-score` (default 40) stay in the JSON/HTML reports as context but are not
SARIF alerts.

### Policies (`policies/attack_path.rego`)

| Rule | Effect | Condition |
|---|---|---|
| `PG001-critical-attack-path` | deny | any path with score ≥ 80 |
| `PG002-public-cve-to-cluster-credentials` | deny | public entry, foothold CVSS ≥ 7.0, target is cluster-admin or Secrets |
| `PG003-critical-cve-to-crown-jewel` | deny | public entry, foothold CVSS ≥ 9.0, target criticality ≥ 0.9 |
| `PG100-attack-path` | warn | 40 ≤ score < 80 and not already denied |

Thresholds can be overridden through `input.config` without editing Rego. The
policy has 10 OPA unit tests in `policies/attack_path_test.rego`.

## 3. Quickstart

### Docker: one command, no local setup

```bash
docker compose up --build
```

This builds the image (Python app plus a pinned, SHA-256-verified `opa` 0.70.0),
scans `examples/vulnerable-demo` (SBOMs + Kubernetes + Terraform) and writes
`output/pathguard-report.json`, `output/pathguard.sarif` and
`output/pathguard-report.html`. Compose passes `--exit-zero` so the demo stays
green; without it the scan exits 1 because the policy gate denies. If your UID
is not 1000, set `PATHGUARD_UID=$(id -u) PATHGUARD_GID=$(id -g)` so the reports
are written as you.

Run the Rego unit tests without installing opa:

```bash
docker compose run --rm opa-test
```

Scan your own repository with the image:

```bash
docker build -t pathguard .
```

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" pathguard scan . --output-dir pathguard-output
```

### Local CLI

Requires Python 3.11+ and `opa` on `PATH` (or `PATHGUARD_OPA=/path/to/opa`).

```bash
pip install -e ".[dev]"
```

```bash
pathguard scan examples/vulnerable-demo            # exit 1: denied
pathguard scan examples/secure-demo                # exit 0: allowed
pathguard scan . --no-policy --format html         # report only, no opa needed
pathguard graph examples/vulnerable-demo -o graph.json   # node-link JSON (or .mmd)
pathguard benchmark                                # the table below
pathguard version
```

| Exit code | Meaning |
|---|---|
| 0 | Scan succeeded and the gate allowed (or `--no-policy` / `--exit-zero`) |
| 1 | Policy gate denied |
| 2 | Runtime error: bad input, missing opa, policy error, path-traversal attempt |

Useful options: `--sbom FILE` (extra SBOM), `--vulndb FILE` (extra offline
vulnerability map), `--policy-dir DIR`, `--min-score N`, `--max-depth N`
(default 6), `--max-paths N` (default 5000), `--opa-timeout S` (default 30).

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # for the SARIF upload
steps:
  - uses: actions/checkout@v4
  - uses: rohanyadav53/pathguard@main
    with:
      path: deploy/              # where your SBOMs, manifests and Terraform live
      fail-on-deny: "true"
      upload-sarif: "true"
```

The action is a composite action: it builds the PathGuard Docker image, runs the
scan as the runner's UID, uploads SARIF with `github/codeql-action/upload-sarif`,
then fails the job if the gate denied. Outputs: `exit-code`, `sarif-file`.
`.github/workflows/ci.yml` dogfoods it on both demo fixtures and asserts the
secure one passes (exit 0) and the vulnerable one is denied (exit 1).

## 4. Benchmark results

`python benchmarks/run_benchmark.py` runs the full pipeline, including the
`opa eval` subprocess, over 12 self-contained scenarios: 8 intentionally
vulnerable, modelled on Kubernetes Goat and CloudGoat patterns, and 4 hardened
negative controls. It compares the results with `benchmarks/ground_truth.json`.
These are the measured numbers from the last run (5 timed runs per scenario,
also written to `benchmarks/RESULTS.md`):

| Scenario | Type | Expected paths | TP | FP | FN | Top score | Gate (expected → actual) | Deny rules | Median ms |
|---|---|---:|---:|---:|---:|---:|---|---|---:|
| `s01-log4shell-ingress-rbac-wildcard` | vulnerable | 1 | 1 | 0 | 0 | 95.0 | deny → deny | PG001, PG002, PG003 | 45.0 |
| `s02-privileged-escape-loadbalancer` | vulnerable | 1 | 1 | 0 | 0 | 84.4 | deny → deny | PG001, PG003 | 43.0 |
| `s03-terraform-public-ec2-admin` | vulnerable | 2 | 2 | 0 | 0 | 100.0 | deny → deny | PG001, PG003 | 47.2 |
| `s04-irsa-s3-exfiltration` | vulnerable | 1 | 1 | 0 | 0 | 80.2 | deny → deny | PG001, PG003 | 47.2 |
| `s05-spring4shell-nodeport-namespace-secrets` | vulnerable | 1 | 1 | 0 | 0 | 68.4 | deny → deny | PG002, PG003 | 42.9 |
| `s06-rbac-escalate-to-cluster-admin` | vulnerable | 1 | 1 | 0 | 0 | 79.0 | deny → deny | PG002, PG003 | 42.8 |
| `s07-public-s3-and-lambda-url` | vulnerable | 2 | 2 | 0 | 0 | 90.0 | deny → deny | PG001 | 44.0 |
| `s08-default-sa-cluster-admin-with-internal-decoy` | vulnerable | 1 | 1 | 0 | 0 | 83.8 | deny → deny | PG001, PG002 | 43.9 |
| `s09-hardened-web` | secure | 0 | 0 | 0 | 0 | 0.0 | allow → allow | - | 41.6 |
| `s10-vex-not-affected-log4j` | secure | 0 | 0 | 0 | 0 | 28.3 | allow → allow | - | 42.9 |
| `s11-terraform-private-least-privilege` | secure | 0 | 0 | 0 | 0 | 0.0 | allow → allow | - | 45.1 |
| `s12-internal-only-critical-cve` | secure | 0 | 0 | 0 | 0 | 0.0 | allow → allow | - | 44.4 |

| Metric | Value |
|---|---|
| Path precision | 1.000 (10 TP / 10 reported) |
| Path recall | 1.000 (10 TP / 10 expected) |
| Path F1-score | 1.000 |
| Gate accuracy | 1.000 (12/12 scenarios) |
| False positive rate (secure scenarios denied) | 0.000 (0/4) |
| Paths reported on secure scenarios | 0 |
| Baseline: CVE-only gate (any CVE >= 7.0) accuracy | 0.917 |
| Baseline: CVE-only gate false positive rate | 0.250 (1/4) |
| Median scan latency | 43.8 ms |
| P95 scan latency | 47.9 ms |

PathGuard 0.1.0, opa 0.70.0, Python 3.12.16 on macOS arm64 (Apple Silicon); 60
timed runs. A path is counted as a distinct `(entry point, sensitive asset)`
pair at or above the reporting threshold (score ≥ 40). The gate false positive
rate is the share of secure scenarios the gate denied. The CVE-only baseline is
what a conventional SCA gate does (block on any VEX-unsuppressed CVE with CVSS
≥ 7.0). It blocks `s12`, where the critical CVE has no route from the internet.

**How to read these numbers.** The scenarios and the ground truth were written
alongside the tool, so a perfect score shows that PathGuard implements its threat
model consistently. It is **not** evidence of accuracy on real-world
repositories, which will contain constructs the parsers do not model (see
below). Two vulnerable scenarios sit near the critical threshold (`s04` at 80.2,
`s06` at 79.0); their gate decision does not depend on that edge, because
PG002/PG003 deny them independently of the score. Of the ~44 ms median, the
analysis itself takes ~5 ms (median scan with `--no-policy`); the rest is the
`opa eval` subprocess. Add scenarios to `benchmarks/scenarios/` and
`ground_truth.json` to grow the suite.

## 5. Engineering trade-offs and limitations

**Static, not runtime, visibility.** PathGuard sees what the repository
declares, not what is running. It does not see:

- runtime drift, such as `kubectl edit`, console-made IAM changes or resources
  managed outside this repo;
- NetworkPolicies, service meshes or WAFs that block a declared route (they are
  not modelled, so PathGuard can over-report);
- whether vulnerable code is actually loaded or reachable. A CVE in the SBOM is
  assumed exploitable unless a VEX statement says otherwise;
- admission controllers (Kyverno, Gatekeeper, Pod Security Admission) that
  would reject a privileged pod.

The trade-off is deliberate. Static analysis runs before deployment, in under
50 ms, with no cluster or cloud credentials. Runtime tools are complementary.

**Bounded path explosion.** The number of simple paths grows exponentially in
dense graphs. PathGuard bounds the search three ways:

- packages and vulnerabilities are attributes of the foothold, not hops, so
  they never multiply paths;
- `--max-depth` (default 6 edges) caps the length of a chain;
- `--max-paths` (default 5000) caps the total; when it is hit, the report sets
  `graph.truncated = true` and warns that the results are a lower bound.

On a synthetic fully connected graph with 14 nodes and 78 edges, the cap is
reached in about 0.27 s. Real manifests are far sparser: the largest benchmark
graph has 12 nodes. Sensitive assets are aggregated per scope (for example, "all
Secrets in namespace X") instead of one node per Secret, which keeps fan-out
proportional to RBAC rules, not to object counts.

**False-positive mitigation.** A finding needs a whole chain, not one bad
setting:

- an internet route, so internal load balancers, `loadBalancerSourceRanges` and
  instances without a public IP do not count (scenarios s11 and s12);
- a usable identity, honouring pod-level over ServiceAccount-level
  `automountServiceAccountToken`;
- an actual grant, with RBAC `resourceNames` scoping, IAM explicit `Deny` and
  conditional grants down-weighted;
- an exploitable foothold, with VEX `not_affected` / `false_positive` /
  `resolved` respected (scenario s10).

Paths without a known foothold still exist in the report but fall below the
gate (E = 0.35 caps them at 35). This is a recall trade-off: a zero-day in an
exposed workload with a powerful token is shown as low severity, not blocked.

**Known modelling gaps (deliberately out of scope for v0.1):**

- **Kubernetes:** aggregated ClusterRoles; `pods/exec` and `create pods`
  escalation; ServiceAccount token Secrets; Gateway API; workloads generated by
  Helm or Kustomize, which must be rendered first (`helm template`,
  `kustomize build`).
- **AWS:** `sts:AssumeRole` chains between roles, permission boundaries and
  SCPs, and resource-based policies other than S3 bucket policies. Policy
  variables and `${var.*}` references are reported as warnings rather than
  guessed, and IRSA trust policies are not verified against the OIDC subject.
  No GCP or Azure.
- **SBOM:** vulnerability matching against the offline map uses exact versions,
  not version ranges. Use an SBOM tool that embeds vulnerabilities (Grype,
  Trivy) or extend the map with `--vulndb` for real coverage.

**Security of PathGuard itself.** It never uses a shell (`subprocess.run` with
an argument vector and a timeout), only `yaml.safe_load`, and no `eval`.
Discovered files and symlinks must stay inside the scan root, output directories
must stay inside the working directory, inputs over 10 MiB are refused, and the
HCL literal parser has nesting and size limits. All report text is
HTML-escaped, and Mermaid runs with `securityLevel: "strict"`. The container
runs as UID 10001.

## Development

```bash
pip install -e ".[dev]"
```

```bash
ruff check . && ruff format --check .
mypy src/                    # strict mode
pytest --cov=pathguard       # 110 tests; enforces >= 85 % coverage
opa test policies -v         # or: docker compose run --rm opa-test
python benchmarks/run_benchmark.py
```

Tests that need `opa` are skipped with a clear reason when it is not installed;
CI installs a pinned, checksum-verified binary. SARIF output is validated
against the official OASIS SARIF 2.1.0 JSON schema (`tests/data/`).

```
src/pathguard/      cli · scanner · models · fsutil · benchmark
  parsers/          sbom · kubernetes · terraform · hcl_literal
  graph/            builder · analyzer
  policy/           opa_engine
  reporters/        json · sarif · html
  data/             offline_vulndb.json
policies/           attack_path.rego · attack_path_test.rego
benchmarks/         scenarios/ (12) · ground_truth.json · run_benchmark.py
examples/           vulnerable-demo · secure-demo
tests/              unit + integration tests, SARIF schema
```

## License

MIT
