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

PathGuard 0.1.0, opa 0.70.0, Python 3.12.16 on Darwin arm64; 60 timed runs (12 scenarios x 5). Latency covers discovery, parsing, graph build, path enumeration and the `opa eval` subprocess.
