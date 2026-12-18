# PathGuard build-gate policy.
#
# Input (produced by pathguard.policy.opa_engine):
#   input.paths[]  : scored attack paths (score, severity, target_kind, foothold_max_cvss, ...)
#   input.config   : optional threshold overrides (see default_config)
#
# Query: data.pathguard.attack_path.decision
#   => {"allow": bool, "deny": [violation], "warn": [violation]}
package pathguard.attack_path

import rego.v1

default_config := {
	"critical_score": 80,
	"warn_score": 40,
	"cve_threshold": 7.0,
	"critical_cve": 9.0,
	"crown_jewel_criticality": 0.9,
}

config := object.union(default_config, object.get(input, "config", {}))

# Kubernetes assets that hand an attacker the cluster or its credentials.
k8s_crown_jewels := {"cluster-admin", "k8s-secrets", "k8s-secret"}

paths := object.get(input, "paths", [])

# PG001: any attack path whose composite risk score is critical.
deny contains violation if {
	some p in paths
	p.score >= config.critical_score
	violation := {
		"rule": "PG001-critical-attack-path",
		"path_id": p.id,
		"message": sprintf("critical attack path (score %v >= %v): %s", [p.score, config.critical_score, p.chain]),
	}
}

# PG002: internet-exposed workload with a high/critical CVE reaching cluster-admin or Secrets.
deny contains violation if {
	some p in paths
	p.entry_public
	p.foothold_max_cvss >= config.cve_threshold
	p.target_kind in k8s_crown_jewels
	violation := {
		"rule": "PG002-public-cve-to-cluster-credentials",
		"path_id": p.id,
		"message": sprintf("public workload with CVSS %v (%s) reaches %s: %s", [p.foothold_max_cvss, concat(", ", p.foothold_cves), p.target_kind, p.chain]),
	}
}

# PG003: critical CVE (CVSS >= 9.0) on a public foothold reaching any crown-jewel asset
# (cloud admin, sensitive buckets, node escape, cluster credentials).
deny contains violation if {
	some p in paths
	p.entry_public
	p.foothold_max_cvss >= config.critical_cve
	p.target_criticality >= config.crown_jewel_criticality
	violation := {
		"rule": "PG003-critical-cve-to-crown-jewel",
		"path_id": p.id,
		"message": sprintf("critical CVE (CVSS %v) foothold reaches %s (criticality %v): %s", [p.foothold_max_cvss, p.target_kind, p.target_criticality, p.chain]),
	}
}

denied_path_ids := {v.path_id | some v in deny}

# PG100: medium/high paths that did not trip a deny rule.
warn contains violation if {
	some p in paths
	p.score >= config.warn_score
	p.score < config.critical_score
	not p.id in denied_path_ids
	violation := {
		"rule": "PG100-attack-path",
		"path_id": p.id,
		"message": sprintf("%s attack path (score %v): %s", [p.severity, p.score, p.chain]),
	}
}

decision := {
	"allow": count(deny) == 0,
	"deny": deny,
	"warn": warn,
}
