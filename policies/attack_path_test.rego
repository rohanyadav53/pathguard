package pathguard.attack_path_test

import rego.v1

import data.pathguard.attack_path

base_path := {
	"id": "PG-1",
	"chain": "a -> b",
	"entry_public": true,
	"foothold_max_cvss": 0,
	"foothold_cves": [],
	"target_kind": "aws-s3-bucket",
	"target_criticality": 0.7,
	"score": 10,
	"severity": "low",
}

with_fields(overrides) := object.union(base_path, overrides)

rules(set) := {v.rule | some v in set}

test_empty_input_allows if {
	attack_path.decision.allow with input as {}
}

test_low_path_allows_without_warnings if {
	d := attack_path.decision with input as {"paths": [base_path]}
	d.allow
	count(d.warn) == 0
}

test_critical_score_denies if {
	p := with_fields({"score": 84.4, "severity": "critical"})
	"PG001-critical-attack-path" in rules(attack_path.deny) with input as {"paths": [p]}
}

test_score_just_below_threshold_warns_not_denies if {
	p := with_fields({"score": 79.9, "severity": "high"})
	d := attack_path.decision with input as {"paths": [p]}
	d.allow
	rules(d.warn) == {"PG100-attack-path"}
}

test_public_cve_to_secrets_denies if {
	p := with_fields({"score": 67.5, "severity": "high", "foothold_max_cvss": 7.5, "foothold_cves": ["CVE-2020-36518"], "target_kind": "k8s-secrets", "target_criticality": 0.9})
	r := rules(attack_path.deny) with input as {"paths": [p]}
	r == {"PG002-public-cve-to-cluster-credentials"}
}

test_cve_below_threshold_does_not_trip_pg002 if {
	p := with_fields({"score": 55, "severity": "medium", "foothold_max_cvss": 6.1, "target_kind": "cluster-admin", "target_criticality": 1.0})
	d := attack_path.decision with input as {"paths": [p]}
	d.allow
	count(d.warn) == 1
}

test_non_public_entry_does_not_trip_cve_rules if {
	p := with_fields({"score": 70, "severity": "high", "entry_public": false, "foothold_max_cvss": 9.8, "target_kind": "cluster-admin", "target_criticality": 1.0})
	d := attack_path.decision with input as {"paths": [p]}
	d.allow
}

test_critical_cve_to_sensitive_bucket_denies if {
	p := with_fields({"score": 76, "severity": "high", "foothold_max_cvss": 9.8, "target_criticality": 0.9})
	rules(attack_path.deny) == {"PG003-critical-cve-to-crown-jewel"} with input as {"paths": [p]}
}

test_config_override_raises_threshold if {
	p := with_fields({"score": 84.4, "severity": "critical"})
	d := attack_path.decision with input as {"paths": [p], "config": {"critical_score": 90}}
	d.allow
	rules(d.warn) == {"PG100-attack-path"}
}

test_denied_path_is_not_also_warned if {
	p := with_fields({"score": 70, "severity": "high", "foothold_max_cvss": 9.8, "target_kind": "k8s-secrets", "target_criticality": 0.9})
	d := attack_path.decision with input as {"paths": [p]}
	not d.allow
	count(d.warn) == 0
}
