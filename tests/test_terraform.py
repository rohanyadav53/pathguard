from __future__ import annotations

from pathlib import Path
from typing import Any

from pathguard.models import EdgeType, EntryPoint, ParseResult, SensitiveAsset
from pathguard.parsers.terraform import parse_terraform


def access(result: ParseResult) -> dict[tuple[str, str], float]:
    return {
        (e.source, e.target): e.likelihood
        for e in result.edges
        if e.edge_type is EdgeType.CAN_ACCESS
    }


def test_public_ec2_admin_scenario(scenario: Any) -> None:
    root = scenario("s03")
    result = parse_terraform(sorted(root.rglob("*.tf")), root)
    grants = access(result)
    assert grants[("identity:aws-role:struts-web-role", "asset:aws-admin")] == 1.0
    assert (
        grants[("identity:aws-role:struts-web-role", "asset:aws-s3:acme-customer-exports")] == 1.0
    )
    entry = next(n for n in result.nodes if isinstance(n, EntryPoint))
    assert entry.id == "entry:aws-sg:web"
    assert entry.detail == "ingress from 0.0.0.0/0 on ports 22, 80"
    assert entry.source is not None and entry.source.line == 3
    bucket = next(n for n in result.nodes if n.id == "asset:aws-s3:acme-customer-exports")
    assert isinstance(bucket, SensitiveAsset) and bucket.criticality == 0.9


def test_jsonencode_policy_with_references(scenario: Any) -> None:
    root = scenario("s04")
    result = parse_terraform(sorted(root.rglob("*.tf")), root)
    assert access(result) == {
        ("identity:aws-role:report-api-irsa", "asset:aws-s3:acme-finance-exports"): 0.95
    }


def test_public_bucket_lambda_url_and_data_document(scenario: Any) -> None:
    root = scenario("s07")
    result = parse_terraform(sorted(root.rglob("*.tf")), root)
    entries = {n.id for n in result.nodes if isinstance(n, EntryPoint)}
    assert entries == {
        "entry:aws-s3-public:acme-db-backups",
        "entry:aws-lambda-url:thumbnailer",
    }
    assert access(result) == {
        ("identity:aws-role:thumbnailer-exec", "asset:aws-s3:acme-db-backups"): 1.0
    }


def test_private_instance_and_explicit_deny(scenario: Any) -> None:
    root = scenario("s11")
    result = parse_terraform(sorted(root.rglob("*.tf")), root)
    assert not any(isinstance(n, EntryPoint) for n in result.nodes)
    assert access(result) == {
        ("identity:aws-role:app-least-privilege", "asset:aws-s3:acme-static-assets"): 0.95
    }
    assert any("no public IP" in w for w in result.warnings)


def test_tf_json_conditions_managed_policies_and_bucket_policy(write: Any, tmp_path: Path) -> None:
    doc = {
        "resource": {
            "aws_iam_role": {
                "ro": {
                    "name": "ro",
                    "managed_policy_arns": [
                        "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
                        "arn:aws:iam::aws:policy/ReadOnlyAccess",
                    ],
                },
                "cond": {"name": "cond"},
                "esc": {"name": "esc"},
                "power": {"name": "power"},
                "writer": {"name": "writer"},
            },
            "aws_iam_role_policy": {
                "cond": {
                    "role": "cond",
                    "policy": (
                        '{"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", '
                        '"Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]}'
                    ),
                },
                "esc": {
                    "role": "${aws_iam_role.esc.name}",
                    "policy": (
                        '{"Statement": {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}}'
                    ),
                },
                "writer": {
                    "role": "arn:aws:iam::123:role/writer",
                    "policy": (
                        '{"Statement": [{"Effect": "Allow", "Action": "s3:PutObject", '
                        '"NotResource": "arn:aws:s3:::other/*"}]}'
                    ),
                },
                "broken": {"role": "ro", "policy": "${var.policy}"},
                "garbage": {"role": "ro", "policy": "{not json"},
            },
            "aws_iam_policy_attachment": {
                "power": {
                    "roles": ["${aws_iam_role.power.name}"],
                    "policy_arn": "arn:aws:iam::aws:policy/PowerUserAccess",
                }
            },
            "aws_s3_bucket": {"web": {"bucket": "site"}},
            "aws_s3_bucket_policy": {
                "web": {
                    "bucket": "${aws_s3_bucket.web.id}",
                    "policy": (
                        '{"Statement": [{"Effect": "Allow", "Principal": "*", '
                        '"Action": "s3:GetObject", "Resource": "arn:aws:s3:::site/*"}]}'
                    ),
                }
            },
        }
    }
    result = parse_terraform([write("main.tf.json", doc)], tmp_path)
    grants = access(result)
    assert grants[("identity:aws-role:ro", "asset:aws-s3:site")] == 0.95
    assert grants[("identity:aws-role:cond", "asset:aws-s3:site")] == 0.665
    assert grants[("identity:aws-role:esc", "asset:aws-admin")] == 0.9
    assert grants[("identity:aws-role:power", "asset:aws-s3:site")] == 1.0
    assert ("identity:aws-role:power", "asset:aws-admin") not in grants
    assert grants[("identity:aws-role:writer", "asset:aws-s3:site")] == 0.85
    assert "entry:aws-s3-public:site" in {n.id for n in result.nodes}
    joined = " ".join(result.warnings)
    assert "ReadOnlyAccess not modelled" in joined
    assert "unresolved policy expression" in joined
    assert "unparsable policy" in joined


def test_security_group_rule_resources_and_blocked_acl(write: Any, tmp_path: Path) -> None:
    tf = """
resource "aws_security_group" "a" { name = "a" }
resource "aws_security_group_rule" "a_ssh" {
  type              = "ingress"
  security_group_id = aws_security_group.a.id
  from_port         = 22
  to_port           = 22
  cidr_blocks       = ["0.0.0.0/0"]
}
resource "aws_security_group_rule" "a_egress" {
  type              = "egress"
  security_group_id = aws_security_group.a.id
  cidr_blocks       = ["0.0.0.0/0"]
}
resource "aws_instance" "box" {
  security_groups = [aws_security_group.a.id]
  iam_instance_profile = "named-profile"
}
resource "aws_iam_instance_profile" "p" {
  name = "named-profile"
  role = "box-role"
}
resource "aws_iam_role" "box" { name = "box-role" }
resource "aws_s3_bucket" "b" {
  bucket = "blocked"
  acl    = "public-read"
}
resource "aws_s3_bucket_public_access_block" "b" {
  bucket            = aws_s3_bucket.b.id
  block_public_acls = true
}
"""
    result = parse_terraform([write("main.tf", tf)], tmp_path)
    entry = next(n for n in result.nodes if isinstance(n, EntryPoint))
    assert entry.detail.endswith("ports 22")
    exposes = {(e.source, e.target) for e in result.edges if e.edge_type is EdgeType.EXPOSES}
    assert exposes == {("entry:aws-sg:a", "workload:aws-ec2:box")}
    assert ("workload:aws-ec2:box", "identity:aws-role:box-role") in {
        (e.source, e.target) for e in result.edges
    }


def test_unparsable_terraform_is_a_warning(write: Any, tmp_path: Path) -> None:
    result = parse_terraform([write("bad.tf", 'resource "x" {{{')], tmp_path)
    assert result.nodes == []
    assert "could not parse Terraform" in result.warnings[0]
