from __future__ import annotations

import pytest

from pathguard.parsers.hcl_literal import HclLiteralError, parse_hcl_literal, unwrap_jsonencode


def test_parses_policy_object_with_references() -> None:
    text = (
        '{Version = "2012-10-17", Statement = [{Effect = "Allow", Action = ["s3:*"], '
        'Resource = [aws_s3_bucket.x.arn, "${aws_s3_bucket.x.arn}/*"]}]}'
    )
    doc = parse_hcl_literal(text)
    stmt = doc["Statement"][0]
    assert stmt["Action"] == ["s3:*"]
    assert stmt["Resource"] == ["${aws_s3_bucket.x.arn}", "${aws_s3_bucket.x.arn}/*"]


def test_scalars_newlines_and_comments() -> None:
    doc = parse_hcl_literal(
        '{\n  a = 1 # count\n  b = 2.5\n  "c-d" : true\n  e = false\n  f = null\n'
        '  // line comment\n  g = "esc\\"aped\\n"\n  h = upper("x")\n}'
    )
    assert doc == {
        "a": 1,
        "b": 2.5,
        "c-d": True,
        "e": False,
        "f": None,
        "g": 'esc"aped\n',
        "h": '${upper("x")}',
    }


def test_unwrap_jsonencode() -> None:
    assert unwrap_jsonencode("${jsonencode({A = [1, 2]})}") == {"A": [1, 2]}
    assert unwrap_jsonencode("plain string") is None


@pytest.mark.parametrize(
    "bad", ['{a = "unterminated', "{a 1}", "[1, 2", "{a = 1} trailing", "{= 1}", "{a = }"]
)
def test_rejects_malformed(bad: str) -> None:
    with pytest.raises(HclLiteralError):
        parse_hcl_literal(bad)


def test_rejects_excessive_nesting() -> None:
    with pytest.raises(HclLiteralError):
        parse_hcl_literal("[" * 100 + "]" * 100)
