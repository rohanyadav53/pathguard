from __future__ import annotations

from pathlib import Path

import pytest

from pathguard import fsutil
from pathguard.fsutil import (
    InputTooLargeError,
    PathSecurityError,
    discover,
    display_path,
    read_text_bounded,
    resolve_within,
    safe_output_dir,
)


def test_resolve_within_accepts_child(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    assert resolve_within("a/b.json", tmp_path) == (tmp_path / "a" / "b.json").resolve()


@pytest.mark.parametrize("bad", ["../escape", "a/../../escape", "/etc/passwd"])
def test_resolve_within_rejects_traversal(tmp_path: Path, bad: str) -> None:
    with pytest.raises(PathSecurityError):
        resolve_within(bad, tmp_path)


def test_resolve_within_rejects_symlink_escape(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    root = tmp_path / "root"
    outside.mkdir()
    root.mkdir()
    (root / "link").symlink_to(outside)
    with pytest.raises(PathSecurityError):
        resolve_within("link/file", root)


def test_safe_output_dir_creates_inside_base(tmp_path: Path) -> None:
    out = safe_output_dir("reports/x", tmp_path)
    assert out.is_dir()
    with pytest.raises(PathSecurityError):
        safe_output_dir("../nope", tmp_path)


def test_read_text_bounded_limits_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "big.yaml"
    f.write_text("x" * 100)
    monkeypatch.setattr(fsutil, "MAX_FILE_BYTES", 10)
    with pytest.raises(InputTooLargeError):
        read_text_bounded(f)


def test_discover_classifies_and_skips(tmp_path: Path) -> None:
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s" / "app.yaml").write_text("kind: Pod")
    (tmp_path / "infra.tf").write_text("")
    (tmp_path / "infra.tf.json").write_text("{}")
    (tmp_path / "app.cdx.json").write_text("{}")
    (tmp_path / "plain.json").write_text('{"bomFormat": "CycloneDX", "specVersion": "1.5"}')
    (tmp_path / "other.json").write_text('{"hello": 1}')
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.yaml").write_text("kind: Pod")
    outside = tmp_path.parent / f"{tmp_path.name}-outside.yaml"
    outside.write_text("kind: Pod")
    (tmp_path / "escape.yaml").symlink_to(outside)
    sboms, manifests, tf = discover(tmp_path)
    assert [p.name for p in sboms] == ["app.cdx.json", "plain.json"]
    assert [p.name for p in manifests] == ["app.yaml"]
    assert [p.name for p in tf] == ["infra.tf", "infra.tf.json"]


def test_discover_single_file(tmp_path: Path) -> None:
    f = tmp_path / "one.yaml"
    f.write_text("kind: Pod")
    assert discover(f)[1] == [f.resolve()]


def test_display_path_falls_back_to_name(tmp_path: Path) -> None:
    assert display_path(Path("/somewhere/else.yaml"), tmp_path) == "else.yaml"
