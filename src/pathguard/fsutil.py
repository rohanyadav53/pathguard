"""Filesystem helpers: path-traversal-safe resolution and bounded reads."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 10 * 1024 * 1024  # refuse to parse inputs above 10 MiB
MAX_DISCOVERED_FILES = 5000

K8S_SUFFIXES = (".yaml", ".yml")
TF_SUFFIXES = (".tf", ".tf.json")
SBOM_HINTS = (".cdx.json", "bom.json", "sbom.json", ".cyclonedx.json")
SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "__pycache__", ".tools"}


class PathSecurityError(ValueError):
    """Raised when a path escapes its allowed root or is otherwise unsafe."""


class InputTooLargeError(ValueError):
    """Raised when an input file exceeds MAX_FILE_BYTES."""


def resolve_within(candidate: Path | str, root: Path | str) -> Path:
    """Resolve ``candidate`` and ensure it lives inside ``root``.

    Symlinks are resolved first, so a link pointing outside the root is
    rejected just like a ``../`` traversal.
    """
    root_resolved = Path(root).resolve(strict=True)
    path = Path(candidate)
    if not path.is_absolute():
        path = root_resolved / path
    resolved = path.resolve(strict=False)
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise PathSecurityError(f"path {candidate!s} escapes allowed root {root_resolved}")
    return resolved


def safe_output_dir(output_dir: Path | str, base: Path | str) -> Path:
    """Create and return an output directory that stays inside ``base``."""
    out = resolve_within(output_dir, base)
    out.mkdir(parents=True, exist_ok=True)
    return out


def read_text_bounded(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise InputTooLargeError(f"{path} is {size} bytes (limit {MAX_FILE_BYTES})")
    return path.read_text(encoding="utf-8")


def load_json_bounded(path: Path) -> Any:
    return json.loads(read_text_bounded(path))


def display_path(path: Path, root: Path) -> str:
    """Repository-relative POSIX path for reports (falls back to the name)."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _iter_files(root: Path) -> Iterator[Path]:
    count = 0
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_symlink():
            # Only follow links that stay inside the scan root.
            try:
                resolve_within(path, root)
            except PathSecurityError:
                continue
        if not path.is_file():
            continue
        count += 1
        if count > MAX_DISCOVERED_FILES:
            return
        yield path


def is_sbom_file(path: Path) -> bool:
    name = path.name.lower()
    if any(name.endswith(h) for h in SBOM_HINTS):
        return True
    if name.endswith(".json") and not name.endswith(".tf.json"):
        try:
            head = path.open("rb").read(4096).decode("utf-8", errors="ignore")
        except OSError:
            return False
        return '"bomFormat"' in head and "CycloneDX" in head
    return False


def is_terraform_file(path: Path) -> bool:
    return path.name.lower().endswith(TF_SUFFIXES)


def is_k8s_file(path: Path) -> bool:
    return path.name.lower().endswith(K8S_SUFFIXES)


def discover(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Find SBOM, Kubernetes and Terraform inputs under ``root``.

    Returns ``(sboms, manifests, terraform)``; each list is sorted, so scans
    are deterministic.
    """
    root = root.resolve(strict=True)
    if root.is_file():
        files: list[Path] = [root]
    else:
        files = list(_iter_files(root))
    sboms: list[Path] = []
    manifests: list[Path] = []
    terraform: list[Path] = []
    for f in files:
        if is_terraform_file(f):
            terraform.append(f)
        elif is_sbom_file(f):
            sboms.append(f)
        elif is_k8s_file(f):
            manifests.append(f)
    return sboms, manifests, terraform
