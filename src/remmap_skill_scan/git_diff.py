"""Git diff helper for --changed-since PR diff mode."""

from __future__ import annotations

import subprocess
from pathlib import Path


class GitDiffError(RuntimeError):
    """Raised when git diff resolution fails."""


def get_changed_files(git_ref: str, *, cwd: Path | None = None) -> set[Path]:
    """Return resolved absolute paths changed relative to git_ref (Added/Copied/Modified/Renamed)."""
    base_dir = (cwd or Path.cwd()).resolve()
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(base_dir),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise GitDiffError(f"git is not available: {exc}") from exc

    if top.returncode != 0:
        err = (top.stderr or top.stdout).strip() or "not a git repository"
        raise GitDiffError(f"Unable to locate git repository root: {err}")

    repo_root = Path(top.stdout.strip()).resolve()
    diff = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", git_ref],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if diff.returncode != 0:
        err = (diff.stderr or diff.stdout).strip() or f"invalid git ref '{git_ref}'"
        raise GitDiffError(f"git diff against '{git_ref}' failed: {err}")

    changed: set[Path] = set()
    for line in diff.stdout.splitlines():
        rel = line.strip()
        if not rel:
            continue
        changed.add((repo_root / rel).resolve())
    return changed
