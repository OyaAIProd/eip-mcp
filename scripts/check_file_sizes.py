#!/usr/bin/env python3
"""Fail if any tracked file is unreasonably large.

Three caps are enforced over the set of files that ``git ls-files`` would
return (i.e. anything tracked in the repository):

1. **Python source line cap** — any ``*.py`` file under ``eip_mcp/``,
   ``tests/``, or ``scripts/`` may not exceed ``MAX_PY_LINES`` lines.
   Past this, a module is hard to navigate for both humans and AI
   agents; it should be split.
2. **Text size cap** — any text file (``*.py``, ``*.md``, ``*.toml``,
   ``*.yml``, ``*.yaml``, ``*.json``, ``*.cfg``, ``*.ini``) may not
   exceed ``MAX_TEXT_BYTES``.  Prevents accidentally committing large
   API dumps, fixture blobs, or vendored sources.
3. **Generic binary cap** — any file (any extension) may not exceed
   ``MAX_FILE_BYTES``.  Truly large binary assets belong in Git LFS or
   an external store, not in the regular tree.

LFS-tracked paths (``filter=lfs`` in ``.gitattributes``) are exempt from
the byte caps in (2) and (3): for those files we compare the size of
the LFS pointer blob in the index (always tiny), not the smudged
working-tree file.  This matches the documented promise that you can
``git lfs track`` a multi-megabyte asset without bumping the cap.  The
line cap in (1) only applies to ``*.py`` source under first-party
directories and is unaffected.

The CI workflow runs this script on every PR (see
``.github/workflows/lint.yml``).  Run locally with::

    python3 scripts/check_file_sizes.py

Override thresholds for one-off audits by passing CLI flags.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Thresholds
# ---------------------------------------------------------------------------

# Single Python module line cap. Today's largest file (server.py) is just
# under 2000 lines; the cap leaves headroom for incremental growth while
# still flagging modules that are clearly past their useful size.
DEFAULT_MAX_PY_LINES = 2500

# Hard cap for any single text file. README/CHANGELOG can grow, but
# anything past 200 KB is almost certainly an accident.
DEFAULT_MAX_TEXT_BYTES = 200 * 1024

# Hard cap for any single tracked file regardless of type. Binary blobs
# larger than this should live in Git LFS or an external artefact store.
DEFAULT_MAX_FILE_BYTES = 1 * 1024 * 1024

PY_DIRS = ("eip_mcp/", "tests/", "scripts/")
TEXT_EXTENSIONS = frozenset({".py", ".md", ".toml", ".yml", ".yaml", ".json", ".cfg", ".ini", ".txt"})


def _git_tracked_files(repo_root: Path) -> list[Path]:
    """Return paths (relative to ``repo_root``) of every tracked file."""
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return [Path(line) for line in result.stdout.splitlines() if line.strip()]


def _lfs_tracked_paths(repo_root: Path, files: list[Path]) -> set[str]:
    """Return the subset of ``files`` whose ``filter`` attribute is ``lfs``.

    Uses ``git check-attr --stdin filter`` so the result reflects whatever
    ``.gitattributes`` declares for each path (including unspecified, in
    which case the file is NOT considered LFS-tracked).
    """
    if not files:
        return set()

    # `git check-attr -z` uses NUL as the separator on BOTH stdin and
    # stdout, so the input payload must be NUL-terminated as well.
    stdin_payload = "\0".join(p.as_posix() for p in files) + "\0"
    try:
        result = subprocess.run(
            ["git", "check-attr", "--stdin", "-z", "filter"],
            cwd=repo_root,
            input=stdin_payload,
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError:
        # `git check-attr` failure should never block the size check —
        # fall back to "nothing is LFS-tracked".
        return set()

    # The output is a NUL-separated stream of (path, attr, value)
    # triplets.  We only care about entries where value == "lfs".
    tokens = result.stdout.split("\0")
    lfs: set[str] = set()
    for i in range(0, len(tokens) - 2, 3):
        path, _attr, value = tokens[i], tokens[i + 1], tokens[i + 2]
        if value == "lfs":
            lfs.add(path)
    return lfs


def _lfs_pointer_size(repo_root: Path, rel_path: Path) -> int | None:
    """Return the size of the LFS pointer blob in the index, or None."""
    try:
        result = subprocess.run(
            ["git", "cat-file", "-s", f":{rel_path.as_posix()}"],
            cwd=repo_root,
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError:
        return None
    try:
        return int(result.stdout.strip())
    except ValueError:
        return None


def _human_bytes(value: int) -> str:
    if value >= 1024 * 1024:
        return f"{value / (1024 * 1024):.1f} MiB"
    if value >= 1024:
        return f"{value / 1024:.1f} KiB"
    return f"{value} B"


def _effective_byte_size(
    rel_path: Path,
    abs_path: Path,
    *,
    is_lfs: bool,
    repo_root: Path,
) -> int:
    """Size used for byte-cap comparisons.

    For LFS-tracked paths this is the in-index pointer blob size (always
    tiny) rather than the smudged working-tree file size, so a 5 MiB
    LFS asset doesn't trip the 1 MiB binary cap.
    """
    if is_lfs:
        pointer_size = _lfs_pointer_size(repo_root, rel_path)
        if pointer_size is not None:
            return pointer_size
    return abs_path.stat().st_size


def _check(
    files: list[Path],
    repo_root: Path,
    *,
    max_py_lines: int,
    max_text_bytes: int,
    max_file_bytes: int,
) -> list[str]:
    """Return a list of violation messages (empty when everything is fine)."""
    violations: list[str] = []
    lfs_paths = _lfs_tracked_paths(repo_root, files)

    for rel_path in files:
        abs_path = repo_root / rel_path
        if not abs_path.is_file() or abs_path.is_symlink():
            continue

        posix = rel_path.as_posix()
        suffix = rel_path.suffix.lower()
        is_lfs = posix in lfs_paths
        size = _effective_byte_size(rel_path, abs_path, is_lfs=is_lfs, repo_root=repo_root)

        if size > max_file_bytes:
            violations.append(
                f"{posix}: {_human_bytes(size)} exceeds the generic file cap "
                f"of {_human_bytes(max_file_bytes)}.  Use Git LFS for large "
                "binary assets (declare the pattern in .gitattributes with "
                "'filter=lfs')."
            )
            continue

        if suffix in TEXT_EXTENSIONS and size > max_text_bytes:
            violations.append(
                f"{posix}: {_human_bytes(size)} exceeds the text file cap "
                f"of {_human_bytes(max_text_bytes)}.  Split the file or "
                "move generated content out of the repo."
            )

        if suffix == ".py" and any(posix.startswith(d) for d in PY_DIRS):
            try:
                with abs_path.open("rb") as fh:
                    line_count = sum(1 for _ in fh)
            except OSError as exc:  # pragma: no cover - extremely defensive
                violations.append(f"{posix}: could not read for line count: {exc}")
                continue
            if line_count > max_py_lines:
                violations.append(
                    f"{posix}: {line_count} lines exceeds the Python module "
                    f"line cap of {max_py_lines}.  Split into smaller "
                    "modules grouped by responsibility."
                )

    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--max-py-lines",
        type=int,
        default=DEFAULT_MAX_PY_LINES,
        help=f"Python source line cap (default: {DEFAULT_MAX_PY_LINES})",
    )
    parser.add_argument(
        "--max-text-bytes",
        type=int,
        default=DEFAULT_MAX_TEXT_BYTES,
        help=f"Text file byte cap (default: {DEFAULT_MAX_TEXT_BYTES})",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Generic file byte cap (default: {DEFAULT_MAX_FILE_BYTES})",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    files = _git_tracked_files(repo_root)
    violations = _check(
        files,
        repo_root,
        max_py_lines=args.max_py_lines,
        max_text_bytes=args.max_text_bytes,
        max_file_bytes=args.max_file_bytes,
    )

    if violations:
        print("Large-file check FAILED.  The following tracked files are over the limit:")
        for line in violations:
            print(f"  - {line}")
        print()
        print(
            "If a file genuinely needs to be this large, raise the relevant "
            "threshold in scripts/check_file_sizes.py with a brief rationale "
            "in the commit message."
        )
        return 1

    print(
        f"Large-file check OK ({len(files)} tracked files; caps: "
        f".py <= {args.max_py_lines} lines, "
        f"text <= {_human_bytes(args.max_text_bytes)}, "
        f"any <= {_human_bytes(args.max_file_bytes)})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
