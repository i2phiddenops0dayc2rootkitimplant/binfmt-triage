"""Path containment checks for user supplied files."""

from pathlib import Path

from .errors import PathEscapeError, UsageError


def ensure_within(root, candidate, *, must_exist=True, kind="file"):
    root_path = Path(root).expanduser().resolve(strict=False)
    if not root_path.is_dir():
        raise UsageError("--root must name an existing directory")

    candidate_path = Path(candidate).expanduser().resolve(strict=False)
    try:
        candidate_path.relative_to(root_path)
    except ValueError:
        raise PathEscapeError("path escapes --root: %s" % Path(candidate).name)

    if must_exist and not candidate_path.exists():
        raise UsageError("path does not exist: %s" % candidate_path.name)
    if kind == "file" and must_exist and not candidate_path.is_file():
        raise UsageError("expected a regular file: %s" % candidate_path.name)
    if kind == "directory" and must_exist and not candidate_path.is_dir():
        raise UsageError("expected a directory: %s" % candidate_path.name)
    return candidate_path
