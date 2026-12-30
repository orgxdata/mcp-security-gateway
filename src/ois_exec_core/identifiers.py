"""
OIS Shared Execution Core v0.2.3-remote-dev — Cross-Platform Identifier, Filename, and Path Jail Validation.

Windows & POSIX compatible:
  - Uses `os.path.normcase()` when comparing resolved jail prefixes so Windows drive-letter
    casing (e.g. `C:\\` vs `c:\\`) never causes false positives or bypasses.
  - Scrubs BOTH POSIX (`/working_dir/...`, `/tmp/...`, `/home/...`) AND Windows
    (`C:\\Users\\...`, `D:\\...`) absolute paths from external responses and logs.
"""

from __future__ import annotations

import os
from pathlib import Path
import re


SAFE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
SAFE_FILENAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class IdentifierValidationError(ValueError):
    """Raised when an execution, artifact, request, or resource identifier is invalid."""


class PathBoundaryError(ValueError):
    """Raised when a relative path attempts traversal or symlink escape outside a jail root."""


def validate_safe_id(value: str, field_name: str = "identifier") -> str:
    if not isinstance(value, str):
        raise IdentifierValidationError(f"INVALID_IDENTIFIER: '{field_name}' must be a string.")
    if "\x00" in value or "/" in value or "\\" in value or ".." in value or "%2e" in value.lower() or "%2f" in value.lower():
        raise IdentifierValidationError(f"INVALID_IDENTIFIER: '{field_name}' contains forbidden path or encoding characters.")
    if not SAFE_ID_PATTERN.match(value):
        raise IdentifierValidationError(
            f"INVALID_IDENTIFIER: '{field_name}' must match ^[A-Za-z0-9][A-Za-z0-9._-]{{1,63}}$ (got '{value[:40]}')."
        )
    return value


def validate_safe_filename(value: str, field_name: str = "filename") -> str:
    if not isinstance(value, str):
        raise IdentifierValidationError(f"INVALID_FILENAME: '{field_name}' must be a string.")
    if "\x00" in value or "/" in value or "\\" in value or ".." in value or "%2e" in value.lower():
        raise IdentifierValidationError(f"INVALID_FILENAME: '{field_name}' contains forbidden path characters.")
    if not SAFE_FILENAME_PATTERN.match(value):
        raise IdentifierValidationError(
            f"INVALID_FILENAME: '{field_name}' must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$."
        )
    return value


def _is_within_root(resolved: Path, root_real: Path) -> bool:
    root_norm = os.path.normcase(str(root_real))
    res_norm = os.path.normcase(str(resolved))
    return res_norm == root_norm or res_norm.startswith(root_norm + os.sep)


def resolve_jailed_path(root: Path, relpath: str, *, allow_root: bool = False) -> Path:
    """
    Cross-platform workspace path jail rejecting absolute paths, drive prefixes, backslashes,
    traversal sequences, URL-encoded dots, and ancestor/target symlink escapes.
    """
    if not isinstance(relpath, str):
        raise PathBoundaryError("PATH_TRAVERSAL_REJECTED: path must be a string.")
    if "\x00" in relpath or "\\" in relpath:
        raise PathBoundaryError("PATH_TRAVERSAL_REJECTED: forbidden control or backslash character.")
    if not relpath:
        if allow_root:
            return Path(os.path.realpath(str(root)))
        raise PathBoundaryError("PATH_TRAVERSAL_REJECTED: empty path is not permitted.")
    if (
        relpath.startswith("/")
        or re.match(r"^[A-Za-z]:", relpath)
        or ".." in relpath.split("/")
        or ".." in relpath
        or "%2e" in relpath.lower()
        or "%2f" in relpath.lower()
    ):
        raise PathBoundaryError("PATH_TRAVERSAL_REJECTED: traversal or absolute path rejected.")

    root_real = Path(os.path.realpath(str(root)))
    candidate = root_real / relpath

    current = root_real
    for part in Path(relpath).parts:
        if part in ("", ".", ".."):
            raise PathBoundaryError("PATH_TRAVERSAL_REJECTED: invalid path segment.")
        current = current / part
        if current.is_symlink():
            link_target = Path(os.path.realpath(str(current)))
            if not _is_within_root(link_target, root_real):
                raise PathBoundaryError("SYMLINK_ESCAPE_REJECTED: symlink resolves outside workspace jail.")

    resolved = Path(os.path.realpath(str(candidate)))
    if not _is_within_root(resolved, root_real):
        raise PathBoundaryError("WORKSPACE_ESCAPE_REJECTED: resolved path escapes workspace jail.")
    if not allow_root and os.path.normcase(str(resolved)) == os.path.normcase(str(root_real)):
        raise PathBoundaryError("WORKSPACE_ESCAPE_REJECTED: path cannot target jail root directly.")
    return resolved


def scrub_internal_paths(text: str, workspace_root: Path | None = None) -> str:
    """Remove internal POSIX and Windows host filesystem paths from externally visible text."""
    out = text
    if workspace_root is not None:
        for candidate in (str(workspace_root), str(workspace_root.resolve())):
            if candidate:
                out = out.replace(candidate, "<workspace>")
    out = re.sub(r"/(?:working_dir|tmp|var|home|Users)/[^\s'\",}\]]+", "<internal_path_redacted>", out)
    out = re.sub(r"[A-Za-z]:\\[^\s'\",}\]]+", "<internal_path_redacted>", out)
    return out
