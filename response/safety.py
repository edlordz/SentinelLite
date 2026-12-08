
"""SentinelLite - Quarantine target safety validation.

Phase 7A: Validation only. No files are moved or deleted.
"""

import os
import stat
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Phase 7A permits only deliberately created lab samples.
LAB_ROOT = PROJECT_ROOT / "data" / "quarantine_lab" / "samples"

MAX_FILE_BYTES = 100 * 1024 * 1024


class UnsafeTarget(ValueError):
    """Raised when a file is not safe to quarantine."""


@dataclass(frozen=True)
class QuarantineCandidate:
    path: Path
    size: int


def inspect_candidate(
    target: str | Path,
    *,
    lab_root: Path = LAB_ROOT,
) -> QuarantineCandidate:
    """Validate a lab file before a future quarantine action.

    This is a preliminary validation gate, not a complete
    security boundary against concurrent filesystem changes.
    """

    root = Path(lab_root)

    if root.is_symlink() or root.is_junction():
        raise UnsafeTarget("Lab directory is a filesystem link")

    if not root.is_dir():
        raise UnsafeTarget("Lab directory does not exist")

    root = root.resolve(strict=True)

    supplied = Path(target)

    if not supplied.is_absolute():
        raise UnsafeTarget("An absolute file path is required")

    requested = Path(os.path.abspath(supplied))

    try:
        relative = requested.relative_to(root)
    except ValueError as exc:
        raise UnsafeTarget(
            "File is outside the authorized lab directory"
        ) from exc

    if not relative.parts or ".." in relative.parts:
        raise UnsafeTarget("Invalid target path")

    # Reject symbolic links and junctions in the path.
    current = root

    for component in relative.parts:
        current = current / component

        if current.is_symlink() or current.is_junction():
            raise UnsafeTarget(
                "Filesystem links are not permitted"
            )

    try:
        resolved = requested.resolve(strict=True)
        file_info = resolved.stat()
    except (OSError, RuntimeError) as exc:
        raise UnsafeTarget(
            "File is missing or cannot be inspected"
        ) from exc

    if not resolved.is_relative_to(root):
        raise UnsafeTarget("File resolves outside the lab")

    if not stat.S_ISREG(file_info.st_mode):
        raise UnsafeTarget("Target must be a regular file")

    if file_info.st_nlink > 1:
        raise UnsafeTarget(
            "Files with multiple hard links are not permitted"
        )

    if file_info.st_size > MAX_FILE_BYTES:
        raise UnsafeTarget("File exceeds the lab size limit")

    return QuarantineCandidate(
        path=resolved,
        size=file_info.st_size,
    )
