"""SentinelLite laboratory-only encrypted file quarantine.

Not a production malware containment boundary. No process handling here.
"""

import hashlib
import json
import ntpath
import os
import secrets
from pathlib import Path

import win32crypt

from response.safety import LAB_ROOT, UnsafeTarget, inspect_candidate

MAX_LAB_BYTES = 1024 * 1024


class QuarantineError(RuntimeError):
    """A laboratory quarantine operation was refused or failed."""


def _lab_and_vault(lab_root):
    lab = Path(lab_root)
    if not lab.is_dir() or lab.is_symlink() or lab.is_junction():
        raise QuarantineError("Invalid lab directory")
    lab = lab.resolve(strict=True)
    vault = lab.parent / "vault"
    if vault.is_symlink() or vault.is_junction():
        raise QuarantineError("Quarantine vault cannot be a link")
    vault.mkdir(exist_ok=True)
    return lab, vault.resolve(strict=True)


def _record_paths(vault, item_id):
    if not isinstance(item_id, str) or len(item_id) != 32 or any(
        c not in "0123456789abcdef" for c in item_id
    ):
        raise QuarantineError("Invalid quarantine ID")
    return vault / f"{item_id}.bin", vault / f"{item_id}.json"


def quarantine_lab_file(target, *, approve=False, lab_root=LAB_ROOT):
    """Encrypt and remove an explicitly approved harmless lab sample."""
    if approve is not True:
        raise QuarantineError("Explicit approval required")

    lab, vault = _lab_and_vault(lab_root)
    try:
        candidate = inspect_candidate(target, lab_root=lab)
    except UnsafeTarget as exc:
        raise QuarantineError(str(exc)) from exc
    source = candidate.path
    if source.parent != lab:
        raise QuarantineError("Only files directly inside the lab are supported")
    if candidate.size > MAX_LAB_BYTES:
        raise QuarantineError("Lab files must be at most 1 MiB")

    original = source.read_bytes()
    original_digest = hashlib.sha256(original).hexdigest()
    encrypted = win32crypt.CryptProtectData(
        original, "SentinelLite lab sample", None, None, None, 0
    )
    item_id = secrets.token_hex(16)
    ciphertext, metadata = _record_paths(vault, item_id)

    # Never overwrite an existing quarantine item.
    with ciphertext.open("xb") as handle:
        handle.write(encrypted)
        handle.flush()
        os.fsync(handle.fileno())

    record = {
        "id": item_id,
        "filename": source.name,
        "sha256": original_digest,
        "size": len(original),
    }
    try:
        with metadata.open("x", encoding="utf-8") as handle:
            json.dump(record, handle)
            handle.flush()
            os.fsync(handle.fileno())

        # Lab-only recheck. Not a race-free identity guarantee.
        again = inspect_candidate(source, lab_root=lab)
        if again.size != len(original) or hashlib.sha256(source.read_bytes()).hexdigest() != original_digest:
            raise QuarantineError("Source changed during inspection")
        source.unlink()
    except Exception:
        metadata.unlink(missing_ok=True)
        ciphertext.unlink(missing_ok=True)
        raise

    return item_id


def restore_lab_file(item_id, *, approve=False, lab_root=LAB_ROOT):
    """Verify and restore a quarantined lab sample without overwriting."""
    if approve is not True:
        raise QuarantineError("Explicit approval required")

    lab, vault = _lab_and_vault(lab_root)
    ciphertext, metadata = _record_paths(vault, item_id)
    if not ciphertext.is_file() or not metadata.is_file():
        raise QuarantineError("Quarantine item is missing")
    if ciphertext.is_symlink() or metadata.is_symlink():
        raise QuarantineError("Linked quarantine item refused")

    record = json.loads(metadata.read_text(encoding="utf-8"))
    filename = record.get("filename")
    if (
        record.get("id") != item_id
        or not isinstance(filename, str)
        or filename in {"", ".", ".."}
        or Path(filename).name != filename
        or "/" in filename
        or "\\" in filename
        or ":" in filename
        or ntpath.isreserved(filename)
    ):
        raise QuarantineError("Invalid quarantine metadata")

    destination = lab / filename
    if destination.exists() or destination.is_symlink():
        raise QuarantineError("Restoration refused: destination exists")

    try:
        _, original = win32crypt.CryptUnprotectData(
            ciphertext.read_bytes(), None, None, None, 0
        )
    except Exception as exc:
        raise QuarantineError("Decryption or integrity check failed") from exc

    if (
        hashlib.sha256(original).hexdigest() != record.get("sha256")
        or len(original) != record.get("size")
    ):
        raise QuarantineError("Restored data did not match recorded hash")

    with destination.open("xb") as handle:
        handle.write(original)
        handle.flush()
        os.fsync(handle.fileno())

    ciphertext.unlink()
    metadata.unlink()
    return destination
