
"""SentinelLite - Process identity and lab-only response.

This module does not terminate arbitrary system processes.
Only a subprocess launched by start_lab_process() is used
to demonstrate controlled termination.
"""

import os
import subprocess
import sys
from dataclasses import dataclass

import psutil


class ProcessSafetyError(RuntimeError):
    """Process operation failed a safety check."""


@dataclass(frozen=True)
class ProcessSnapshot:
    pid: int
    created_at: float
    executable: str
    name: str


@dataclass(frozen=True)
class LabProcess:
    handle: subprocess.Popen
    snapshot: ProcessSnapshot


def inspect_process(pid: int) -> ProcessSnapshot:
    """Inspect a process without modifying it."""

    if type(pid) is not int or pid <= 0:
        raise ValueError("PID must be a positive integer")

    try:
        process = psutil.Process(pid)

        with process.oneshot():
            snapshot = ProcessSnapshot(
                pid=pid,
                created_at=process.create_time(),
                executable=process.exe(),
                name=process.name(),
            )

        if not process.is_running():
            raise ProcessSafetyError(
                "Process exited or its PID was reused"
            )

        return snapshot

    except (
        psutil.NoSuchProcess,
        psutil.ZombieProcess,
        psutil.AccessDenied,
    ) as exc:
        raise ProcessSafetyError(
            "Cannot safely inspect this process"
        ) from exc


def start_lab_process() -> LabProcess:
    """Start a harmless, temporary Python subprocess."""

    handle = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time; time.sleep(120)",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        return LabProcess(
            handle=handle,
            snapshot=inspect_process(handle.pid),
        )
    except Exception:
        handle.terminate()
        handle.wait(timeout=5)
        raise


def stop_lab_process(
    lab: LabProcess,
    *,
    approve: bool = False,
) -> bool:
    """Stop only the retained, explicitly approved lab process."""

    if approve is not True:
        raise ProcessSafetyError(
            "Explicit manual approval required"
        )

    if not isinstance(lab, LabProcess):
        raise ProcessSafetyError(
            "Only a managed lab process is supported"
        )

    if lab.handle.poll() is not None:
        return False

    current = inspect_process(lab.handle.pid)

    if (
        current.pid != lab.snapshot.pid
        or abs(
            current.created_at - lab.snapshot.created_at
        ) > 0.01
        or os.path.normcase(current.executable)
        != os.path.normcase(lab.snapshot.executable)
    ):
        raise ProcessSafetyError(
            "Process identity changed; termination refused"
        )

    # Use the retained subprocess handle rather than
    # looking up an arbitrary PID for termination.
    try:
        lab.handle.terminate()
        lab.handle.wait(timeout=5)
    except (
        OSError,
        subprocess.TimeoutExpired,
    ) as exc:
        raise ProcessSafetyError(
            "Lab process could not be stopped safely"
        ) from exc

    return True
