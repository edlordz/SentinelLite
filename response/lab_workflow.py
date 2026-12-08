"""SentinelLite: manual, laboratory-only response integration.

This is a workflow demonstration, NOT real malware remediation.
The managed Python sleeper is independent of the harmless sample file.
Never take a PID or file path directly from a Sysmon alert here.
"""

import argparse
import sys
from pathlib import Path

from response.process_manager import start_lab_process, stop_lab_process
from response.quarantine import quarantine_lab_file, restore_lab_file
from response.safety import LAB_ROOT, UnsafeTarget, inspect_candidate


class LabWorkflowError(RuntimeError):
    """An unsafe or unapproved lab workflow was refused."""


def quarantine_with_lab_process(sample_path, *, approve=False, lab_root=LAB_ROOT):
    """Stop an owned test process, then quarantine a separate benign lab file.

    Both actions require explicit approval. The sample is NOT the process image.
    """
    if approve is not True:
        raise LabWorkflowError("Explicit approval required")

    # Validate the file BEFORE launching any process. The quarantine module
    # validates it again immediately before its own file operations.
    try:
        candidate = inspect_candidate(sample_path, lab_root=Path(lab_root))
    except UnsafeTarget as exc:
        raise LabWorkflowError(str(exc)) from exc

    lab_process = start_lab_process()
    try:
        stopped = stop_lab_process(lab_process, approve=True)
        if not stopped:
            raise LabWorkflowError("Managed lab process exited before response")

        return quarantine_lab_file(
            candidate.path, approve=True, lab_root=Path(lab_root)
        )
    finally:
        # No unattended sleeper should remain after error or completion.
        if lab_process.handle.poll() is None:
            lab_process.handle.terminate()
            lab_process.handle.wait(timeout=5)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="SentinelLite manual quarantine laboratory demo"
    )
    subparsers = parser.add_subparsers(dest="action", required=True)

    quarantine_parser = subparsers.add_parser("quarantine")
    quarantine_parser.add_argument("--file", required=True, type=Path)

    restore_parser = subparsers.add_parser("restore")
    restore_parser.add_argument("--id", required=True)

    args = parser.parse_args(argv)

    try:
        if args.action == "quarantine":
            print("LAB DEMO ONLY: stops a disposable Python sleeper.")
            print("The selected text file is unrelated to the sleeper process.")
            print(f"Selected sample: {args.file}")
            confirmation = input("Type QUARANTINE to authorize: ")
            if confirmation != "QUARANTINE":
                print("Cancelled. No response executed.")
                return 1
            item_id = quarantine_with_lab_process(args.file, approve=True)
            print(f"Quarantined lab sample. Item ID: {item_id}")
            print("Save this ID for restoration.")
        else:
            print(f"Restore lab item: {args.id}")
            confirmation = input("Type RESTORE to authorize: ")
            if confirmation != "RESTORE":
                print("Cancelled. No restoration executed.")
                return 1
            restored = restore_lab_file(args.id, approve=True)
            print(f"Restored lab sample: {restored}")
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Lab response refused or failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
