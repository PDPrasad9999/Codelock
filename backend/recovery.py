"""Automated backup recovery and SHA-256 cryptographic integrity verifier."""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

from .config import (
    BASELINE_DIR,
    SANDBOX_DIR,
    SUBDIRS,
    SUSPICIOUS_EXTENSIONS,
    assert_inside_baseline,
    assert_inside_sandbox,
)
from .crypto_utils import compute_sha256
from .database import Database, utc_now_iso
from .detection import DetectionEngine
from .monitor import SandboxMonitor
from .simulator import SimulationController


def execute_recovery(
    db: Database,
    detector: DetectionEngine,
    monitor: SandboxMonitor,
    simulator: SimulationController,
) -> dict[str, Any]:
    """Stop active simulation, restore from `./snapshots/baseline/`, and verify SHA-256."""
    t0 = time.perf_counter()

    # Transition to RECOVERING and halt any running burst immediately
    monitor.set_system_status("RECOVERING")
    monitor.on_broadcast({
        "type": "recovery_status",
        "state": "recovering",
        "system_status": "RECOVERING",
        "message": "Halting active activity and restoring baseline snapshot with SHA-256 verification...",
    })

    simulator.stop_active(timeout=3.0)
    monitor.set_suppressed(True)

    verification_rows: list[dict[str, Any]] = []
    restored_paths: set[str] = set()
    files_restored = 0
    artifacts_removed = 0
    hashes_matched = 0
    hashes_mismatched = 0

    try:
        baseline_rows = db.get_baseline_files()
        baseline_map = {r["rel_path"]: r for r in baseline_rows}

        # Step 1: Identify compromised/locked variants before cleanup for the audit table
        locked_hash_by_baseline: dict[str, tuple[str, str]] = {}
        extra_artifacts: list[Path] = []
        for path in sorted(SANDBOX_DIR.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            assert_inside_sandbox(path)
            if not path.is_file():
                continue
            rel = path.relative_to(SANDBOX_DIR).as_posix()
            if rel in baseline_map:
                continue
            matched_base = None
            for ext in SUSPICIOUS_EXTENSIONS:
                if rel.endswith(ext):
                    candidate = rel[: -len(ext)]
                    if candidate in baseline_map:
                        matched_base = candidate
                        break
            if matched_base:
                try:
                    locked_hash_by_baseline[matched_base] = (rel, compute_sha256(path))
                except OSError:
                    locked_hash_by_baseline[matched_base] = (rel, "UNREADABLE")
            extra_artifacts.append(path)

        # Step 2: Capture "before" state, restore from baseline, verify SHA-256 "after"
        for meta in baseline_rows:
            rel_path = meta["rel_path"]
            baseline_sha = meta["sha256"]
            src = assert_inside_baseline(BASELINE_DIR / rel_path)
            dst = assert_inside_sandbox(SANDBOX_DIR / rel_path)
            dst.parent.mkdir(parents=True, exist_ok=True)

            before_status = "UNMODIFIED"
            before_sha: str | None = None
            action = "VERIFIED"

            if rel_path in locked_hash_by_baseline:
                _, before_sha = locked_hash_by_baseline[rel_path]
                before_status = "ENCRYPTED"
                shutil.copy2(src, dst)
                action = "RESTORED"
                files_restored += 1
                restored_paths.add(rel_path)
            elif not dst.exists():
                before_sha = None
                before_status = "MISSING"
                shutil.copy2(src, dst)
                action = "RESTORED"
                files_restored += 1
                restored_paths.add(rel_path)
            else:
                try:
                    before_sha = compute_sha256(dst)
                except OSError:
                    before_sha = "UNREADABLE"
                if before_sha != baseline_sha:
                    before_status = "MODIFIED"
                    shutil.copy2(src, dst)
                    action = "RESTORED"
                    files_restored += 1
                    restored_paths.add(rel_path)

            # Cryptographic post-restore SHA-256 verification
            after_sha = compute_sha256(dst) if dst.exists() else None
            is_match = after_sha == baseline_sha
            if is_match:
                hashes_matched += 1
            else:
                hashes_mismatched += 1

            verification_rows.append({
                "rel_path": rel_path,
                "folder": meta["folder"],
                "filename": meta["filename"],
                "before_status": before_status,
                "before_sha256": before_sha,
                "baseline_sha256": baseline_sha,
                "current_sha256": after_sha,
                "action": action,
                "match_status": "MATCHED" if is_match else "MISMATCH",
            })

        # Step 3: Remove `.locked` artifacts, ransom notes, and non-baseline extra files
        for artifact in extra_artifacts:
            assert_inside_sandbox(artifact)
            if artifact.exists():
                artifact.unlink(missing_ok=True)
                artifacts_removed += 1

        # Clean up any empty subdirectories created outside core 4
        for directory in sorted(SANDBOX_DIR.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            assert_inside_sandbox(directory)
            if directory.is_dir():
                rel_dir = directory.relative_to(SANDBOX_DIR).as_posix()
                if rel_dir not in SUBDIRS:
                    try:
                        directory.rmdir()
                    except OSError:
                        pass

        # Drain watchdog events emitted while restoring
        time.sleep(0.25)

        total_baseline = len(baseline_rows)
        success_rate = round((hashes_matched / total_baseline) * 100.0, 2) if total_baseline else 100.0
        recovery_time_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        summary: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "total_baseline_files": total_baseline,
            "files_restored": files_restored,
            "artifacts_removed": artifacts_removed,
            "hashes_matched": hashes_matched,
            "hashes_mismatched": hashes_mismatched,
            "recovery_time_ms": recovery_time_ms,
            "success_rate": success_rate,
            "files": verification_rows,
        }

        db.insert_recovery_log(summary)
        db.update_last_ransomware_recovery(success_rate)

        # Log an informational recovery alert
        recovery_alert = {
            "timestamp": utc_now_iso(),
            "severity_score": 0.0,
            "classification": "Normal",
            "title": "RECOVERY COMPLETE: Baseline Restored & SHA-256 Verified",
            "reason": (
                f"Restored {files_restored} compromised file(s), removed {artifacts_removed} artifact(s), "
                f"verified {hashes_matched}/{total_baseline} SHA-256 hashes ({success_rate:.1f}%) in {recovery_time_ms:.0f}ms."
            ),
            "features": {
                "files_restored": files_restored,
                "artifacts_removed": artifacts_removed,
                "recovery_time_ms": recovery_time_ms,
                "hashes_matched": hashes_matched,
            },
            "affected_folder": "all",
        }
        recovery_alert["id"] = db.insert_alert(recovery_alert)

        detector.reset()
        monitor.reload_baseline_cache()
        monitor.mark_restored_paths(restored_paths)
        monitor.reset_alert_state()
    finally:
        monitor.set_suppressed(False)

    monitor.on_broadcast({
        "type": "recovery_complete",
        "system_status": "SECURE",
        "alert": recovery_alert,
        "summary": {
            "timestamp": summary["timestamp"],
            "total_baseline_files": summary["total_baseline_files"],
            "files_restored": summary["files_restored"],
            "artifacts_removed": summary["artifacts_removed"],
            "hashes_matched": summary["hashes_matched"],
            "hashes_mismatched": summary["hashes_mismatched"],
            "recovery_time_ms": summary["recovery_time_ms"],
            "success_rate": summary["success_rate"],
        },
    })
    return summary
