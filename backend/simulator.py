"""Controlled ransomware and legitimate bulk-operation simulators (sandbox-only)."""

from __future__ import annotations

import os
import random
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import RANSOM_NOTE_PREFIX, SANDBOX_DIR, assert_inside_sandbox
from .database import Database, utc_now_iso
from .detection import DetectionEngine, ScoringResult
from .monitor import SandboxMonitor
from .seeder import restore_sandbox_from_baseline


class SimulationController:
    """Runs safe, cancellable simulations strictly inside `./sandbox/`."""

    def __init__(
        self,
        db: Database,
        detector: DetectionEngine,
        monitor: SandboxMonitor,
    ) -> None:
        self.db = db
        self.detector = detector
        self.monitor = monitor
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._active_thread: threading.Thread | None = None
        self._active_mode: str | None = None

    def is_running(self) -> str | None:
        with self._lock:
            if self._active_thread and self._active_thread.is_alive():
                return self._active_mode
            return None

    def stop_active(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        thread = None
        with self._lock:
            thread = self._active_thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)
        with self._lock:
            self._active_thread = None
            self._active_mode = None
        self.monitor.set_sim_metrics_callback(None)

    def signal_stop_nonblocking(self) -> None:
        """Request immediate stop from a watchdog thread without blocking."""
        self._stop_event.set()

    def _start_worker(self, mode: str, target_fn) -> dict[str, Any]:
        # Stop any previously running simulation first
        self.stop_active()
        self._stop_event = threading.Event()
        t = threading.Thread(target=target_fn, name=f"codelock-sim-{mode}", daemon=True)
        with self._lock:
            self._active_thread = t
            self._active_mode = mode
        t.start()
        return {"started": True, "mode": mode}

    def start_legit_bulk(self) -> dict[str, Any]:
        return self._start_worker("legit_bulk", self._run_legit_bulk_worker)

    def start_ransomware(self) -> dict[str, Any]:
        return self._start_worker("ransomware", self._run_ransomware_worker)

    def _run_legit_bulk_worker(self) -> None:
        start_time = time.monotonic()
        peak_severity = 0.0
        max_entropy_delta = 0.0
        max_eps = 0.0
        max_rename_ratio = 0.0
        ext_changes = 0
        files_touched: set[str] = set()
        peak_class = "Normal"
        class_rank = {"Normal": 0, "Suspicious": 1, "Ransomware-Like": 2}

        def capture(event_rec: dict[str, Any], scoring: ScoringResult) -> None:
            nonlocal peak_severity, max_entropy_delta, max_eps, max_rename_ratio, ext_changes, peak_class
            peak_severity = max(peak_severity, scoring.severity_score)
            max_entropy_delta = max(max_entropy_delta, float(scoring.features.get("max_entropy_delta", 0.0)))
            max_eps = max(max_eps, float(scoring.features.get("events_per_sec", 0.0)))
            max_rename_ratio = max(max_rename_ratio, float(scoring.features.get("rename_ratio", 0.0)))
            ext_changes = max(ext_changes, int(scoring.features.get("extension_changes", 0)))
            files_touched.add(event_rec["rel_path"])
            if class_rank.get(scoring.classification, 0) > class_rank.get(peak_class, 0):
                peak_class = scoring.classification

        self.monitor.set_sim_metrics_callback(capture)
        try:
            self.monitor.on_broadcast({
                "type": "simulation_status",
                "mode": "legit_bulk",
                "state": "running",
                "message": "Executing legitimate bulk document update & backup archive inside ./sandbox/",
            })

            # Pick normal text/csv/md/json files across folders for low-entropy edits
            candidates: list[Path] = []
            for p in sorted(SANDBOX_DIR.rglob("*")):
                if p.is_file() and p.suffix.lower() in {".txt", ".csv", ".md", ".json", ".log"}:
                    if not p.name.startswith(RANSOM_NOTE_PREFIX):
                        candidates.append(assert_inside_sandbox(p))

            edit_targets = candidates[:8]
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            for idx, path in enumerate(edit_targets):
                if self._stop_event.is_set():
                    break
                assert_inside_sandbox(path)
                if path.suffix.lower() == ".csv":
                    addition = f"\n2026-12-29,ARCHIVE_SYNC_{idx},Verified,Approved,0,routine_job\n"
                    with path.open("a", encoding="utf-8", errors="ignore") as fh:
                        fh.write(addition)
                elif path.suffix.lower() == ".json":
                    # Append readable comment line? Keep valid JSON by touching harmless note copy below
                    content = path.read_text(encoding="utf-8", errors="ignore")
                    updated = content.replace("\n}", f'  ,"last_synced": "{stamp}"\n}}', 1)
                    if updated == content:
                        updated = content + "\n"
                    path.write_text(updated, encoding="utf-8")
                else:
                    addition = f"\n[Routine Maintenance {stamp}] Scheduled backup verification passed.\n"
                    with path.open("a", encoding="utf-8", errors="ignore") as fh:
                        fh.write(addition)
                time.sleep(0.28)

            # Create legitimate archive copy files in ./sandbox/public/archives/
            archive_dir = assert_inside_sandbox(SANDBOX_DIR / "public" / "archives")
            archive_dir.mkdir(parents=True, exist_ok=True)
            for idx, src in enumerate(edit_targets[:3]):
                if self._stop_event.is_set():
                    break
                dst = assert_inside_sandbox(archive_dir / f"backup_copy_{idx}_{src.name}")
                dst.write_bytes(src.read_bytes())
                time.sleep(0.25)

            # Allow watchdog to flush final events
            time.sleep(0.45)

            if not self._stop_event.is_set():
                duration_ms = round((time.monotonic() - start_time) * 1000.0, 1)
                self.db.insert_simulation_run({
                    "timestamp": utc_now_iso(),
                    "run_type": "legit_bulk",
                    "label": "Live Demo: Legitimate Bulk Update & Archive",
                    "source": "live_run",
                    "ground_truth": "Normal",
                    "predicted_class": peak_class,
                    "peak_severity": round(peak_severity, 1),
                    "max_entropy_delta": round(max_entropy_delta, 3),
                    "events_per_sec": round(max_eps, 2),
                    "rename_ratio": round(max_rename_ratio, 3),
                    "ext_changes": ext_changes,
                    "files_touched": max(len(files_touched), len(edit_targets)),
                    "duration_ms": duration_ms,
                    "recovery_success_rate": 100.0,
                })
                self.monitor.on_broadcast({
                    "type": "simulation_status",
                    "mode": "legit_bulk",
                    "state": "completed",
                    "message": f"Legitimate bulk op finished — Peak severity {peak_severity:.1f}/100 ({peak_class})",
                })
        finally:
            self.monitor.set_sim_metrics_callback(None)
            with self._lock:
                self._active_thread = None
                self._active_mode = None

    def _run_ransomware_worker(self) -> None:
        start_time = time.monotonic()
        peak_severity = 0.0
        max_entropy_delta = 0.0
        max_eps = 0.0
        max_rename_ratio = 0.0
        ext_changes = 0
        files_touched: set[str] = set()
        peak_class = "Normal"
        class_rank = {"Normal": 0, "Suspicious": 1, "Ransomware-Like": 2}

        def capture(event_rec: dict[str, Any], scoring: ScoringResult) -> None:
            nonlocal peak_severity, max_entropy_delta, max_eps, max_rename_ratio, ext_changes, peak_class
            peak_severity = max(peak_severity, scoring.severity_score)
            max_entropy_delta = max(max_entropy_delta, float(scoring.features.get("max_entropy_delta", 0.0)))
            max_eps = max(max_eps, float(scoring.features.get("events_per_sec", 0.0)))
            max_rename_ratio = max(max_rename_ratio, float(scoring.features.get("rename_ratio", 0.0)))
            ext_changes = max(ext_changes, int(scoring.features.get("extension_changes", 0)))
            files_touched.add(event_rec["rel_path"])
            if class_rank.get(scoring.classification, 0) > class_rank.get(peak_class, 0):
                peak_class = scoring.classification

        self.monitor.set_sim_metrics_callback(capture)
        try:
            self.monitor.on_broadcast({
                "type": "simulation_status",
                "mode": "ransomware",
                "state": "running",
                "message": "SAFE SIMULATION: Running ransomware-like burst strictly inside ./sandbox/",
            })

            # Choose target files across finance, hr, engineering, and public (never already .locked)
            by_folder: dict[str, list[Path]] = {"finance": [], "hr": [], "engineering": [], "public": []}
            for p in sorted(SANDBOX_DIR.rglob("*")):
                if not p.is_file():
                    continue
                if p.suffix.lower() == ".locked" or p.name.startswith(RANSOM_NOTE_PREFIX):
                    continue
                rel = p.relative_to(SANDBOX_DIR).as_posix()
                folder = rel.split("/")[0]
                if folder in by_folder and "/archives/" not in rel:
                    by_folder[folder].append(assert_inside_sandbox(p))

            # Select up to 6 files from finance, 5 from hr, 5 from engineering, 3 from public = 19 encryptions
            targets: list[Path] = []
            for folder, limit in [("finance", 6), ("hr", 5), ("engineering", 5), ("public", 3)]:
                pool = by_folder[folder]
                random.shuffle(pool)
                targets.extend(pool[:limit])

            # Pick 2 remaining files in public to simulate deletion of backup/decoy files
            remaining_public = [p for p in by_folder["public"] if p not in targets]
            delete_targets = remaining_public[:2]

            # Leave clearly marked safe simulation ransom notes in finance & hr
            for folder in ("finance", "hr"):
                if self._stop_event.is_set():
                    break
                note_path = assert_inside_sandbox(SANDBOX_DIR / folder / f"{RANSOM_NOTE_PREFIX}DEMO.txt")
                note_path.write_text(
                    "[SAFE HACKATHON SIMULATION - PS 07]\n"
                    "This file simulates a ransom note strictly inside ./sandbox/.\n"
                    "Click 'Recover & Verify (SHA-256)' in CodeLock to restore baseline files.\n",
                    encoding="utf-8",
                )
                time.sleep(0.05)

            # Rapid high-entropy overwrite + .locked rename burst
            encrypted_done = 0
            for path in targets:
                if self._stop_event.is_set():
                    break
                assert_inside_sandbox(path)
                if not path.exists():
                    continue
                payload_size = max(4096, min(32768, path.stat().st_size * 4))
                encrypted_bytes = os.urandom(payload_size)
                path.write_bytes(encrypted_bytes)
                locked_path = assert_inside_sandbox(path.with_name(path.name + ".locked"))
                if locked_path.exists():
                    locked_path.unlink(missing_ok=True)
                path.rename(locked_path)
                encrypted_done += 1
                time.sleep(0.085)

            # Simulate deleting 2 decoy files
            for del_path in delete_targets:
                if self._stop_event.is_set():
                    break
                assert_inside_sandbox(del_path)
                if del_path.exists():
                    del_path.unlink(missing_ok=True)
                time.sleep(0.07)

            time.sleep(0.55)

            duration_ms = round((time.monotonic() - start_time) * 1000.0, 1)
            stopped_early = self._stop_event.is_set()
            if encrypted_done > 0:
                self.db.insert_simulation_run({
                    "timestamp": utc_now_iso(),
                    "run_type": "ransomware",
                    "label": (
                        "Live Demo: Ransomware Burst (Contained Early)"
                        if stopped_early
                        else "Live Demo: Simulated Ransomware Burst"
                    ),
                    "source": "live_run",
                    "ground_truth": "Ransomware-Like",
                    "predicted_class": peak_class,
                    "peak_severity": round(peak_severity, 1),
                    "max_entropy_delta": round(max_entropy_delta, 3),
                    "events_per_sec": round(max_eps, 2),
                    "rename_ratio": round(max_rename_ratio, 3),
                    "ext_changes": max(ext_changes, encrypted_done),
                    "files_touched": max(len(files_touched), encrypted_done + len(delete_targets)),
                    "duration_ms": duration_ms,
                    "recovery_success_rate": None,
                })
                self.monitor.on_broadcast({
                    "type": "simulation_status",
                    "mode": "ransomware",
                    "state": "completed",
                    "message": (
                        f"AUTO-CONTAINED! Stopped attack early after {encrypted_done} locked file(s) — majority of files saved!"
                        if stopped_early
                        else (
                            f"Simulated attack complete ({encrypted_done} files locked, "
                            f"{len(delete_targets)} deleted) — Peak severity {peak_severity:.1f}/100"
                        )
                    ),
                })
        finally:
            self.monitor.set_sim_metrics_callback(None)
            with self._lock:
                self._active_thread = None
                self._active_mode = None

    def reset_sandbox(self) -> dict[str, Any]:
        """Cancel any active simulation and restore `./sandbox/` to a spotless baseline."""
        self.stop_active()
        self.monitor.set_suppressed(True)
        try:
            res = restore_sandbox_from_baseline(self.db)
            self.detector.reset()
            self.monitor.reset_alert_state()
            self.monitor.reload_baseline_cache()
            self.monitor.clear_restored_paths()
            self.db.clear_runtime_logs()
            time.sleep(0.25)  # Let OS drain watchdog queue while still suppressed
        finally:
            self.monitor.set_suppressed(False)

        self.monitor.on_broadcast({
            "type": "reset",
            "system_status": "SECURE",
            "message": "Sandbox reset cleanly to baseline snapshot.",
        })
        return {
            "status": "SECURE",
            **res,
        }
