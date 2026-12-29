"""Real-time watchdog filesystem monitor and blast-radius state tracker."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Callable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .config import (
    RANSOM_NOTE_PREFIX,
    SANDBOX_DIR,
    SUBDIRS,
    SUSPICIOUS_EXTENSIONS,
    assert_inside_sandbox,
)
from .crypto_utils import compute_file_entropy, compute_sha256
from .database import Database, utc_now_iso
from .detection import DetectionEngine, ScoringResult, WindowEvent


class _SandboxEventHandler(FileSystemEventHandler):
    def __init__(self, monitor: "SandboxMonitor") -> None:
        super().__init__()
        self.monitor = monitor

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.handle_fs_event("created", event.src_path, None)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.handle_fs_event("modified", event.src_path, None)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.handle_fs_event("deleted", event.src_path, None)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.monitor.handle_fs_event("moved", event.src_path, getattr(event, "dest_path", None))


class SandboxMonitor:
    """Monitors `./sandbox/` using watchdog and maintains live blast-radius telemetry."""

    def __init__(
        self,
        db: Database,
        detector: DetectionEngine,
        on_broadcast: Callable[[dict[str, Any]], None],
    ) -> None:
        self.db = db
        self.detector = detector
        self.on_broadcast = on_broadcast

        self._observer: Observer | None = None
        self._suppress = False
        self._lock = threading.RLock()
        self._system_status = "SECURE"  # SECURE | ELEVATED | CRITICAL – ATTACK DETECTED | RECOVERING
        self._last_alert_ts = 0.0
        self._last_alert_class = "Normal"
        self._restored_paths: set[str] = set()
        self._event_counter_window: list[float] = []

        # Cache of baseline hashes & entropy for O(1) lookup
        self._baseline_map: dict[str, dict[str, Any]] = {}
        self._last_entropy_map: dict[str, float] = {}
        self.reload_baseline_cache()

        # Optional hook for active simulation run telemetry tracking
        self._sim_metrics_callback: Callable[[dict[str, Any], ScoringResult], None] | None = None
        # Optional hook triggered when a ransomware burst or critical-folder attack demands containment
        self._on_threat_callback: Callable[[dict[str, Any], ScoringResult], None] | None = None

    def set_threat_callback(
        self, cb: Callable[[dict[str, Any], ScoringResult], None] | None
    ) -> None:
        with self._lock:
            self._on_threat_callback = cb

    def reload_baseline_cache(self) -> None:
        rows = self.db.get_baseline_files()
        with self._lock:
            self._baseline_map = {r["rel_path"]: r for r in rows}
            self._last_entropy_map = {r["rel_path"]: r["baseline_entropy"] for r in rows}

    def set_sim_metrics_callback(
        self, cb: Callable[[dict[str, Any], ScoringResult], None] | None
    ) -> None:
        with self._lock:
            self._sim_metrics_callback = cb

    def set_suppressed(self, suppressed: bool) -> None:
        with self._lock:
            self._suppress = suppressed

    def set_system_status(self, status: str) -> None:
        with self._lock:
            self._system_status = status

    def mark_restored_paths(self, paths: set[str]) -> None:
        with self._lock:
            self._restored_paths = set(paths)

    def clear_restored_paths(self) -> None:
        with self._lock:
            self._restored_paths.clear()

    def get_system_status(self) -> str:
        with self._lock:
            return self._system_status

    def start(self) -> None:
        if self._observer is not None:
            return
        handler = _SandboxEventHandler(self)
        observer = Observer()
        observer.schedule(handler, str(SANDBOX_DIR), recursive=True)
        observer.start()
        self._observer = observer

    def stop(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=3.0)
            self._observer = None

    def _to_rel_path(self, raw_path: str | None) -> str | None:
        if not raw_path:
            return None
        try:
            resolved = assert_inside_sandbox(Path(raw_path))
            return resolved.relative_to(SANDBOX_DIR).as_posix()
        except ValueError:
            return None

    def handle_fs_event(self, event_type: str, src_path: str, dest_path: str | None) -> None:
        with self._lock:
            if self._suppress:
                return

        rel_path = self._to_rel_path(src_path)
        if not rel_path:
            return
        dest_rel_path = self._to_rel_path(dest_path) if dest_path else None

        active_rel = dest_rel_path or rel_path
        folder = active_rel.split("/")[0] if "/" in active_rel else "root"

        ext_before = Path(rel_path).suffix.lower()
        ext_after = Path(dest_rel_path).suffix.lower() if dest_rel_path else ext_before
        extension_changed = bool(dest_rel_path and ext_after != ext_before)
        suspicious_ext = ext_after in SUSPICIOUS_EXTENSIONS
        filename = Path(active_rel).name
        is_ransom_note = filename.startswith(RANSOM_NOTE_PREFIX)

        # Compute Shannon entropy and delta relative to baseline / previous state
        entropy: float | None = None
        entropy_delta = 0.0
        target_file = SANDBOX_DIR / active_rel

        if event_type in ("created", "modified", "moved") and target_file.exists():
            try:
                entropy = compute_file_entropy(target_file)
            except OSError:
                entropy = None

            if entropy is not None:
                with self._lock:
                    base_info = self._baseline_map.get(rel_path) or self._baseline_map.get(active_rel)
                    prev_entropy = (
                        base_info["baseline_entropy"]
                        if base_info is not None
                        else self._last_entropy_map.get(rel_path, entropy)
                    )
                    self._last_entropy_map[active_rel] = entropy
                entropy_delta = round(entropy - prev_entropy, 4)

        now_mono = time.monotonic()
        win_event = WindowEvent(
            ts=now_mono,
            event_type=event_type,
            rel_path=active_rel,
            folder=folder,
            entropy_delta=max(0.0, entropy_delta),
            suspicious_ext=suspicious_ext,
            is_ransom_note=is_ransom_note,
            extension_changed=extension_changed,
            ext_after=ext_after,
        )

        scoring = self.detector.record_and_score(win_event)

        # Clear "restored" badge on files touched after recovery
        with self._lock:
            self._restored_paths.discard(rel_path)
            if dest_rel_path:
                self._restored_paths.discard(dest_rel_path)
            if self._system_status != "RECOVERING":
                if scoring.classification == "Ransomware-Like":
                    self._system_status = "CRITICAL – ATTACK DETECTED"
                elif scoring.classification == "Suspicious":
                    self._system_status = "ELEVATED"
                else:
                    self._system_status = "SECURE"
            self._event_counter_window.append(now_mono)
            cutoff = now_mono - 60.0
            self._event_counter_window = [t for t in self._event_counter_window if t >= cutoff]
            sim_cb = self._sim_metrics_callback

        details_parts = [event_type.upper()]
        if extension_changed:
            details_parts.append(f"{ext_before or '(none)'} → {ext_after or '(none)'}")
        if entropy is not None:
            details_parts.append(f"H={entropy:.2f} (Δ{entropy_delta:+.2f})")
        if is_ransom_note:
            details_parts.append("Ransom-note artifact")

        event_record = {
            "timestamp": utc_now_iso(),
            "event_type": event_type,
            "rel_path": rel_path,
            "dest_rel_path": dest_rel_path,
            "folder": folder,
            "extension_before": ext_before,
            "extension_after": ext_after,
            "entropy": entropy,
            "entropy_delta": round(entropy_delta, 3) if entropy is not None else 0.0,
            "severity_score": scoring.severity_score,
            "classification": scoring.classification,
            "details": " · ".join(details_parts),
        }
        event_record["id"] = self.db.insert_event(event_record)

        if sim_cb is not None:
            sim_cb(event_record, scoring)

        with self._lock:
            threat_cb = self._on_threat_callback
        if threat_cb is not None and scoring.classification == "Ransomware-Like":
            threat_cb(event_record, scoring)

        # Emit explainable alert when Suspicious or Ransomware-Like (rate-limited for clarity)
        emitted_alert: dict[str, Any] | None = None
        should_alert = False
        with self._lock:
            if scoring.classification == "Ransomware-Like":
                if self._last_alert_class != "Ransomware-Like" or (now_mono - self._last_alert_ts) >= 0.65:
                    should_alert = True
            elif scoring.classification == "Suspicious":
                if self._last_alert_class == "Normal" or (now_mono - self._last_alert_ts) >= 1.5:
                    should_alert = True
            if should_alert:
                self._last_alert_ts = now_mono
                self._last_alert_class = scoring.classification

        if should_alert:
            reason = " + ".join(scoring.reasons) if scoring.reasons else "Anomalous file activity detected inside sandbox."
            title = (
                "CRITICAL: Ransomware-Like Encryption Burst Detected"
                if scoring.classification == "Ransomware-Like"
                else "ELEVATED: Suspicious File Burst Activity"
            )
            emitted_alert = {
                "timestamp": utc_now_iso(),
                "severity_score": scoring.severity_score,
                "classification": scoring.classification,
                "title": title,
                "reason": reason,
                "features": scoring.features,
                "affected_folder": folder,
            }
            emitted_alert["id"] = self.db.insert_alert(emitted_alert)

        self.on_broadcast({
            "type": "event",
            "event": event_record,
            "alert": emitted_alert,
            "scoring": {
                "severity_score": scoring.severity_score,
                "classification": scoring.classification,
                "features": scoring.features,
                "factor_breakdown": scoring.factor_breakdown,
                "reasons": scoring.reasons,
            },
            "system_status": self.get_system_status(),
        })

    def reset_alert_state(self) -> None:
        with self._lock:
            self._last_alert_ts = 0.0
            self._last_alert_class = "Normal"
            self._system_status = "SECURE"

    def inspect_blast_radius(self) -> dict[str, Any]:
        """Compare live `./sandbox/` files against trusted SQLite baseline hashes."""
        with self._lock:
            baseline_rows = list(self._baseline_map.values())
            restored_paths = set(self._restored_paths)

        disk_files: dict[str, Path] = {}
        for p in SANDBOX_DIR.rglob("*"):
            if p.is_file():
                rel = p.relative_to(SANDBOX_DIR).as_posix()
                disk_files[rel] = p

        # Map locked variants (e.g. "finance/q1.csv.locked" -> "finance/q1.csv")
        locked_for_baseline: dict[str, str] = {}
        extra_files: list[dict[str, Any]] = []
        baseline_rel_set = {r["rel_path"] for r in baseline_rows}

        for rel, path in sorted(disk_files.items()):
            if rel in baseline_rel_set:
                continue
            matched_base = None
            for ext in SUSPICIOUS_EXTENSIONS:
                if rel.endswith(ext):
                    candidate = rel[: -len(ext)]
                    if candidate in baseline_rel_set:
                        matched_base = candidate
                        break
            if matched_base:
                locked_for_baseline[matched_base] = rel
            else:
                folder = rel.split("/")[0] if "/" in rel else "root"
                name = path.name
                is_note = name.startswith(RANSOM_NOTE_PREFIX)
                is_suspicious = path.suffix.lower() in SUSPICIOUS_EXTENSIONS or is_note
                try:
                    cur_entropy = compute_file_entropy(path)
                    size_bytes = path.stat().st_size
                except OSError:
                    cur_entropy = 0.0
                    size_bytes = 0
                extra_files.append({
                    "rel_path": rel,
                    "folder": folder,
                    "filename": name,
                    "extension": path.suffix.lower(),
                    "status": "Encrypted/Locked" if is_suspicious else "Created",
                    "baseline_sha256": None,
                    "current_sha256": None,
                    "baseline_entropy": None,
                    "current_entropy": cur_entropy,
                    "entropy_delta": None,
                    "size_bytes": size_bytes,
                    "is_artifact": is_suspicious,
                })

        files_report: list[dict[str, Any]] = []
        folder_stats: dict[str, dict[str, int]] = {
            sub: {
                "total": 0,
                "trusted": 0,
                "modified": 0,
                "encrypted": 0,
                "deleted": 0,
                "restored": 0,
            }
            for sub in SUBDIRS
        }

        trusted_count = 0
        modified_count = 0
        encrypted_count = 0
        deleted_count = 0
        restored_count = 0

        for meta in baseline_rows:
            rel = meta["rel_path"]
            folder = meta["folder"]
            if folder not in folder_stats:
                folder_stats[folder] = {
                    "total": 0, "trusted": 0, "modified": 0, "encrypted": 0, "deleted": 0, "restored": 0
                }
            folder_stats[folder]["total"] += 1

            disk_path = disk_files.get(rel)
            locked_rel = locked_for_baseline.get(rel)

            cur_sha: str | None = None
            cur_entropy: float | None = None
            size_bytes = meta["size_bytes"]
            status = "Trusted"

            if locked_rel is not None:
                status = "Encrypted/Locked"
                locked_path = disk_files[locked_rel]
                try:
                    cur_sha = compute_sha256(locked_path)
                    cur_entropy = compute_file_entropy(locked_path)
                    size_bytes = locked_path.stat().st_size
                except OSError:
                    cur_sha = "UNREADABLE"
                encrypted_count += 1
                folder_stats[folder]["encrypted"] += 1
            elif disk_path is None:
                status = "Deleted"
                deleted_count += 1
                folder_stats[folder]["deleted"] += 1
            else:
                try:
                    cur_sha = compute_sha256(disk_path)
                    cur_entropy = compute_file_entropy(disk_path)
                    size_bytes = disk_path.stat().st_size
                except OSError:
                    cur_sha = "UNREADABLE"
                if cur_sha == meta["sha256"]:
                    if rel in restored_paths:
                        status = "Restored"
                        restored_count += 1
                        folder_stats[folder]["restored"] += 1
                    else:
                        status = "Trusted"
                        trusted_count += 1
                        folder_stats[folder]["trusted"] += 1
                else:
                    # Check if modified in place with huge entropy jump
                    if cur_entropy is not None and (cur_entropy - meta["baseline_entropy"]) >= 1.8:
                        status = "Encrypted/Locked"
                        encrypted_count += 1
                        folder_stats[folder]["encrypted"] += 1
                    else:
                        status = "Modified"
                        modified_count += 1
                        folder_stats[folder]["modified"] += 1

            entropy_delta = (
                round(cur_entropy - meta["baseline_entropy"], 3)
                if cur_entropy is not None
                else None
            )

            files_report.append({
                "rel_path": rel,
                "active_path": locked_rel or rel,
                "folder": folder,
                "filename": meta["filename"],
                "extension": meta["extension"],
                "status": status,
                "baseline_sha256": meta["sha256"],
                "current_sha256": cur_sha,
                "baseline_entropy": meta["baseline_entropy"],
                "current_entropy": cur_entropy,
                "entropy_delta": entropy_delta,
                "size_bytes": size_bytes,
                "is_artifact": False,
            })

        total_baseline = len(baseline_rows)
        hashes_matched = trusted_count + restored_count
        integrity_pct = round((hashes_matched / total_baseline) * 100.0, 1) if total_baseline else 100.0
        compromised_count = encrypted_count + deleted_count + modified_count

        return {
            "files": files_report,
            "extra_files": extra_files,
            "folders": [
                {"name": name, **stats}
                for name, stats in folder_stats.items()
            ],
            "summary": {
                "total_monitored": total_baseline,
                "hashes_matched": hashes_matched,
                "integrity_pct": integrity_pct,
                "trusted": trusted_count,
                "restored": restored_count,
                "modified": modified_count,
                "encrypted": encrypted_count,
                "deleted": deleted_count,
                "compromised": compromised_count,
                "extra_artifacts": sum(1 for e in extra_files if e["is_artifact"]),
            },
        }
