"""Strictly read-only real-time watchdog monitor for a user-selected local folder."""

from __future__ import annotations

import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .config import RANSOM_NOTE_PREFIX, SUSPICIOUS_EXTENSIONS
from .crypto_utils import compute_file_entropy
from .database import utc_now_iso
from .detection import DetectionEngine, WindowEvent

SKIP_DIR_NAMES = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "$recycle.bin",
}


class _LocalWatcherHandler(FileSystemEventHandler):
    def __init__(self, watcher: "LocalFolderMonitor") -> None:
        super().__init__()
        self.watcher = watcher

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.watcher.record("created", event.src_path, None)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.watcher.record("modified", event.src_path, None)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.watcher.record("deleted", event.src_path, None)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self.watcher.record("moved", event.src_path, getattr(event, "dest_path", None))


class LocalFolderMonitor:
    """Watches a user-chosen local folder strictly READ-ONLY for create/modify/delete/rename."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._observer: Observer | None = None
        self._watch_path: Path | None = None
        self._detector = DetectionEngine()
        self._events: deque[dict[str, Any]] = deque(maxlen=80)
        self._affected: dict[str, dict[str, Any]] = {}
        self._counts = {"created": 0, "modified": 0, "deleted": 0, "moved": 0}
        self._entropy_cache: dict[str, float] = {}
        self._started_at: str | None = None

    def start(self, path_str: str) -> dict[str, Any]:
        raw = path_str.strip().strip('"').strip("'")
        if not raw:
            raise ValueError("Please enter a valid folder path to monitor.")
        target = Path(raw).expanduser().resolve()
        if not target.exists():
            raise ValueError(f"Folder not found: {target}")
        if not target.is_dir():
            raise ValueError(f"Path is not a folder: {target}")

        self.stop()

        with self._lock:
            self._watch_path = target
            self._detector.reset()
            self._events.clear()
            self._affected.clear()
            self._counts = {"created": 0, "modified": 0, "deleted": 0, "moved": 0}
            self._entropy_cache.clear()
            self._started_at = utc_now_iso()

            handler = _LocalWatcherHandler(self)
            observer = Observer()
            observer.schedule(handler, str(target), recursive=True)
            observer.start()
            self._observer = observer

        return self.status()

    def stop(self) -> dict[str, Any]:
        obs = None
        with self._lock:
            obs = self._observer
            self._observer = None
        if obs is not None:
            obs.stop()
            obs.join(timeout=3.0)
        return self.status()

    def _should_skip(self, rel_path: str) -> bool:
        parts = [p.lower() for p in Path(rel_path).parts]
        return any(p in SKIP_DIR_NAMES for p in parts)

    def record(self, event_type: str, src_path: str, dest_path: str | None) -> None:
        with self._lock:
            root = self._watch_path
        if root is None:
            return

        try:
            src = Path(src_path).resolve()
            rel = src.relative_to(root).as_posix()
        except ValueError:
            return

        if self._should_skip(rel):
            return

        dest_rel = None
        if dest_path:
            try:
                dest_rel = Path(dest_path).resolve().relative_to(root).as_posix()
            except ValueError:
                dest_rel = None

        active_rel = dest_rel or rel
        folder = active_rel.split("/")[0] if "/" in active_rel else "root"
        ext_before = Path(rel).suffix.lower()
        ext_after = Path(dest_rel).suffix.lower() if dest_rel else ext_before
        ext_changed = bool(dest_rel and ext_after != ext_before)
        suspicious_ext = ext_after in SUSPICIOUS_EXTENSIONS
        is_note = Path(active_rel).name.lower().startswith(RANSOM_NOTE_PREFIX.lower()) or (
            "decrypt" in Path(active_rel).name.lower() or "ransom" in Path(active_rel).name.lower()
        )

        entropy = None
        entropy_delta = 0.0
        target_file = root / active_rel
        if event_type in ("created", "modified", "moved") and target_file.exists():
            try:
                if target_file.stat().st_size <= 10 * 1024 * 1024:
                    entropy = compute_file_entropy(target_file)
            except OSError:
                entropy = None
            if entropy is not None:
                with self._lock:
                    prev = self._entropy_cache.get(rel, entropy)
                    self._entropy_cache[active_rel] = entropy
                entropy_delta = max(0.0, round(entropy - prev, 3))

        scoring = self._detector.record_and_score(
            WindowEvent(
                ts=time.monotonic(),
                event_type=event_type,
                rel_path=active_rel,
                folder=folder,
                entropy_delta=entropy_delta,
                suspicious_ext=suspicious_ext,
                is_ransom_note=is_note,
                extension_changed=ext_changed,
                ext_after=ext_after,
            )
        )

        reasons: list[str] = []
        if suspicious_ext:
            reasons.append(f"Suspicious extension ({ext_after})")
        if is_note:
            reasons.append("Possible ransom-note filename")
        if entropy_delta >= 1.5:
            reasons.append(f"Content scrambled (entropy +{entropy_delta:.2f})")
        if event_type == "deleted":
            reasons.append("File deleted")
        elif event_type == "moved":
            reasons.append(f"Renamed from {rel}")

        item_risk = (
            "High"
            if (suspicious_ext or is_note or entropy_delta >= 1.5 or scoring.severity_score >= 65)
            else "Medium"
            if (event_type == "deleted" or ext_changed or scoring.severity_score >= 35)
            else "Low"
        )

        now_iso = utc_now_iso()
        entry = {
            "timestamp": now_iso,
            "action": event_type,
            "rel_path": active_rel,
            "prev_path": rel if dest_rel else None,
            "entropy": entropy,
            "entropy_delta": entropy_delta,
            "risk": item_risk,
            "reason": " · ".join(reasons) if reasons else f"File {event_type}",
            "score": scoring.severity_score,
        }

        with self._lock:
            self._counts[event_type] = self._counts.get(event_type, 0) + 1
            self._events.appendleft(entry)
            if item_risk in ("High", "Medium") or event_type in ("deleted", "moved", "modified"):
                self._affected[active_rel] = entry
                if len(self._affected) > 100:
                    oldest_key = next(iter(self._affected))
                    self._affected.pop(oldest_key, None)

    def status(self) -> dict[str, Any]:
        with self._lock:
            watching = self._observer is not None and self._observer.is_alive()
            scoring = self._detector.current_snapshot()
            risk_level = (
                "High Risk"
                if scoring.severity_score >= 65
                else "Medium Risk"
                if scoring.severity_score >= 35
                else "Low Risk"
            )
            affected_list = sorted(
                self._affected.values(),
                key=lambda x: ({"High": 0, "Medium": 1, "Low": 2}.get(x["risk"], 3), x["rel_path"]),
            )[:30]
            return {
                "watching": watching,
                "watch_path": str(self._watch_path) if self._watch_path else None,
                "started_at": self._started_at,
                "risk_level": risk_level,
                "risk_score": scoring.severity_score,
                "classification": scoring.classification,
                "counts": dict(self._counts),
                "events": list(self._events)[:25],
                "affected_files": affected_list,
                "read_only": True,
            }
