"""Sliding-window behavioral feature extractor and hybrid detection engine."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .config import (
    RANSOMWARE_THRESHOLD,
    SLIDING_WINDOW_SECONDS,
    SUSPICIOUS_EXTENSIONS,
    SUSPICIOUS_THRESHOLD,
)


@dataclass
class WindowEvent:
    ts: float
    event_type: str  # created | modified | deleted | moved
    rel_path: str
    folder: str
    entropy_delta: float
    suspicious_ext: bool
    is_ransom_note: bool
    extension_changed: bool
    ext_after: str = ""


@dataclass
class ScoringResult:
    severity_score: float
    classification: str  # Normal | Suspicious | Ransomware-Like
    features: dict[str, Any]
    reasons: list[str]
    factor_breakdown: dict[str, float] = field(default_factory=dict)


class DetectionEngine:
    """Computes real-time sliding-window ransomware indicators and 0-100 severity score."""

    def __init__(self, window_seconds: float = SLIDING_WINDOW_SECONDS) -> None:
        self.window_seconds = window_seconds
        self._events: deque[WindowEvent] = deque()
        self._lock = threading.RLock()
        self._peak_score_in_decay = 0.0
        self._last_score_ts = time.monotonic()

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._peak_score_in_decay = 0.0
            self._last_score_ts = time.monotonic()

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._events and self._events[0].ts < cutoff:
            self._events.popleft()

    def record_and_score(self, event: WindowEvent) -> ScoringResult:
        with self._lock:
            now = event.ts
            self._events.append(event)
            self._prune(now)
            return self._compute_locked(now)

    def current_snapshot(self) -> ScoringResult:
        with self._lock:
            now = time.monotonic()
            self._prune(now)
            return self._compute_locked(now)

    def _compute_locked(self, now: float) -> ScoringResult:
        events = list(self._events)
        total = len(events)

        if total == 0:
            # Smoothly decay residual score when quiet
            elapsed = max(0.0, now - self._last_score_ts)
            decayed = max(0.0, self._peak_score_in_decay - elapsed * 2.5)
            self._peak_score_in_decay = decayed
            self._last_score_ts = now
            return ScoringResult(
                severity_score=round(decayed, 1),
                classification=self._classify(decayed),
                features={
                    "events_in_window": 0,
                    "events_per_sec": 0.0,
                    "files_touched_10s": 0,
                    "rename_count": 0,
                    "rename_ratio": 0.0,
                    "extension_changes": 0,
                    "suspicious_ext_count": 0,
                    "avg_entropy_delta": 0.0,
                    "max_entropy_delta": 0.0,
                    "ransom_notes": 0,
                    "delete_count": 0,
                    "folders_affected": 0,
                },
                reasons=[],
                factor_breakdown={
                    "entropy": 0.0,
                    "suspicious_extensions": 0.0,
                    "rename_ratio": 0.0,
                    "velocity": 0.0,
                    "multi_folder_spread": 0.0,
                    "ransom_note_indicator": 0.0,
                },
            )

        # Compute actual active span (avoid huge spike from 1 single event)
        span = max(2.0, min(self.window_seconds, now - events[0].ts + 0.5))
        events_per_sec = total / span
        unique_files = {e.rel_path for e in events}
        folders = {e.folder for e in events if e.folder}
        rename_count = sum(1 for e in events if e.event_type == "moved")
        delete_count = sum(1 for e in events if e.event_type == "deleted")
        ext_changes = sum(1 for e in events if e.extension_changed)
        suspicious_ext_count = sum(1 for e in events if e.suspicious_ext)
        ransom_notes = sum(1 for e in events if e.is_ransom_note)

        positive_deltas = [e.entropy_delta for e in events if e.entropy_delta > 0.0]
        avg_entropy_delta = sum(positive_deltas) / len(positive_deltas) if positive_deltas else 0.0
        max_entropy_delta = max(positive_deltas) if positive_deltas else 0.0
        high_entropy_hits = sum(1 for e in events if e.entropy_delta >= 1.5)

        rename_ratio = rename_count / total if total else 0.0

        # ── Hybrid Rule + Anomaly Scoring (0–100) ─────────────────────────
        # Legitimate bulk edits (low entropy delta, 0 suspicious ext, 0 renames) stay < 28.
        # Ransomware bursts combine entropy spike + .locked renames + rapid velocity.
        entropy_score = 0.0
        if avg_entropy_delta >= 2.2 or high_entropy_hits >= 3:
            entropy_score = min(34.0, avg_entropy_delta * 10.5 + min(8.0, high_entropy_hits * 1.4))
        elif avg_entropy_delta >= 0.9:
            entropy_score = min(18.0, avg_entropy_delta * 8.0)
        elif avg_entropy_delta > 0.25:
            entropy_score = min(6.0, (avg_entropy_delta - 0.25) * 4.0)

        ext_score = 0.0
        if suspicious_ext_count > 0:
            ext_score = min(26.0, 12.0 + suspicious_ext_count * 2.2)
        elif ext_changes >= 4:
            ext_score = min(12.0, ext_changes * 1.5)

        rename_score = 0.0
        if rename_count >= 2:
            rename_score = min(18.0, rename_ratio * 30.0 + min(6.0, rename_count * 0.8))

        # Moderate velocity alone (e.g., legit copy of 12 files over 3s) contributes <= 12 pts
        velocity_score = min(14.0, max(0.0, events_per_sec - 1.0) * 1.25)
        if len(unique_files) >= 15 and (suspicious_ext_count > 0 or avg_entropy_delta >= 1.2):
            velocity_score = min(18.0, velocity_score + 4.0)

        spread_score = 0.0
        if len(folders) >= 3 and (suspicious_ext_count > 0 or avg_entropy_delta >= 1.0):
            spread_score = 8.0
        elif len(folders) >= 2 and total >= 8 and (suspicious_ext_count > 0 or avg_entropy_delta >= 0.8):
            spread_score = 4.0

        note_score = min(10.0, ransom_notes * 5.0) if ransom_notes > 0 else 0.0

        raw_score = entropy_score + ext_score + rename_score + velocity_score + spread_score + note_score

        # Strong synergy bonus when high entropy AND suspicious extensions occur together
        if high_entropy_hits >= 2 and suspicious_ext_count >= 2:
            raw_score = max(raw_score, 82.0) + 6.0
        if high_entropy_hits >= 5 and suspicious_ext_count >= 5:
            raw_score = max(raw_score, 94.0)

        score = max(0.0, min(100.0, round(raw_score, 1)))

        # Hold elevated peak slightly during active attack bursts so chart doesn't dip between ticks
        if score >= self._peak_score_in_decay:
            self._peak_score_in_decay = score
        else:
            elapsed = max(0.0, now - self._last_score_ts)
            decay_rate = 1.8 if (suspicious_ext_count > 0 or high_entropy_hits > 0) else 4.0
            self._peak_score_in_decay = max(score, self._peak_score_in_decay - elapsed * decay_rate)
            score = round(self._peak_score_in_decay, 1)
        self._last_score_ts = now

        reasons: list[str] = []
        if high_entropy_hits >= 1 or avg_entropy_delta >= 1.2:
            reasons.append(f"High entropy spike (+{avg_entropy_delta:.2f} bits/byte avg, +{max_entropy_delta:.2f} max)")
        if suspicious_ext_count >= 1:
            seen_exts = sorted({e.ext_after for e in events if e.suspicious_ext and e.ext_after})
            ext_label = ", ".join(seen_exts[:3]) if seen_exts else ".locked"
            reasons.append(f"{suspicious_ext_count} suspicious extension change(s) ({ext_label})")
        if rename_count >= 2:
            reasons.append(f"{rename_count} rapid file rename(s) ({rename_ratio * 100:.0f}% rename ratio)")
        if events_per_sec >= 5.0:
            reasons.append(f"Burst velocity: {events_per_sec:.1f} events/sec ({len(unique_files)} files/{int(self.window_seconds)}s)")
        if ransom_notes >= 1:
            reasons.append(f"{ransom_notes} ransom-note artifact(s) dropped")
        if len(folders) >= 3 and (suspicious_ext_count > 0 or high_entropy_hits > 0):
            reasons.append(f"Cross-directory spread across {len(folders)} folders")

        return ScoringResult(
            severity_score=score,
            classification=self._classify(score),
            features={
                "events_in_window": total,
                "events_per_sec": round(events_per_sec, 2),
                "files_touched_10s": len(unique_files),
                "rename_count": rename_count,
                "rename_ratio": round(rename_ratio, 3),
                "extension_changes": ext_changes,
                "suspicious_ext_count": suspicious_ext_count,
                "avg_entropy_delta": round(avg_entropy_delta, 3),
                "max_entropy_delta": round(max_entropy_delta, 3),
                "ransom_notes": ransom_notes,
                "delete_count": delete_count,
                "folders_affected": len(folders),
            },
            reasons=reasons,
            factor_breakdown={
                "entropy": round(entropy_score, 1),
                "suspicious_extensions": round(ext_score, 1),
                "rename_ratio": round(rename_score, 1),
                "velocity": round(velocity_score, 1),
                "multi_folder_spread": round(spread_score, 1),
                "ransom_note_indicator": round(note_score, 1),
            },
        )

    @staticmethod
    def _classify(score: float) -> str:
        if score >= RANSOMWARE_THRESHOLD:
            return "Ransomware-Like"
        if score >= SUSPICIOUS_THRESHOLD:
            return "Suspicious"
        return "Normal"
