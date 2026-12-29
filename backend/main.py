"""FastAPI entrypoint for CodeLock — PS 07 Ransomware Detection & Data Recovery."""

from __future__ import annotations

import asyncio
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .config import BASELINE_DIR, IS_VERCEL, SANDBOX_DIR, assert_inside_sandbox, ensure_dirs
from .database import Database, utc_now_iso
from .detection import DetectionEngine, ScoringResult
from .local_monitor import LocalFolderMonitor
from .monitor import SandboxMonitor
from .recovery import execute_recovery
from .resilience import ResilienceManager, apply_restore_point_to_sandbox, create_restore_point
from .scanner import (
    create_protected_vault,
    get_quick_scan_presets,
    restore_protected_vault,
    scan_local_directory,
    scan_uploaded_items,
    verify_protected_vault,
)
from .seeder import seed_sandbox_and_baseline
from .simulator import SimulationController


class WebSocketManager:
    """Thread-safe broadcaster that bridges watchdog background threads to asyncio WS clients."""

    def __init__(self) -> None:
        self.active: set[WebSocket] = set()
        self.loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.active.discard(ws)

    async def broadcast(self, message: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in list(self.active):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active.discard(ws)

    def broadcast_threadsafe(self, message: dict[str, Any]) -> None:
        if self.loop is None or self.loop.is_closed() or not self.active:
            return
        asyncio.run_coroutine_threadsafe(self.broadcast(message), self.loop)


class ScanRequest(BaseModel):
    path: str


class VaultBackupRequest(BaseModel):
    path: str
    label: str | None = None


class ProtectionSettingsRequest(BaseModel):
    auto_contain: bool | None = None
    auto_recover: bool | None = None
    critical_folders: list[str] | None = None


class SnapshotCreateRequest(BaseModel):
    label: str | None = None


class DeleteThreatsRequest(BaseModel):
    paths: list[str]


db = Database()
detector = DetectionEngine()
ws_manager = WebSocketManager()
resilience = ResilienceManager()
local_monitor = LocalFolderMonitor()
monitor = SandboxMonitor(db=db, detector=detector, on_broadcast=ws_manager.broadcast_threadsafe)
simulator = SimulationController(db=db, detector=detector, monitor=monitor)

_containment_lock = threading.Lock()
_last_containment_mono = 0.0
_telemetry_task: asyncio.Task | None = None


def _handle_threat_detected(event_rec: dict[str, Any], scoring: ScoringResult) -> None:
    """Automatically contain active threats, shield critical folders, and keep services online."""
    global _last_containment_mono
    folder = event_rec.get("folder") or "unknown"
    is_critical = resilience.is_critical_folder(folder)

    # Always keep services online using isolated failover mode during critical attacks
    reason = (
        f"Critical system folder '{folder}' targeted during ransomware burst"
        if is_critical
        else f"High-risk ransomware burst detected ({scoring.severity_score:.0f}/100)"
    )
    resilience.enter_attack_failover(reason=reason, affected_folder=folder)

    if not resilience.auto_contain:
        return

    with _containment_lock:
        now = time.monotonic()
        if (now - _last_containment_mono) < 3.0:
            return
        _last_containment_mono = now

    # Immediately stop the simulated attack thread to minimize file loss
    if simulator.is_running() == "ransomware":
        simulator.signal_stop_nonblocking()

    def _finalize_containment() -> None:
        # Short settle window so we accurately count files damaged vs saved
        time.sleep(0.35)
        blast = monitor.inspect_blast_radius()
        total = blast["summary"]["total_monitored"] or 48
        damaged = blast["summary"]["compromised"]
        saved = max(0, total - damaged)
        prevented_pct = round((saved / total) * 100.0, 1) if total else 100.0

        summary = {
            "timestamp": utc_now_iso(),
            "trigger_reason": reason,
            "affected_folder": folder,
            "files_damaged": damaged,
            "files_saved": saved,
            "total_files": total,
            "damage_prevented_pct": prevented_pct,
            "auto_recovered": resilience.auto_recover,
        }
        db.insert_containment_event(summary)
        resilience.record_containment_summary(summary)

        alert_rec = {
            "timestamp": utc_now_iso(),
            "severity_score": scoring.severity_score,
            "classification": "Ransomware-Like",
            "title": "AUTO-CONTAINMENT: Attack Stopped Early",
            "reason": (
                f"Stopped threat automatically! {saved} of {total} files saved "
                f"({prevented_pct:.0f}% protected). Services switched to failover node and stayed 100% online."
            ),
            "features": summary,
            "affected_folder": folder,
        }
        alert_rec["id"] = db.insert_alert(alert_rec)

        ws_manager.broadcast_threadsafe({
            "type": "containment",
            "alert": alert_rec,
            "containment": summary,
            "continuity": resilience.get_continuity_status(),
            "message": (
                f"Attack stopped early! Saved {saved}/{total} files ({prevented_pct:.0f}% protected). "
                "All services stayed online via failover."
            ),
        })

        if resilience.auto_recover:
            execute_recovery(db=db, detector=detector, monitor=monitor, simulator=simulator)
            resilience.restore_normal_services()

    threading.Thread(target=_finalize_containment, daemon=True).start()


monitor.set_threat_callback(_handle_threat_detected)


async def _telemetry_heartbeat() -> None:
    """Push 1-second telemetry ticks for smooth live charts and service continuity status."""
    while True:
        await asyncio.sleep(1.0)
        if not ws_manager.active:
            continue
        scoring = detector.current_snapshot()
        if monitor.get_system_status() != "RECOVERING":
            if scoring.classification == "Ransomware-Like":
                monitor.set_system_status("CRITICAL – ATTACK DETECTED")
            elif scoring.classification == "Suspicious":
                monitor.set_system_status("ELEVATED")
            else:
                monitor.set_system_status("SECURE")

        await ws_manager.broadcast({
            "type": "telemetry",
            "timestamp": utc_now_iso(),
            "system_status": monitor.get_system_status(),
            "active_simulation": simulator.is_running(),
            "scoring": {
                "severity_score": scoring.severity_score,
                "classification": scoring.classification,
                "features": scoring.features,
                "factor_breakdown": scoring.factor_breakdown,
                "reasons": scoring.reasons,
            },
            "continuity": resilience.get_continuity_status(),
        })


def _bootstrap_runtime() -> None:
    """Ensure sandbox, baseline snapshot, and calibration rows exist (safe on Vercel /tmp)."""
    ensure_dirs()
    seed_sandbox_and_baseline(db, force_reseed=False)
    db.seed_baseline_evaluation_runs()
    monitor.reload_baseline_cache()


_bootstrap_runtime()


@asynccontextmanager
async def lifespan(_: FastAPI):
    global _telemetry_task
    _bootstrap_runtime()
    ws_manager.set_loop(asyncio.get_running_loop())
    if not IS_VERCEL:
        monitor.start()
        _telemetry_task = asyncio.create_task(_telemetry_heartbeat())
    try:
        yield
    finally:
        simulator.stop_active()
        local_monitor.stop()
        if _telemetry_task:
            _telemetry_task.cancel()
            try:
                await _telemetry_task
            except asyncio.CancelledError:
                pass
        if not IS_VERCEL:
            monitor.stop()


app = FastAPI(
    title="CodeLock — Ransomware Detection, Protection & Recovery API",
    description="PS 07: Local file security scanning, early containment, zero-downtime continuity, and verified recovery.",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def track_requests_middleware(request: Request, call_next):
    resilience.record_request()
    return await call_next(request)


def _compute_evaluation_payload() -> dict[str, Any]:
    runs = db.get_simulation_runs(limit=100)
    tp = sum(r["is_true_positive"] for r in runs)
    fp = sum(r["is_false_positive"] for r in runs)
    tn = sum(r["is_true_negative"] for r in runs)
    fn = sum(r["is_false_negative"] for r in runs)
    total = tp + fp + tn + fn

    accuracy = round(((tp + tn) / total) * 100.0, 1) if total else 0.0
    precision = round((tp / (tp + fp)) * 100.0, 1) if (tp + fp) else 100.0
    recall = round((tp / (tp + fn)) * 100.0, 1) if (tp + fn) else 100.0
    fpr = round((fp / (fp + tn)) * 100.0, 1) if (fp + tn) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 1) if (precision + recall) else 0.0

    rec_history = db.get_recovery_history(limit=20)
    if rec_history:
        recovery_success_rate = round(
            sum(r["success_rate"] for r in rec_history) / len(rec_history), 1
        )
        avg_recovery_ms = round(
            sum(r["recovery_time_ms"] for r in rec_history) / len(rec_history), 1
        )
    else:
        rates = [r["recovery_success_rate"] for r in runs if r["recovery_success_rate"] is not None]
        recovery_success_rate = round(sum(rates) / len(rates), 1) if rates else 100.0
        avg_recovery_ms = 0.0

    ransom_runs = [r for r in runs if r["run_type"] == "ransomware"]
    legit_runs = [r for r in runs if r["run_type"] == "legit_bulk"]

    def avg(items: list[dict[str, Any]], key: str) -> float:
        if not items:
            return 0.0
        return round(sum(float(x.get(key) or 0.0) for x in items) / len(items), 2)

    return {
        "metrics": {
            "total_runs": total,
            "live_runs": sum(1 for r in runs if r["source"] == "live_run"),
            "calibration_runs": sum(1 for r in runs if r["source"] == "baseline_eval"),
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "false_positive_rate": fpr,
            "f1_score": f1,
            "recovery_success_rate": recovery_success_rate,
            "avg_recovery_time_ms": avg_recovery_ms,
        },
        "confusion_matrix": {
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
        },
        "comparison": [
            {"metric": "Peak Risk", "ransomware": avg(ransom_runs, "peak_severity"), "legit_bulk": avg(legit_runs, "peak_severity"), "unit": "/100"},
            {"metric": "Entropy Jump", "ransomware": avg(ransom_runs, "max_entropy_delta"), "legit_bulk": avg(legit_runs, "max_entropy_delta"), "unit": "bits/B"},
            {"metric": "Files / Sec", "ransomware": avg(ransom_runs, "events_per_sec"), "legit_bulk": avg(legit_runs, "events_per_sec"), "unit": "ev/s"},
            {"metric": "Rename %", "ransomware": round(avg(ransom_runs, "rename_ratio") * 100.0, 1), "legit_bulk": round(avg(legit_runs, "rename_ratio") * 100.0, 1), "unit": "%"},
            {"metric": "Ext. Changes", "ransomware": avg(ransom_runs, "ext_changes"), "legit_bulk": avg(legit_runs, "ext_changes"), "unit": "files"},
        ],
        "runs": runs,
    }


# ── Core Telemetry & Monitoring ──────────────────────────────────────────
@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {"status": "ok", "sandbox_dir": str(SANDBOX_DIR), "baseline_dir": str(BASELINE_DIR)}


@app.get("/api/state")
def get_state() -> dict[str, Any]:
    scoring = detector.current_snapshot()
    blast = monitor.inspect_blast_radius()
    snapshot = db.get_latest_snapshot()
    latest_recovery = db.get_latest_recovery_log()

    return {
        "timestamp": utc_now_iso(),
        "system_status": monitor.get_system_status(),
        "active_simulation": simulator.is_running(),
        "scoring": {
            "severity_score": scoring.severity_score,
            "classification": scoring.classification,
            "features": scoring.features,
            "factor_breakdown": scoring.factor_breakdown,
            "reasons": scoring.reasons,
        },
        "summary": blast["summary"],
        "folders": blast["folders"],
        "snapshot": snapshot,
        "protection": resilience.get_settings(),
        "continuity": resilience.get_continuity_status(),
        "latest_recovery_summary": (
            {
                "timestamp": latest_recovery["timestamp"],
                "total_baseline_files": latest_recovery["total_baseline_files"],
                "files_restored": latest_recovery["files_restored"],
                "artifacts_removed": latest_recovery["artifacts_removed"],
                "hashes_matched": latest_recovery["hashes_matched"],
                "hashes_mismatched": latest_recovery["hashes_mismatched"],
                "recovery_time_ms": latest_recovery["recovery_time_ms"],
                "success_rate": latest_recovery["success_rate"],
            }
            if latest_recovery
            else None
        ),
        "sandbox_path": str(SANDBOX_DIR),
        "baseline_path": str(BASELINE_DIR),
    }


@app.get("/api/files")
def get_files() -> dict[str, Any]:
    return monitor.inspect_blast_radius()


@app.get("/api/events")
def get_events(limit: int = 100) -> dict[str, Any]:
    return {"events": db.get_recent_events(limit=min(limit, 500))}


@app.get("/api/timeline")
def get_timeline(range: str = "1h", limit: int = 200) -> dict[str, Any]:
    return db.get_activity_timeline(range_key=range, limit=min(limit, 400))


@app.get("/api/alerts")
def get_alerts(limit: int = 50) -> dict[str, Any]:
    return {"alerts": db.get_recent_alerts(limit=min(limit, 200))}


@app.get("/api/recovery/latest")
def get_latest_recovery() -> dict[str, Any]:
    return {"latest": db.get_latest_recovery_log(), "history": db.get_recovery_history(limit=10)}


@app.get("/api/evaluation")
def get_evaluation() -> dict[str, Any]:
    return _compute_evaluation_payload()


# ── Sandbox Simulators & Recovery ────────────────────────────────────────
@app.post("/api/simulate/legit-bulk")
def simulate_legit_bulk() -> dict[str, Any]:
    return simulator.start_legit_bulk()


@app.post("/api/simulate/ransomware")
def simulate_ransomware() -> dict[str, Any]:
    return simulator.start_ransomware()


@app.post("/api/simulate/reset")
def simulate_reset() -> dict[str, Any]:
    res = simulator.reset_sandbox()
    resilience.restore_normal_services()
    return res


@app.post("/api/recover")
def recover_sandbox() -> dict[str, Any]:
    result = execute_recovery(db=db, detector=detector, monitor=monitor, simulator=simulator)
    resilience.restore_normal_services()
    return result


# ── Local File Security Scanner (Strictly READ-ONLY) ─────────────────────
@app.get("/api/scanner/presets")
def scanner_presets() -> dict[str, Any]:
    return {"presets": get_quick_scan_presets()}


@app.post("/api/scanner/scan")
def scanner_scan(body: ScanRequest) -> dict[str, Any]:
    try:
        report = scan_local_directory(body.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.insert_scan_report(report)
    return report


@app.get("/api/scanner/history")
def scanner_history(limit: int = 15) -> dict[str, Any]:
    return {"history": db.get_scan_history(limit=min(limit, 50))}


@app.post("/api/scanner/scan-upload")
async def scanner_scan_upload(files: list[UploadFile] = File(...)) -> dict[str, Any]:
    """Scan local files picked or dragged into the browser (works locally and on Vercel)."""
    if not files:
        raise HTTPException(status_code=400, detail="Please select at least one file to scan.")
    items: list[tuple[str, bytes]] = []
    total_read = 0
    max_total = 4 * 1024 * 1024  # 4 MiB request cap for Vercel serverless safety
    for upload in files[:50]:
        chunk = await upload.read(512 * 1024)
        total_read += len(chunk)
        if total_read > max_total:
            break
        items.append((upload.filename or "file", chunk))
    report = scan_uploaded_items(items)
    db.insert_scan_report(report)
    return report


# ── Live Local-Folder Monitor (Strictly READ-ONLY create/modify/delete) ──
@app.post("/api/local-monitor/start")
def start_local_monitor(body: ScanRequest) -> dict[str, Any]:
    try:
        return local_monitor.start(body.path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/local-monitor/stop")
def stop_local_monitor() -> dict[str, Any]:
    return local_monitor.stop()


@app.get("/api/local-monitor/status")
def local_monitor_status() -> dict[str, Any]:
    return local_monitor.status()


# ── Safe Demo Threat Files & Sandbox Threat Deletion ─────────────────────
@app.post("/api/sandbox/seed-threats")
def seed_sandbox_threats() -> dict[str, Any]:
    """Add 4 harmless demo threat files strictly inside `./sandbox/` for testing scan & delete popup."""
    ensure_dirs()
    demo_threats = [
        (
            "public/suspicious_invoice.pdf.exe",
            b"DEMO-SAFE-FILE: Simulated disguised executable (double extension) for CodeLock prototype.\n" * 6,
        ),
        (
            "finance/fake_ledger.csv.locked",
            os.urandom(4096),
        ),
        (
            "hr/README_RESTORE_DEMO.txt",
            (
                "[SAFE HACKATHON DEMO - PS 07]\n"
                "Simulated ransom-note file placed inside ./sandbox/ for testing threat detection and deletion.\n"
            ).encode("utf-8"),
        ),
        (
            "engineering/encoded_dropper.vbs",
            b"' [SAFE HACKATHON DEMO] Harmless dummy script extension sample for CodeLock scanner.\n",
        ),
    ]

    created: list[str] = []
    monitor.set_suppressed(True)
    try:
        for rel_path, payload in demo_threats:
            dst = assert_inside_sandbox(SANDBOX_DIR / rel_path)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(payload)
            created.append(str(dst))
        time.sleep(0.15)
    finally:
        monitor.set_suppressed(False)

    # Immediately scan sandbox so UI can pop up the delete modal with fresh findings
    report = scan_local_directory(str(SANDBOX_DIR))
    db.insert_scan_report(report)
    ws_manager.broadcast_threadsafe({
        "type": "threat_files_added",
        "count": len(created),
        "message": f"Added {len(created)} safe demo threat file(s) inside ./sandbox/ for deletion demo.",
    })
    return {"created": created, "report": report}


@app.post("/api/sandbox/threats/delete")
def delete_sandbox_threats(body: DeleteThreatsRequest) -> dict[str, Any]:
    """Safely delete selected threat files ONLY inside `./sandbox/`."""
    if not body.paths:
        raise HTTPException(status_code=400, detail="No files selected for deletion.")

    deleted: list[str] = []
    skipped: list[dict[str, str]] = []

    monitor.set_suppressed(True)
    try:
        for raw_path in body.paths:
            candidate = Path(raw_path).expanduser()
            if not candidate.is_absolute():
                candidate = SANDBOX_DIR / raw_path
            try:
                safe_path = assert_inside_sandbox(candidate)
            except ValueError:
                skipped.append({"path": raw_path, "reason": "Blocked: outside ./sandbox/"})
                continue

            if safe_path.exists() and safe_path.is_file():
                safe_path.unlink(missing_ok=True)
                deleted.append(safe_path.relative_to(SANDBOX_DIR).as_posix())
            else:
                skipped.append({"path": raw_path, "reason": "File already removed"})
        time.sleep(0.2)
    finally:
        monitor.set_suppressed(False)

    if deleted:
        alert_rec = {
            "timestamp": utc_now_iso(),
            "severity_score": 0.0,
            "classification": "Normal",
            "title": f"THREATS REMOVED: Deleted {len(deleted)} File(s)",
            "reason": f"User approved deletion of sandbox threat file(s): {', '.join(deleted[:5])}",
            "features": {"deleted_count": len(deleted), "deleted": deleted},
            "affected_folder": "sandbox",
        }
        alert_rec["id"] = db.insert_alert(alert_rec)
        ws_manager.broadcast_threadsafe({
            "type": "threats_deleted",
            "deleted": deleted,
            "alert": alert_rec,
            "message": f"Deleted {len(deleted)} threat file(s) safely from ./sandbox/.",
        })

    # Re-scan sandbox to show fresh status after deletion
    report = scan_local_directory(str(SANDBOX_DIR))
    db.insert_scan_report(report)
    return {"deleted": deleted, "skipped": skipped, "report": report}


# ── Protected Local Backup Vaults ────────────────────────────────────────
@app.get("/api/protected-vaults")
def list_vaults() -> dict[str, Any]:
    return {"vaults": db.list_protected_vaults()}


@app.post("/api/protected-vaults/backup")
def backup_vault(body: VaultBackupRequest) -> dict[str, Any]:
    try:
        vault = create_protected_vault(body.path, label=body.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.insert_protected_vault(vault)
    return {k: v for k, v in vault.items() if k != "manifest"}


@app.post("/api/protected-vaults/{vault_id}/verify")
def verify_vault(vault_id: str) -> dict[str, Any]:
    vault = db.get_protected_vault(vault_id)
    if not vault:
        raise HTTPException(status_code=404, detail="Protected backup vault not found.")
    return verify_protected_vault(vault)


@app.post("/api/protected-vaults/{vault_id}/restore")
def restore_vault(vault_id: str) -> dict[str, Any]:
    vault = db.get_protected_vault(vault_id)
    if not vault:
        raise HTTPException(status_code=404, detail="Protected backup vault not found.")
    return restore_protected_vault(vault)


# ── Active Protection, Containment & Service Continuity ──────────────────
@app.get("/api/protection/status")
def protection_status() -> dict[str, Any]:
    return {
        **resilience.get_settings(),
        "history": db.get_containment_history(limit=10),
    }


@app.post("/api/protection/settings")
def update_protection_settings(body: ProtectionSettingsRequest) -> dict[str, Any]:
    updated = resilience.update_settings(
        auto_contain=body.auto_contain,
        auto_recover=body.auto_recover,
        critical_folders=body.critical_folders,
    )
    ws_manager.broadcast_threadsafe({"type": "protection_updated", "protection": updated})
    return updated


@app.get("/api/continuity/status")
def continuity_status() -> dict[str, Any]:
    return resilience.get_continuity_status()


# ── Named Restore Points (Point-in-Time Data Recovery) ───────────────────
@app.get("/api/snapshots")
def list_snapshots() -> dict[str, Any]:
    return {"snapshots": db.list_restore_points()}


@app.post("/api/snapshots/create")
def create_snapshot(body: SnapshotCreateRequest) -> dict[str, Any]:
    rp = create_restore_point(label=body.label)
    db.insert_restore_point(rp)
    return {k: v for k, v in rp.items() if k != "manifest"}


@app.post("/api/snapshots/{snapshot_id}/restore")
def restore_snapshot(snapshot_id: str) -> dict[str, Any]:
    rp = db.get_restore_point(snapshot_id)
    if not rp:
        raise HTTPException(status_code=404, detail="Restore point not found.")
    simulator.stop_active()
    monitor.set_suppressed(True)
    try:
        res = apply_restore_point_to_sandbox(rp)
        detector.reset()
        monitor.reload_baseline_cache()
        monitor.reset_alert_state()
        resilience.restore_normal_services()
        time.sleep(0.2)
    finally:
        monitor.set_suppressed(False)
    return res


@app.websocket("/ws/monitor")
async def websocket_monitor(ws: WebSocket) -> None:
    await ws_manager.connect(ws)
    try:
        scoring = detector.current_snapshot()
        await ws.send_json({
            "type": "connected",
            "timestamp": utc_now_iso(),
            "system_status": monitor.get_system_status(),
            "active_simulation": simulator.is_running(),
            "scoring": {
                "severity_score": scoring.severity_score,
                "classification": scoring.classification,
                "features": scoring.features,
                "factor_breakdown": scoring.factor_breakdown,
                "reasons": scoring.reasons,
            },
            "continuity": resilience.get_continuity_status(),
        })
        while True:
            data = await ws.receive_text()
            if data == "ping":
                await ws.send_json({"type": "pong", "timestamp": utc_now_iso()})
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
    except Exception:
        ws_manager.disconnect(ws)
