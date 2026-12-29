"""Strictly read-only local filesystem security scanner & protected backup vaults."""

from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from pathlib import Path
from typing import Any

from .config import (
    RANSOM_NOTE_PREFIX,
    SANDBOX_DIR,
    SNAPSHOTS_DIR,
    SUSPICIOUS_EXTENSIONS,
)
from .crypto_utils import compute_file_entropy, compute_sha256
from .database import utc_now_iso

PROTECTED_VAULTS_DIR = (SNAPSHOTS_DIR / "protected_vaults").resolve()
PROTECTED_VAULTS_DIR.mkdir(parents=True, exist_ok=True)

MAX_SCAN_FILES = 1500
MAX_SCAN_FILE_BYTES = 25 * 1024 * 1024  # 25 MiB per file entropy cap
MAX_VAULT_FILES = 250
MAX_VAULT_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MiB total backup vault cap

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "$recycle.bin",
    "system volume information",
    "windows",
    "program files",
    "program files (x86)",
}

EXECUTABLE_EXTS = {".exe", ".bat", ".cmd", ".scr", ".vbs", ".ps1", ".js", ".msi", ".com", ".hta"}
DOC_OR_MEDIA_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".txt", ".jpg", ".jpeg", ".png", ".zip"}
ALREADY_COMPRESSED_EXTS = {
    ".zip", ".gz", ".tar", ".7z", ".rar", ".png", ".jpg", ".jpeg", ".webp",
    ".mp4", ".mp3", ".mov", ".avi", ".pdf", ".docx", ".xlsx", ".pptx", ".woff2",
    ".pyc", ".whl", ".jar", ".exe", ".dll",
}
RANSOM_NOTE_KEYWORDS = (
    "readme_restore",
    "decrypt_files",
    "how_to_decrypt",
    "how_to_recover",
    "restore_files",
    "ransom",
    "your_files_are_encrypted",
    "recover_your_files",
)
RANSOM_CONTENT_PHRASES = (
    "your files have been encrypted",
    "files are encrypted",
    "send bitcoin",
    "pay the ransom",
    "decrypt your files",
    "tor browser",
    "recovery key",
    "unique id",
)
TEXT_INSPECT_EXTS = {".txt", ".md", ".log", ".html", ".htm", ".csv"}
DISGUISED_EXEC_CHECK_EXTS = {".pdf", ".jpg", ".jpeg", ".png", ".gif", ".docx", ".xlsx", ".txt", ".csv"}


def _inspect_file_content(
    filename: str,
    size_bytes: int,
    ext: str,
    header_bytes: bytes,
    sample_bytes: bytes,
) -> tuple[int, list[str], list[str], float | None]:
    """Shared threat analyzer for local path scans and browser-uploaded files."""
    reasons: list[str] = []
    categories: list[str] = []
    file_score = 0
    lower_name = filename.lower()
    suffixes = [s.lower() for s in Path(filename).suffixes]

    # 1. Ransomware / locked file extensions
    if ext in SUSPICIOUS_EXTENSIONS:
        file_score += 75
        reasons.append(f"Suspicious locked extension ({ext}) commonly used by ransomware")
        categories.append("locked_extension")

    # 2. Ransom-note style filenames
    if lower_name.startswith(RANSOM_NOTE_PREFIX.lower()) or any(
        kw in lower_name for kw in RANSOM_NOTE_KEYWORDS
    ):
        file_score += 70
        reasons.append("Filename matches a known ransom-note pattern")
        categories.append("ransom_note")

    # 3. Double extension disguise (e.g., invoice.pdf.exe)
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXTS and suffixes[-2] in DOC_OR_MEDIA_EXTS:
        file_score += 65
        reasons.append(f"Hidden program disguised as a document ({suffixes[-2]}{suffixes[-1]})")
        categories.append("double_extension")
    elif ext in {".vbs", ".hta", ".scr", ".ps1"}:
        file_score += 35
        reasons.append(f"Potentially risky script/executable type ({ext})")
        categories.append("suspicious_script")

    # 4. Disguised Windows executable header (MZ) inside a doc/image extension
    if ext in DISGUISED_EXEC_CHECK_EXTS and header_bytes.startswith(b"MZ"):
        file_score += 80
        reasons.append(f"Contains Windows program code (MZ header) disguised as {ext}")
        categories.append("disguised_executable")

    # 5. Ransom-note phrase check inside small text files
    if ext in TEXT_INSPECT_EXTS and 0 < size_bytes <= 262_144 and sample_bytes:
        text_lower = sample_bytes[:16384].decode("utf-8", errors="ignore").lower()
        hits = [phrase for phrase in RANSOM_CONTENT_PHRASES if phrase in text_lower]
        if len(hits) >= 2 or (hits and "ransom_note" in categories):
            file_score += 60 if "ransom_note" not in categories else 15
            reasons.append(f"Contains ransom-note wording ({', '.join(hits[:2])})")
            if "ransom_note" not in categories:
                categories.append("ransom_note")

    # 6. Entropy check for unexpectedly scrambled non-compressed files
    entropy: float | None = None
    if 256 <= size_bytes <= MAX_SCAN_FILE_BYTES and ext not in ALREADY_COMPRESSED_EXTS and sample_bytes:
        from .crypto_utils import compute_entropy_bytes
        entropy = compute_entropy_bytes(sample_bytes)
        if entropy >= 7.65:
            file_score += 45 if ext not in SUSPICIOUS_EXTENSIONS else 15
            reasons.append(f"Very high randomness (entropy {entropy:.2f}/8.0) — may be encrypted")
            categories.append("high_entropy")
        elif entropy >= 7.1 and ext in {".txt", ".csv", ".md", ".json", ".xml", ".html", ".sql", ".log", ".yaml", ".yml"}:
            file_score += 30
            reasons.append(f"Plain text file looks scrambled (entropy {entropy:.2f}/8.0)")
            categories.append("high_entropy")

    return min(100, file_score), reasons, categories, entropy


def get_quick_scan_presets() -> list[dict[str, str]]:
    """Return safe, convenient local folder presets for the UI (supports Windows OneDrive)."""
    home = Path.home()
    presets: list[dict[str, str]] = [
        {"label": "Demo Sandbox Folder", "path": str(SANDBOX_DIR)},
    ]
    seen: set[str] = {str(SANDBOX_DIR).lower()}
    for name in ("Desktop", "Documents", "Downloads", "Pictures"):
        for candidate in (home / name, home / "OneDrive" / name):
            if candidate.exists() and candidate.is_dir():
                resolved = str(candidate.resolve())
                if resolved.lower() not in seen:
                    seen.add(resolved.lower())
                    presets.append({"label": f"My {name}", "path": resolved})
                    break
    return presets


def scan_local_directory(target_path_str: str, max_files: int = MAX_SCAN_FILES) -> dict[str, Any]:
    """Perform a strictly READ-ONLY security scan of a user-chosen local folder."""
    raw = target_path_str.strip().strip('"').strip("'")
    if not raw:
        raise ValueError("Please enter a valid folder path.")

    target = Path(raw).expanduser().resolve()
    if not target.exists():
        raise ValueError(f"Folder not found: {target}")
    if not target.is_dir():
        raise ValueError(f"Path is not a folder: {target}")

    files_scanned = 0
    total_bytes = 0
    findings: list[dict[str, Any]] = []
    skipped_unreadable = 0
    truncated = False

    risk_counts = {"high": 0, "medium": 0, "low": 0, "safe": 0}
    category_counts = {
        "locked_extension": 0,
        "ransom_note": 0,
        "high_entropy": 0,
        "double_extension": 0,
        "suspicious_script": 0,
    }

    for dirpath, dirnames, filenames in os.walk(target):
        # Skip heavy/system directories cleanly
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in SKIP_DIRS and not d.startswith(".")
        ]

        for filename in filenames:
            if files_scanned >= max_files:
                truncated = True
                break

            file_path = Path(dirpath) / filename
            try:
                stat = file_path.stat()
            except OSError:
                skipped_unreadable += 1
                continue

            files_scanned += 1
            size_bytes = stat.st_size
            total_bytes += size_bytes
            rel_path = file_path.relative_to(target).as_posix()
            ext = file_path.suffix.lower()

            header_bytes = b""
            sample_bytes = b""
            if 0 < size_bytes <= MAX_SCAN_FILE_BYTES:
                try:
                    with file_path.open("rb") as fh:
                        sample_bytes = fh.read(131_072)
                        header_bytes = sample_bytes[:16]
                except OSError:
                    header_bytes = b""
                    sample_bytes = b""

            file_score, reasons, categories, entropy = _inspect_file_content(
                filename=filename,
                size_bytes=size_bytes,
                ext=ext,
                header_bytes=header_bytes,
                sample_bytes=sample_bytes,
            )
            for cat in categories:
                category_counts[cat] = category_counts.get(cat, 0) + 1

            if file_score >= 65:
                risk = "high"
                risk_counts["high"] += 1
            elif file_score >= 30:
                risk = "medium"
                risk_counts["medium"] += 1
            elif file_score > 0:
                risk = "low"
                risk_counts["low"] += 1
            else:
                risk = "safe"
                risk_counts["safe"] += 1

            if file_score > 0:
                sha256_preview = None
                if size_bytes <= MAX_SCAN_FILE_BYTES:
                    try:
                        sha256_preview = compute_sha256(file_path)
                    except OSError:
                        sha256_preview = None

                findings.append({
                    "rel_path": rel_path,
                    "full_path": str(file_path),
                    "filename": filename,
                    "extension": ext,
                    "size_bytes": size_bytes,
                    "entropy": entropy,
                    "risk": risk,
                    "score": file_score,
                    "reasons": reasons,
                    "categories": categories,
                    "sha256": sha256_preview,
                    "in_sandbox": file_path.resolve().is_relative_to(SANDBOX_DIR),
                })

        if truncated:
            break

    # Sort highest risk first
    findings.sort(key=lambda item: (-item["score"], item["rel_path"]))

    # Overall folder risk score
    overall_score = 0.0
    if risk_counts["high"] > 0:
        overall_score = min(100.0, 68.0 + risk_counts["high"] * 5.0 + risk_counts["medium"] * 2.0)
    elif risk_counts["medium"] > 0:
        overall_score = min(64.0, 35.0 + risk_counts["medium"] * 6.0)
    elif risk_counts["low"] > 0:
        overall_score = min(30.0, 10.0 + risk_counts["low"] * 3.0)

    if overall_score >= 65:
        verdict = "Threats Found"
        summary_text = (
            f"Found {risk_counts['high']} high-risk file(s) and {risk_counts['medium']} suspicious file(s). "
            "Do not open flagged files. Back up safe files immediately."
        )
    elif overall_score >= 30:
        verdict = "Needs Attention"
        summary_text = (
            f"No obvious locked ransomware files found, but {risk_counts['medium']} item(s) look unusual and should be reviewed."
        )
    else:
        verdict = "Safe"
        summary_text = f"Scanned {files_scanned} file(s) with zero high-risk ransomware signs detected."

    return {
        "scan_id": uuid.uuid4().hex[:10],
        "timestamp": utc_now_iso(),
        "target_path": str(target),
        "read_only": True,
        "verdict": verdict,
        "overall_score": round(overall_score, 1),
        "summary_text": summary_text,
        "files_scanned": files_scanned,
        "total_bytes": total_bytes,
        "skipped_unreadable": skipped_unreadable,
        "truncated": truncated,
        "risk_counts": risk_counts,
        "category_counts": category_counts,
        "findings": findings[:200],
    }


def create_protected_vault(target_path_str: str, label: str | None = None) -> dict[str, Any]:
    """Copy a user-selected local folder into an isolated backup vault with SHA-256 hashes."""
    raw = target_path_str.strip().strip('"').strip("'")
    target = Path(raw).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise ValueError(f"Folder not found: {target}")

    vault_id = f"vault-{uuid.uuid4().hex[:8]}"
    vault_dir = (PROTECTED_VAULTS_DIR / vault_id).resolve()
    vault_dir.relative_to(PROTECTED_VAULTS_DIR)
    vault_dir.mkdir(parents=True, exist_ok=True)

    manifest: list[dict[str, Any]] = []
    total_bytes = 0
    combined = hashlib.sha256()

    try:
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
            for filename in filenames:
                if len(manifest) >= MAX_VAULT_FILES:
                    break
                src = Path(dirpath) / filename
                try:
                    size = src.stat().st_size
                except OSError:
                    continue
                if total_bytes + size > MAX_VAULT_TOTAL_BYTES:
                    continue
                rel = src.relative_to(target).as_posix()
                dst = (vault_dir / rel).resolve()
                dst.relative_to(vault_dir)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                sha = compute_sha256(dst)
                total_bytes += size
                combined.update(f"{rel}:{sha}\n".encode())
                manifest.append({
                    "rel_path": rel,
                    "size_bytes": size,
                    "sha256": sha,
                })
            if len(manifest) >= MAX_VAULT_FILES:
                break
    except Exception:
        shutil.rmtree(vault_dir, ignore_errors=True)
        raise

    return {
        "vault_id": vault_id,
        "label": (label or target.name or "Protected Folder").strip(),
        "source_path": str(target),
        "vault_path": str(vault_dir),
        "file_count": len(manifest),
        "total_bytes": total_bytes,
        "root_hash": combined.hexdigest(),
        "created_at": utc_now_iso(),
        "manifest": manifest,
    }


def verify_protected_vault(vault: dict[str, Any]) -> dict[str, Any]:
    """Compare live files in the user's protected local folder against its vault SHA-256 manifest."""
    source_root = Path(vault["source_path"]).resolve()
    manifest = vault["manifest"]
    matched = 0
    modified = 0
    missing = 0
    items: list[dict[str, Any]] = []

    for entry in manifest:
        rel = entry["rel_path"]
        live_file = (source_root / rel).resolve()
        status = "MATCHED"
        cur_sha = None
        if not live_file.exists():
            status = "MISSING"
            missing += 1
        else:
            try:
                cur_sha = compute_sha256(live_file)
                if cur_sha == entry["sha256"]:
                    status = "MATCHED"
                    matched += 1
                else:
                    status = "MODIFIED"
                    modified += 1
            except OSError:
                status = "UNREADABLE"
                modified += 1
        items.append({
            "rel_path": rel,
            "baseline_sha256": entry["sha256"],
            "current_sha256": cur_sha,
            "status": status,
        })

    total = len(manifest)
    integrity_pct = round((matched / total) * 100.0, 1) if total else 100.0
    return {
        "vault_id": vault["vault_id"],
        "label": vault["label"],
        "source_path": vault["source_path"],
        "total_files": total,
        "matched": matched,
        "modified": modified,
        "missing": missing,
        "integrity_pct": integrity_pct,
        "checked_at": utc_now_iso(),
        "items": items,
    }


def restore_protected_vault(vault: dict[str, Any]) -> dict[str, Any]:
    """Restore missing or tampered files inside a user's protected folder from its vault backup."""
    source_root = Path(vault["source_path"]).resolve()
    vault_root = Path(vault["vault_path"]).resolve()
    vault_root.relative_to(PROTECTED_VAULTS_DIR)

    restored = 0
    matched = 0
    for entry in vault["manifest"]:
        rel = entry["rel_path"]
        backup_file = (vault_root / rel).resolve()
        backup_file.relative_to(vault_root)
        live_file = (source_root / rel).resolve()
        live_file.relative_to(source_root)
        needs_restore = not live_file.exists()
        if not needs_restore:
            try:
                needs_restore = compute_sha256(live_file) != entry["sha256"]
            except OSError:
                needs_restore = True
        if needs_restore and backup_file.exists():
            live_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(backup_file, live_file)
            restored += 1
        if live_file.exists():
            try:
                if compute_sha256(live_file) == entry["sha256"]:
                    matched += 1
            except OSError:
                pass

    total = len(vault["manifest"])
    return {
        "vault_id": vault["vault_id"],
        "label": vault["label"],
        "restored_count": restored,
        "verified_count": matched,
        "total_files": total,
        "success_rate": round((matched / total) * 100.0, 1) if total else 100.0,
        "restored_at": utc_now_iso(),
    }


def scan_uploaded_items(items: list[tuple[str, bytes]]) -> dict[str, Any]:
    """Analyze browser-selected/dropped local files strictly in memory (works locally & on Vercel)."""
    from .crypto_utils import compute_sha256_bytes

    files_scanned = 0
    total_bytes = 0
    findings: list[dict[str, Any]] = []
    risk_counts = {"high": 0, "medium": 0, "low": 0, "safe": 0}
    category_counts = {
        "locked_extension": 0,
        "ransom_note": 0,
        "high_entropy": 0,
        "double_extension": 0,
        "suspicious_script": 0,
        "disguised_executable": 0,
    }

    for rel_name, payload in items:
        clean_name = rel_name.replace("\\", "/").lstrip("/") or "uploaded_file"
        filename = Path(clean_name).name
        ext = Path(filename).suffix.lower()
        size_bytes = len(payload)
        files_scanned += 1
        total_bytes += size_bytes

        sample = payload[:131_072]
        header = sample[:16]
        file_score, reasons, categories, entropy = _inspect_file_content(
            filename=filename,
            size_bytes=size_bytes,
            ext=ext,
            header_bytes=header,
            sample_bytes=sample,
        )
        for cat in categories:
            category_counts[cat] = category_counts.get(cat, 0) + 1

        if file_score >= 65:
            risk = "high"
            risk_counts["high"] += 1
        elif file_score >= 30:
            risk = "medium"
            risk_counts["medium"] += 1
        elif file_score > 0:
            risk = "low"
            risk_counts["low"] += 1
        else:
            risk = "safe"
            risk_counts["safe"] += 1

        if file_score > 0:
            findings.append({
                "rel_path": clean_name,
                "full_path": clean_name,
                "filename": filename,
                "extension": ext,
                "size_bytes": size_bytes,
                "entropy": entropy,
                "risk": risk,
                "score": file_score,
                "reasons": reasons,
                "categories": categories,
                "sha256": compute_sha256_bytes(payload),
                "in_sandbox": False,
            })

    findings.sort(key=lambda item: (-item["score"], item["rel_path"]))

    overall_score = 0.0
    if risk_counts["high"] > 0:
        overall_score = min(100.0, 68.0 + risk_counts["high"] * 5.0 + risk_counts["medium"] * 2.0)
    elif risk_counts["medium"] > 0:
        overall_score = min(64.0, 35.0 + risk_counts["medium"] * 6.0)
    elif risk_counts["low"] > 0:
        overall_score = min(30.0, 10.0 + risk_counts["low"] * 3.0)

    if overall_score >= 65:
        verdict = "Threats Found"
        summary_text = (
            f"Found {risk_counts['high']} high-risk file(s) and {risk_counts['medium']} suspicious file(s) "
            "in the uploaded local files."
        )
    elif overall_score >= 30:
        verdict = "Needs Attention"
        summary_text = (
            f"No obvious locked ransomware files found, but {risk_counts['medium']} file(s) look unusual."
        )
    else:
        verdict = "Safe"
        summary_text = f"Checked {files_scanned} uploaded file(s) — zero ransomware or malware signs detected."

    return {
        "scan_id": uuid.uuid4().hex[:10],
        "timestamp": utc_now_iso(),
        "target_path": f"Selected Files ({files_scanned} local file{'s' if files_scanned != 1 else ''})",
        "read_only": True,
        "verdict": verdict,
        "overall_score": round(overall_score, 1),
        "summary_text": summary_text,
        "files_scanned": files_scanned,
        "total_bytes": total_bytes,
        "skipped_unreadable": 0,
        "truncated": False,
        "risk_counts": risk_counts,
        "category_counts": category_counts,
        "findings": findings[:200],
    }
