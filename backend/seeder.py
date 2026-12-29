"""Auto-seeder for `./sandbox/` and baseline snapshot creator in `./snapshots/baseline/`."""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import zlib
from pathlib import Path
from typing import Any

from .config import BASELINE_DIR, SANDBOX_DIR, SUBDIRS, assert_inside_baseline, assert_inside_sandbox, ensure_dirs
from .crypto_utils import compute_file_entropy, compute_sha256
from .database import Database


def _make_simple_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    """Create a valid, deterministic low-entropy RGB PNG with simple stripe bands."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type 0
        for x in range(width):
            shade = 25 if (x // 8 + y // 8) % 2 == 0 else 0
            raw.extend((
                min(255, rgb[0] + shade),
                min(255, rgb[1] + shade),
                min(255, rgb[2] + shade),
            ))

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack("!I", len(payload)) + tag + payload + struct.pack("!I", crc)

    header = b"\x89PNG\r\n\x1a\n"
    ihdr = chunk(b"IHDR", struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0))
    idat = chunk(b"IDAT", zlib.compress(bytes(raw), level=1))
    iend = chunk(b"IEND", b"")
    return header + ihdr + idat + iend


def _make_bmp_image(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    """Create a deterministic uncompressed BMP image (moderate/low entropy for clear delta)."""
    row_size = (width * 3 + 3) & ~3
    pixel_array_size = row_size * height
    file_size = 54 + pixel_array_size

    file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, 54)
    dib_header = struct.pack(
        "<IIIHHIIIIII",
        40,
        width,
        height,
        1,
        24,
        0,
        pixel_array_size,
        2835,
        2835,
        0,
        0,
    )
    pixels = bytearray()
    for y in range(height):
        row = bytearray()
        for x in range(width):
            band = 30 if ((x // 10) + (y // 10)) % 2 == 0 else 0
            r = min(255, rgb[0] + band)
            g = min(255, rgb[1] + band)
            b = min(255, rgb[2] + band)
            row.extend((b, g, r))
        while len(row) < row_size:
            row.append(0)
        pixels.extend(row)
    return file_header + dib_header + bytes(pixels)


def _generate_seed_manifest() -> list[tuple[str, bytes]]:
    """Return 48 realistic dummy files across finance, hr, engineering, and public."""
    files: list[tuple[str, bytes]] = []

    # ── FINANCE (12 files) ────────────────────────────────────────────────
    for q in (1, 2, 3, 4):
        rows = ["quarter,department,budget_usd,actual_usd,variance_usd,status"]
        for dept, base in [("Core Infra", 180000), ("Security Ops", 125000), ("R&D Labs", 240000), ("Marketing", 95000), ("Compliance", 62000)]:
            actual = base + (q * 4100) - 2300
            rows.append(f"Q{q}-2026,{dept},{base},{actual},{actual - base},Approved")
        files.append((f"finance/q{q}_2026_budget_report.csv", ("\n".join(rows) + "\n").encode()))

    ledger_lines = ["tx_id,date,vendor,category,amount_usd,approved_by"]
    vendors = ["Acme Cloud Services", "Vertex Legal LLP", "Northstar Data Systems", "Cobalt Energy Grid", "Helios Logistics"]
    for i in range(1, 26):
        vendor = vendors[i % len(vendors)]
        ledger_lines.append(f"TX-{202600 + i},2026-11-{(i % 28) + 1:02d},{vendor},Operations,{1450 + i * 215}.00,finance_lead")
    files.append(("finance/general_ledger_nov_2026.csv", ("\n".join(ledger_lines) + "\n").encode()))

    files.append((
        "finance/audit_compliance_summary.md",
        (
            "# Annual Financial Audit Summary (2026)\n\n"
            "## Executive Overview\n"
            "All quarterly reconciliations for FY2026 passed internal control verification.\n"
            "Zero material discrepancies were recorded across accounts payable or treasury accounts.\n\n"
            "## Key Controls Verified\n"
            "- Dual approval enforced for disbursements exceeding $25,000.\n"
            "- Immutable nightly ledger snapshots mirrored to isolated vault storage.\n"
            "- SHA-256 checksum validation confirmed on all archived statements.\n"
        ).encode(),
    ))

    files.append((
        "finance/treasury_policy.txt",
        (
            "TREASURY & CASH MANAGEMENT POLICY v4.2\n"
            "======================================\n"
            "1. Minimum operating liquidity reserve: 120 days of payroll and infrastructure cost.\n"
            "2. Weekly reconciliation scheduled every Friday at 16:00 UTC.\n"
            "3. All vendor banking changes require out-of-band callback verification.\n"
            "4. Backup ledgers must remain read-only after monthly close.\n"
        ).encode(),
    ))

    invoice_batch = {
        "batch_id": "INV-2026-12-09",
        "currency": "USD",
        "records": [
            {"id": f"INV-{400 + i}", "account": f"ACCT-9{i:02d}", "amount": 2100.0 + i * 475.5, "due": "2027-01-15", "status": "scheduled"}
            for i in range(12)
        ],
    }
    files.append(("finance/pending_invoices_batch.json", json.dumps(invoice_batch, indent=2).encode()))

    files.append((
        "finance/tax_filing_checklist.txt",
        (
            "CORPORATE TAX FILING CHECKLIST - FY2026\n"
            "- [x] Reconcile federal withholding records\n"
            "- [x] Validate R&D credit documentation\n"
            "- [x] Archive vendor W-9 and W-8BEN forms\n"
            "- [ ] Final CFO sign-off scheduled for January 12\n"
        ).encode(),
    ))

    files.append((
        "finance/payroll_forecast_2027.csv",
        (
            "month,headcount,gross_payroll_usd,benefits_usd,total_usd\n"
            "2027-01,148,1420000,284000,1704000\n"
            "2027-02,152,1458000,291600,1749600\n"
            "2027-03,155,1489000,297800,1786800\n"
            "2027-04,160,1536000,307200,1843200\n"
        ).encode(),
    ))

    files.append((
        "finance/risk_register.md",
        (
            "# Financial Risk Register\n\n"
            "| ID | Risk | Likelihood | Impact | Mitigation |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| FR-01 | Ransomware ledger lockup | Medium | High | Isolated immutable backups + CodeLock |\n"
            "| FR-02 | Currency FX swing | Medium | Medium | Quarterly forward contracts |\n"
            "| FR-03 | Invoice spoofing | Low | High | Dual verification workflow |\n"
        ).encode(),
    ))

    files.append(("finance/revenue_chart_preview.bmp", _make_bmp_image(64, 48, (30, 120, 180))))

    # ── HR (12 files) ─────────────────────────────────────────────────────
    emp_lines = ["emp_id,full_name,department,role,location,start_date,status"]
    sample_names = [
        ("Aarav Mehta", "Engineering", "Senior Backend Engineer", "Bengaluru"),
        ("Maya Lin", "Security", "SOC Lead Analyst", "Singapore"),
        ("Daniel Brooks", "Finance", "Controller", "New York"),
        ("Priya Nair", "Engineering", "ML Systems Engineer", "Hyderabad"),
        ("Sofia Reyes", "HR", "People Operations Manager", "Madrid"),
        ("Kenji Sato", "Engineering", "SRE Architect", "Tokyo"),
        ("Amara Okafor", "Compliance", "Risk Officer", "London"),
        ("Liam Gallagher", "Public Affairs", "Comms Specialist", "Dublin"),
        ("Elena Petrova", "Security", "Threat Hunter", "Berlin"),
        ("Rohan Verma", "Engineering", "Frontend Engineer", "Pune"),
        ("Hannah Kim", "HR", "Talent Partner", "Seoul"),
        ("Lucas Silva", "Finance", "FP&A Analyst", "Sao Paulo"),
    ]
    for idx, (name, dept, role, loc) in enumerate(sample_names, start=1001):
        emp_lines.append(f"EMP-{idx},{name},{dept},{role},{loc},2024-0{(idx % 9) + 1}-15,Active")
    files.append(("hr/employee_directory_2026.csv", ("\n".join(emp_lines) + "\n").encode()))

    files.append((
        "hr/employee_handbook_2026.md",
        (
            "# Employee Handbook (2026 Edition)\n\n"
            "## Code of Conduct\n"
            "We maintain a transparent, security-first, and inclusive engineering culture.\n\n"
            "## Security Responsibilities\n"
            "- Never download unverified executables onto corporate endpoints.\n"
            "- Report suspected phishing or unexpected file-encryption prompts to SOC immediately.\n"
            "- Complete annual tabletop incident-response training.\n"
        ).encode(),
    ))

    files.append((
        "hr/onboarding_checklist.txt",
        (
            "NEW HIRE ONBOARDING CHECKLIST\n"
            "1. Provision SSO account with hardware MFA key.\n"
            "2. Assign role-based least-privilege repository access.\n"
            "3. Complete Security & Ransomware Hygiene module.\n"
            "4. Schedule 30/60/90 day check-in with hiring manager.\n"
        ).encode(),
    ))

    files.append((
        "hr/benefits_overview_2026.md",
        (
            "# Global Benefits Overview\n\n"
            "- Comprehensive health, dental, and vision coverage starting day one.\n"
            "- 24 days paid annual leave plus local public holidays.\n"
            "- Annual $2,000 learning & security certification stipend.\n"
            "- Flexible hybrid work schedule across regional hubs.\n"
        ).encode(),
    ))

    for dept in ("engineering", "finance", "security"):
        files.append((
            f"hr/hiring_plan_{dept}.json",
            json.dumps(
                {
                    "department": dept,
                    "fiscal_year": 2027,
                    "open_roles": [
                        {"title": f"{dept.title()} Specialist I", "priority": "P1", "target_q": "Q1-2027"},
                        {"title": f"Senior {dept.title()} Lead", "priority": "P2", "target_q": "Q2-2027"},
                    ],
                },
                indent=2,
            ).encode(),
        ))

    files.append((
        "hr/leave_balance_snapshot.csv",
        (
            "emp_id,pto_accrued_days,pto_used_days,pto_remaining_days\n"
            + "\n".join(f"EMP-{1001 + i},24,{5 + (i % 8)},{19 - (i % 8)}" for i in range(12))
            + "\n"
        ).encode(),
    ))

    files.append((
        "hr/remote_work_policy.txt",
        (
            "REMOTE & HYBRID WORK POLICY\n"
            "Core collaboration hours: 10:00-15:00 local team window.\n"
            "Company laptops must enforce full-disk encryption and endpoint telemetry.\n"
        ).encode(),
    ))

    files.append((
        "hr/incident_escalation_contacts.csv",
        (
            "role,name,extension,channel\n"
            "CISO,Elena Petrova,x4101,#sec-incident\n"
            "SOC Lead,Maya Lin,x4102,#sec-soc-live\n"
            "IT Recovery,Kenji Sato,x4110,#infra-dr\n"
            "Legal Counsel,Amara Okafor,x4205,#legal-escalation\n"
        ).encode(),
    ))

    files.append(("hr/training_completion_2026.csv", (
        "module,assigned,completed,completion_pct\n"
        "Phishing Defense,148,146,98.6\n"
        "Ransomware Response,148,145,98.0\n"
        "Data Classification,148,142,95.9\n"
    ).encode()))

    files.append(("hr/org_badge_template.bmp", _make_bmp_image(64, 48, (40, 145, 110))))

    # ── ENGINEERING (12 files) ────────────────────────────────────────────
    files.append((
        "engineering/architecture_spec.md",
        (
            "# CodeLock Zero-Trust Architecture Specification\n\n"
            "## Pipeline Stages\n"
            "1. Watchdog FS Telemetry captures create/modify/delete/rename events inside sandbox.\n"
            "2. Feature Extractor computes sliding-window rates and Shannon entropy deltas.\n"
            "3. Hybrid Detection Engine scores anomalies (0-100) and emits WebSocket alerts.\n"
            "4. Integrity Recovery Engine restores files from immutable baseline snapshots.\n"
        ).encode(),
    ))

    files.append((
        "engineering/service_config.yaml",
        (
            "service: codelock-monitor\n"
            "environment: controlled-sandbox\n"
            "telemetry:\n"
            "  window_seconds: 10\n"
            "  max_entropy_sample_bytes: 131072\n"
            "alerts:\n"
            "  suspicious_threshold: 35\n"
            "  ransomware_threshold: 65\n"
        ).encode(),
    ))

    files.append((
        "engineering/schema_migrations.sql",
        (
            "CREATE TABLE IF NOT EXISTS telemetry_events (\n"
            "    id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
            "    event_ts TEXT NOT NULL,\n"
            "    file_path TEXT NOT NULL,\n"
            "    entropy_delta REAL NOT NULL,\n"
            "    severity_score REAL NOT NULL\n"
            ");\n"
            "CREATE INDEX IF NOT EXISTS idx_events_ts ON telemetry_events(event_ts);\n"
        ).encode(),
    ))

    files.append((
        "engineering/api_endpoints.json",
        json.dumps(
            {
                "version": "1.0.0",
                "endpoints": [
                    {"method": "GET", "path": "/api/state"},
                    {"method": "GET", "path": "/api/files"},
                    {"method": "POST", "path": "/api/simulate/legit-bulk"},
                    {"method": "POST", "path": "/api/simulate/ransomware"},
                    {"method": "POST", "path": "/api/recover"},
                    {"method": "GET", "path": "/api/evaluation"},
                ],
            },
            indent=2,
        ).encode(),
    ))

    files.append((
        "engineering/entropy_detector.py",
        (
            "\"\"\"Reference Shannon entropy calculation module.\"\"\"\n\n"
            "import math\n"
            "from collections import Counter\n\n"
            "def shannon_entropy(payload: bytes) -> float:\n"
            "    if not payload:\n"
            "        return 0.0\n"
            "    total = len(payload)\n"
            "    freq = Counter(payload)\n"
            "    return -sum((c / total) * math.log2(c / total) for c in freq.values())\n"
        ).encode(),
    ))

    files.append((
        "engineering/deployment_runbook.md",
        (
            "# Deployment & Disaster Recovery Runbook\n\n"
            "## RTO / RPO Targets\n"
            "- Recovery Time Objective (RTO): < 5 seconds for sandbox restoration.\n"
            "- Recovery Point Objective (RPO): Baseline immutable snapshot hash.\n"
            "- Integrity Check: 100% SHA-256 verification required before declaring SECURE.\n"
        ).encode(),
    ))

    files.append((
        "engineering/ci_pipeline.yml",
        (
            "name: codelock-ci\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  verify:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: echo 'Running integrity and unit tests'\n"
        ).encode(),
    ))

    files.append((
        "engineering/telemetry_sample.log",
        (
            "\n".join(
                f"2026-12-29T09:{i:02d}:12Z INFO monitor.health files=48 severity=2.4 status=SECURE"
                for i in range(25)
            )
            + "\n"
        ).encode(),
    ))

    files.append((
        "engineering/benchmark_targets.csv",
        (
            "metric,target,actual_baseline\n"
            "detection_accuracy,>95%,100%\n"
            "false_positive_rate,<5%,0%\n"
            "mean_detection_latency_ms,<1500,420\n"
            "sha256_recovery_match_pct,100%,100%\n"
        ).encode(),
    ))

    files.append((
        "engineering/release_notes_v2.md",
        (
            "# Release Notes v2.4\n\n"
            "- Added real-time entropy delta tracking per modified file.\n"
            "- Reduced false positives on legitimate archival batch writes.\n"
            "- Upgraded WebSocket telemetry feed to sub-second pushes.\n"
        ).encode(),
    ))

    files.append((
        "engineering/threat_model.txt",
        (
            "THREAT MODEL SUMMARY - PS 07\n"
            "Primary Adversary: Fast-encrypting ransomware process targeting user directories.\n"
            "Key Indicators: High Shannon entropy delta (+2.0+), mass .locked renames, rapid file bursts.\n"
            "Countermeasure: Behavior-based scoring + isolated baseline snapshot recovery.\n"
        ).encode(),
    ))

    files.append(("engineering/topology_diagram.bmp", _make_bmp_image(64, 48, (90, 95, 190))))

    # ── PUBLIC (12 files) ─────────────────────────────────────────────────
    files.append((
        "public/press_release_2026.md",
        (
            "# Press Release: Launching CodeLock Resilience Framework\n\n"
            "Today at the Cyber in Disruption Defense Hackathon, our team unveiled CodeLock,\n"
            "a real-time ransomware detection and SHA-256 verified recovery platform.\n"
        ).encode(),
    ))

    files.append((
        "public/product_faq.txt",
        (
            "FREQUENTLY ASKED QUESTIONS\n"
            "Q: Does CodeLock modify files outside the sandbox?\n"
            "A: Never. Strict canonical path guards confine every operation to ./sandbox/.\n"
            "Q: How are false positives minimized?\n"
            "A: Behavioral rules combine entropy delta, rename ratio, extension spikes, and event rate.\n"
        ).encode(),
    ))

    files.append((
        "public/status_page.html",
        (
            "<!doctype html>\n<html><head><title>System Status</title></head>"
            "<body><h1>All Systems Operational</h1><p>Last verified baseline: SECURE</p></body></html>\n"
        ).encode(),
    ))

    files.append((
        "public/security_whitepaper_summary.md",
        (
            "# Security Whitepaper Executive Summary\n\n"
            "Traditional signature antivirus fails against zero-day ransomware bursts.\n"
            "CodeLock observes behavioral side effects directly at the filesystem boundary\n"
            "and guarantees cryptographic recovery via SHA-256 snapshot verification.\n"
        ).encode(),
    ))

    files.append((
        "public/contact_directory.csv",
        (
            "team,email,hours\n"
            "Support,support@example-codelock.local,24x7\n"
            "Security Reports,security@example-codelock.local,24x7\n"
            "Media Inquiries,press@example-codelock.local,09:00-17:00 UTC\n"
        ).encode(),
    ))

    files.append((
        "public/brand_guidelines.txt",
        (
            "BRAND GUIDELINES\n"
            "Primary Palette: Deep Slate (#0b1120), Cyber Cyan (#22d3ee), Safe Emerald (#10b981)\n"
            "Alert Palette: Amber (#f59e0b), Critical Rose (#f43f5e)\n"
        ).encode(),
    ))

    files.append((
        "public/changelog.txt",
        (
            "CHANGELOG\n"
            "2026-12-29: Initial hackathon release PS 07.\n"
            "2026-12-28: Added SHA-256 integrity audit report.\n"
            "2026-12-27: Completed watchdog telemetry engine.\n"
        ).encode(),
    ))

    files.append((
        "public/customer_case_study.md",
        (
            "# Case Study: Rapid Recovery Under Disruption\n\n"
            "During simulated ransomware drills, CodeLock detected encryption within 600ms\n"
            "and restored 100% of baseline files with verified SHA-256 checksums.\n"
        ).encode(),
    ))

    files.append((
        "public/events_schedule_2027.csv",
        (
            "date,event,city,track\n"
            "2027-02-14,Cyber Resilience Summit,Bengaluru,Defense\n"
            "2027-04-20,Zero Trust Expo,Singapore,IR Automation\n"
            "2027-07-11,Hackathon Finals,Hyderabad,PS 07\n"
        ).encode(),
    ))

    files.append((
        "public/sitemap.xml",
        (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<urlset>\n"
            "  <url><loc>https://codelock.local/</loc></url>\n"
            "  <url><loc>https://codelock.local/security</loc></url>\n"
            "  <url><loc>https://codelock.local/status</loc></url>\n"
            "</urlset>\n"
        ).encode(),
    ))

    files.append((
        "public/partner_manifest.json",
        json.dumps(
            {"partners": ["ShieldOps", "VaultGuard", "TrustHash Labs"], "tier": "Ecosystem"},
            indent=2,
        ).encode(),
    ))

    files.append(("public/company_banner.png", _make_simple_png(64, 48, (18, 130, 162))))

    return files


def _clear_directory_contents(directory: Path, guard_fn) -> None:
    if not directory.exists():
        return
    for child in list(directory.iterdir()):
        guard_fn(child)
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()


def seed_sandbox_and_baseline(db: Database, force_reseed: bool = False) -> list[dict[str, Any]]:
    """Seed `./sandbox/` with 48 realistic dummy files and snapshot to `./snapshots/baseline/`."""
    ensure_dirs()

    existing_baseline = db.get_baseline_files()
    baseline_files_on_disk = [p for p in BASELINE_DIR.rglob("*") if p.is_file()]
    sandbox_files_on_disk = [p for p in SANDBOX_DIR.rglob("*") if p.is_file()]

    if not force_reseed and existing_baseline and baseline_files_on_disk and sandbox_files_on_disk:
        return existing_baseline

    # Wipe both sandbox and baseline cleanly (strictly guarded)
    _clear_directory_contents(SANDBOX_DIR, assert_inside_sandbox)
    _clear_directory_contents(BASELINE_DIR, assert_inside_baseline)
    ensure_dirs()

    manifest = _generate_seed_manifest()
    rows: list[dict[str, Any]] = []
    combined_hash = hashlib.sha256()

    for rel_path, payload in manifest:
        sandbox_file = assert_inside_sandbox(SANDBOX_DIR / rel_path)
        baseline_file = assert_inside_baseline(BASELINE_DIR / rel_path)

        sandbox_file.parent.mkdir(parents=True, exist_ok=True)
        baseline_file.parent.mkdir(parents=True, exist_ok=True)

        sandbox_file.write_bytes(payload)
        baseline_file.write_bytes(payload)

        sha = compute_sha256(baseline_file)
        entropy = compute_file_entropy(baseline_file)
        folder = rel_path.split("/")[0]
        combined_hash.update(f"{rel_path}:{sha}\n".encode())

        rows.append({
            "rel_path": rel_path,
            "folder": folder,
            "filename": sandbox_file.name,
            "extension": sandbox_file.suffix.lower(),
            "size_bytes": len(payload),
            "sha256": sha,
            "baseline_entropy": entropy,
        })

    db.upsert_baseline_files(
        rows=rows,
        snapshot_name="baseline-v1",
        root_hash=combined_hash.hexdigest(),
    )
    return rows


def restore_sandbox_from_baseline(db: Database) -> dict[str, Any]:
    """Restore every file in `./sandbox/` from `./snapshots/baseline/` and clean artifacts."""
    ensure_dirs()
    baseline_rows = db.get_baseline_files()
    baseline_map = {r["rel_path"]: r for r in baseline_rows}

    restored_count = 0
    removed_artifacts = 0

    # Remove extra/malicious artifacts strictly inside sandbox
    for path in sorted(SANDBOX_DIR.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        assert_inside_sandbox(path)
        if path.is_file():
            rel = path.relative_to(SANDBOX_DIR).as_posix()
            if rel not in baseline_map:
                path.unlink(missing_ok=True)
                removed_artifacts += 1
        elif path.is_dir():
            rel = path.relative_to(SANDBOX_DIR).as_posix()
            if rel not in SUBDIRS:
                try:
                    path.rmdir()
                except OSError:
                    pass

    # Restore any missing or mismatched baseline file
    for rel_path, meta in baseline_map.items():
        src = assert_inside_baseline(BASELINE_DIR / rel_path)
        dst = assert_inside_sandbox(SANDBOX_DIR / rel_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        needs_restore = not dst.exists()
        if not needs_restore:
            try:
                needs_restore = compute_sha256(dst) != meta["sha256"]
            except OSError:
                needs_restore = True
        if needs_restore and src.exists():
            shutil.copy2(src, dst)
            restored_count += 1

    return {
        "files_restored": restored_count,
        "artifacts_removed": removed_artifacts,
    }
