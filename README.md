# CodeLock — Ransomware Detection & Data Recovery Framework

**Hackathon Problem Statement:** PS 07 – Ransomware Detection and Data Recovery Framework  
**Domain:** Domain 04 – Cyber in Disruption Defense

CodeLock is a full-stack ransomware resilience platform built with **FastAPI + watchdog + WebSockets + SQLite** and **React + Vite + Tailwind CSS + Recharts**. It monitors files in real time, distinguishes ransomware-like bursts from normal bulk edits, scans user-selected local folders read-only, reduces damage via early auto-containment, keeps services online during attacks, offers a safe threat deletion pop-up inside `./sandbox/`, and restores data with SHA-256 verification.

> **Safety Guarantee:** Simulations and one-click threat deletion are strictly guarded inside `./sandbox/` via canonical path validation (`assert_inside_sandbox`). Local PC scans and live folder watching are strictly **read-only** and never alter your personal files.

---

## Key Features

- **Real-Time File Monitoring (`watchdog`):** Tracks file creation, modification, deletion, and rename activity live — both inside `./sandbox/` and in any user-chosen local folder (**Live Watch Folder**).
- **Behavior-Based Threat Detection & Risk Scoring (`0–100`):** Combines Shannon entropy delta, suspicious extensions (`.locked`, `.encrypted`, etc.), rename ratio, burst velocity, cross-folder spread, and ransom-note patterns to classify activity as **Low Risk**, **Medium Risk**, or **High Risk**.
- **Scan My PC (Read-Only):** Checks local folders (Desktop, Documents, Downloads, Pictures, or any custom path) for ransomware extensions, ransom notes, disguised double extensions (`.pdf.exe`), risky scripts, and high-entropy files.
- **Threat Delete Pop-Up Modal:** Automatically opens when threat files are detected during a scan, with checkboxes, risk badges, and safe deletion inside `./sandbox/` (plus a one-click **Test Threat Delete Popup** button with 4 harmless demo threat samples).
- **Auto-Stop Containment (Reduce Damage):** Halts simulated ransomware bursts immediately on detection and reports exactly how many files were saved.
- **Protect Important Systems & Zero-Downtime Continuity:** Mark critical folders (`finance`, `hr`, `engineering`, `public`) as high-priority shields; core services automatically fail over to isolated standby nodes (`100% Online`, `0 ms Downtime`).
- **Backup, Restore Points & SHA-256 Recovery:** Restores compromised/deleted files from the immutable baseline snapshot, named **Restore Points**, or **Protected Local Backup Vaults**, verifying every restored file with SHA-256 fingerprints.
- **Accuracy Proof & Activity Log:** Live confusion matrix, accuracy/precision/recall/false-positive rate, side-by-side ransomware vs. legitimate bulk comparison chart, and searchable SQLite event log.

---

## Project Structure

```text
codelock/
├── backend/
│   ├── config.py          # Paths, thresholds, canonical sandbox/baseline guards
│   ├── crypto_utils.py    # SHA-256 streaming hash & Shannon entropy utilities
│   ├── database.py        # SQLite store (baselines, events, alerts, scans, vaults, restore points)
│   ├── seeder.py          # Seeds 48 dummy files across 4 folders + baseline snapshot
│   ├── detection.py       # Sliding-window feature extractor + 0–100 scoring engine
│   ├── monitor.py         # Watchdog sandbox monitor + live blast-radius comparator
│   ├── local_monitor.py   # Read-only real-time watchdog watcher for local folders
│   ├── scanner.py         # Read-only local security scanner + protected backup vaults
│   ├── resilience.py      # Auto-containment, critical shields, restore points, failover continuity
│   ├── simulator.py       # Safe simulators (legit-bulk, ransomware, reset)
│   ├── recovery.py        # Automated restore + before/after SHA-256 verifier
│   └── main.py            # FastAPI REST API + /ws/monitor WebSocket broadcaster
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   ├── KpiBar.tsx
│   │   │   ├── DemoControlBar.tsx
│   │   │   ├── LiveTelemetryChart.tsx
│   │   │   ├── BlastRadiusView.tsx
│   │   │   ├── AlertFeed.tsx
│   │   │   ├── LocalScannerPanel.tsx
│   │   │   ├── ThreatDeleteModal.tsx
│   │   │   ├── ProtectionPanel.tsx
│   │   │   ├── RecoveryPanel.tsx
│   │   │   ├── EvaluationPanel.tsx
│   │   │   └── EventLogPanel.tsx
│   │   ├── types.ts
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── package.json
│   └── vite.config.js
├── start_codelock.bat     # One-click Windows launcher
├── start_codelock.ps1     # One-click PowerShell launcher
├── requirements.txt
└── README.md
```

---

## Quickstart (Under 2 Minutes)

### Option A: One-Click Launcher (Windows)
Double-click **`start_codelock.bat`** — it sets up dependencies if missing, waits for the backend `/api/health` check, starts the frontend, and opens `http://localhost:5173`.

### Option B: Manual Commands

**Terminal 1 — Backend:**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 — Frontend:**
```bash
cd frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** (API docs at `http://127.0.0.1:8000/docs`).

> **Note:** On Windows, macOS, and Linux, `sandbox/`, `snapshots/`, and `backend/data/` are automatically generated on first startup and ignored by git.

---

## Key REST & WebSocket Endpoints

| Protocol / Method | Endpoint | Description |
| --- | --- | --- |
| `WS` | `/ws/monitor` | Live telemetry ticks, events, alerts, containment & failover status |
| `GET` | `/api/state` | System status, severity score, blast-radius summary, protection & continuity |
| `GET` | `/api/files` | Per-file baseline vs. live SHA-256 hash, entropy delta, and status |
| `POST` | `/api/simulate/legit-bulk` | Low-entropy legitimate bulk update & archive copy in `./sandbox/` |
| `POST` | `/api/simulate/ransomware` | Safe high-entropy `.locked` burst in `./sandbox/` |
| `POST` | `/api/recover` | Restores baseline snapshot & verifies all SHA-256 hashes |
| `POST` | `/api/simulate/reset` | Resets sandbox cleanly to baseline |
| `POST` | `/api/scanner/scan` | Strictly read-only security scan of a local folder |
| `POST` | `/api/local-monitor/start` | Starts read-only live monitoring on a local folder |
| `POST` | `/api/sandbox/seed-threats` | Drops 4 safe demo threat files inside `./sandbox/` |
| `POST` | `/api/sandbox/threats/delete` | Safely deletes selected threat files inside `./sandbox/` |
| `POST` | `/api/protected-vaults/backup` | Creates a SHA-256 backed-up local vault copy |
| `POST` | `/api/protection/settings` | Updates auto-stop, auto-recover & critical folder shields |
| `GET` | `/api/continuity/status` | Live service continuity & failover metrics |
| `POST` | `/api/snapshots/create` | Saves a named point-in-time restore point |
| `GET` | `/api/evaluation` | Detection accuracy, precision, recall, FPR & comparison logs |
