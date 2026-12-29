import { useEffect, useState } from "react";
import {
  FolderSearch,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  HardDrive,
  Lock,
  Loader2,
  CheckCircle2,
  RotateCcw,
  FileWarning,
  Save,
  Eye,
  Square,
  Trash2,
  Bug,
  Upload,
} from "lucide-react";
import type {
  ProtectedVault,
  ScanFinding,
  ScanHistoryItem,
  ScanPreset,
  ScanReport,
  VaultVerifyResult,
} from "../types";
import { ThreatDeleteModal } from "./ThreatDeleteModal";

interface LocalMonitorStatus {
  watching: boolean;
  watch_path: string | null;
  started_at: string | null;
  risk_level: "Low Risk" | "Medium Risk" | "High Risk";
  risk_score: number;
  classification: string;
  counts: { created: number; modified: number; deleted: number; moved: number };
  events: {
    timestamp: string;
    action: string;
    rel_path: string;
    prev_path: string | null;
    entropy: number | null;
    entropy_delta: number;
    risk: "Low" | "Medium" | "High";
    reason: string;
    score: number;
  }[];
  affected_files: {
    timestamp: string;
    action: string;
    rel_path: string;
    risk: "Low" | "Medium" | "High";
    reason: string;
  }[];
}

export function LocalScannerPanel() {
  const [presets, setPresets] = useState<ScanPreset[]>([]);
  const [pathInput, setPathInput] = useState("");
  const [vaultLabel, setVaultLabel] = useState("");
  const [scanning, setScanning] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [vaults, setVaults] = useState<ProtectedVault[]>([]);
  const [vaultChecks, setVaultChecks] = useState<Record<string, VaultVerifyResult>>({});
  const [busyVault, setBusyVault] = useState<string | null>(null);
  const [liveWatch, setLiveWatch] = useState<LocalMonitorStatus | null>(null);
  const [watchBusy, setWatchBusy] = useState(false);
  const [seedingThreats, setSeedingThreats] = useState(false);
  const [deletingThreats, setDeletingThreats] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [modalFindings, setModalFindings] = useState<ScanFinding[]>([]);
  const [uploading, setUploading] = useState(false);

  const loadMeta = async () => {
    try {
      const [pRes, hRes, vRes, wRes] = await Promise.all([
        fetch("/api/scanner/presets"),
        fetch("/api/scanner/history"),
        fetch("/api/protected-vaults"),
        fetch("/api/local-monitor/status"),
      ]);
      if (pRes.ok) {
        const data = await pRes.json();
        setPresets(data.presets ?? []);
        setPathInput((prev) => prev || (data.presets?.[0]?.path ?? ""));
      }
      if (hRes.ok) setHistory((await hRes.json()).history ?? []);
      if (vRes.ok) setVaults((await vRes.json()).vaults ?? []);
      if (wRes.ok) setLiveWatch(await wRes.json());
    } catch {
      setError("Backend server is not running on port 8000. Double-click start_codelock.bat to start both servers.");
    }
  };

  useEffect(() => {
    void loadMeta();
  }, []);

  // Poll live local-folder monitor every 2s while watching
  useEffect(() => {
    if (!liveWatch?.watching) return;
    const timer = window.setInterval(async () => {
      try {
        const res = await fetch("/api/local-monitor/status");
        if (res.ok) setLiveWatch(await res.json());
      } catch {
        // ignore transient poll errors
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [liveWatch?.watching]);

  const handleStartWatch = async () => {
    const target = pathInput.trim();
    if (!target) {
      setError("Enter a folder path first to start live monitoring.");
      return;
    }
    setError(null);
    setWatchBusy(true);
    try {
      const res = await fetch("/api/local-monitor/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: target }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Could not start watching that folder.");
      } else {
        setLiveWatch(data);
        setNotice(`Live monitoring started (read-only) for ${data.watch_path}`);
      }
    } catch {
      setError("Backend server is not running on port 8000. Double-click start_codelock.bat to start both servers.");
    } finally {
      setWatchBusy(false);
    }
  };

  const handleStopWatch = async () => {
    setWatchBusy(true);
    try {
      const res = await fetch("/api/local-monitor/stop", { method: "POST" });
      if (res.ok) {
        setLiveWatch(await res.json());
        setNotice("Live folder monitoring stopped.");
      }
    } finally {
      setWatchBusy(false);
    }
  };

  const handleScan = async (overridePath?: string) => {
    const target = (overridePath ?? pathInput).trim();
    if (!target) {
      setError("Please select or enter a folder path to scan.");
      return;
    }
    setError(null);
    setNotice(null);
    setScanning(true);
    try {
      const res = await fetch("/api/scanner/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: target }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Could not scan that folder.");
      } else {
        setReport(data);
        setPathInput(data.target_path);
        void loadMeta();
        if (data.findings && data.findings.length > 0) {
          setModalFindings(data.findings);
          setModalOpen(true);
        }
      }
    } catch {
      setError("Backend server is not running on port 8000. Double-click start_codelock.bat to start both servers.");
    } finally {
      setScanning(false);
    }
  };

  const handleUploadScan = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setError(null);
    setNotice(null);
    setUploading(true);
    try {
      const form = new FormData();
      Array.from(fileList).forEach((f) => form.append("files", f, f.name));
      const res = await fetch("/api/scanner/scan-upload", {
        method: "POST",
        body: form,
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Could not scan selected files.");
      } else {
        setReport(data);
        if (data.findings && data.findings.length > 0) {
          setModalFindings(data.findings);
          setModalOpen(true);
        }
        setNotice(`Scanned ${data.files_scanned} picked file(s) — verdict: ${data.verdict}.`);
        void loadMeta();
      }
    } catch {
      setError("Could not reach the backend server to scan uploaded files.");
    } finally {
      setUploading(false);
    }
  };

  const handleSeedDemoThreats = async () => {
    setError(null);
    setNotice(null);
    setSeedingThreats(true);
    try {
      const res = await fetch("/api/sandbox/seed-threats", { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Could not add demo threat files.");
      } else {
        setReport(data.report);
        setPathInput(data.report.target_path);
        setModalFindings(data.report.findings ?? []);
        setModalOpen((data.report.findings?.length ?? 0) > 0);
        setNotice(`Added ${data.created.length} safe demo threat file(s) inside ./sandbox/ and scanned automatically.`);
        void loadMeta();
      }
    } catch {
      setError("Backend server is not running on port 8000. Double-click start_codelock.bat to start both servers.");
    } finally {
      setSeedingThreats(false);
    }
  };

  const handleConfirmDelete = async (paths: string[]) => {
    if (paths.length === 0) return;
    setError(null);
    setDeletingThreats(true);
    try {
      const res = await fetch("/api/sandbox/threats/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paths }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Could not delete selected threat files.");
      } else {
        setReport(data.report);
        setModalFindings(data.report.findings ?? []);
        if ((data.report.findings?.length ?? 0) === 0) {
          setModalOpen(false);
        }
        setNotice(`Deleted ${data.deleted.length} threat file(s) safely from ./sandbox/.`);
        void loadMeta();
      }
    } catch {
      setError("Backend server is not running on port 8000.");
    } finally {
      setDeletingThreats(false);
    }
  };

  const handleCreateVault = async () => {
    const target = pathInput.trim();
    if (!target) {
      setError("Enter a folder path first to create a safe backup copy.");
      return;
    }
    setError(null);
    setNotice(null);
    setBackingUp(true);
    try {
      const res = await fetch("/api/protected-vaults/backup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: target, label: vaultLabel || undefined }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.detail || "Backup failed.");
      } else {
        setNotice(`Protected backup created for "${data.label}" (${data.file_count} files safely copied).`);
        setVaultLabel("");
        void loadMeta();
      }
    } catch {
      setError("Backend server is not running on port 8000. Double-click start_codelock.bat to start both servers.");
    } finally {
      setBackingUp(false);
    }
  };

  const handleVerifyVault = async (vaultId: string) => {
    setBusyVault(vaultId);
    setNotice(null);
    try {
      const res = await fetch(`/api/protected-vaults/${vaultId}/verify`, { method: "POST" });
      if (res.ok) {
        const data: VaultVerifyResult = await res.json();
        setVaultChecks((prev) => ({ ...prev, [vaultId]: data }));
      }
    } finally {
      setBusyVault(null);
    }
  };

  const handleRestoreVault = async (vaultId: string) => {
    setBusyVault(vaultId);
    setNotice(null);
    try {
      const res = await fetch(`/api/protected-vaults/${vaultId}/restore`, { method: "POST" });
      if (res.ok) {
        const data = await res.json();
        setNotice(
          `Restored ${data.restored_count} missing/changed file(s) in "${data.label}" — ${data.success_rate}% verified!`
        );
        void handleVerifyVault(vaultId);
      }
    } finally {
      setBusyVault(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Scanner Input Card */}
      <div className="card-surface rounded-2xl p-6">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-blue-50 p-2.5 text-blue-600">
              <FolderSearch className="h-6 w-6" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">
                Check Your Local Files for Threats
              </h2>
              <p className="mt-0.5 text-sm text-slate-600">
                Pick any folder on your computer to check for ransomware extensions, hidden programs, ransom notes, or scrambled files.
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 self-start rounded-full bg-emerald-100 px-3 py-1 text-xs font-semibold text-emerald-800 md:self-center">
            <Lock className="h-3.5 w-3.5" /> Read-Only Safe Scan
          </span>
        </div>

        {/* Quick Folder Presets */}
        <div className="mt-5 flex flex-wrap items-center gap-2">
          {presets.map((p) => (
            <button
              key={p.path}
              onClick={() => {
                setPathInput(p.path);
                void handleScan(p.path);
              }}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700"
            >
              <HardDrive className="h-3.5 w-3.5" />
              {p.label}
            </button>
          ))}
          <button
            onClick={() => void handleSeedDemoThreats()}
            disabled={seedingThreats}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-rose-300 bg-rose-50 px-3.5 py-1.5 text-xs font-bold text-rose-700 transition hover:bg-rose-100 disabled:opacity-50"
          >
            {seedingThreats ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Bug className="h-3.5 w-3.5" />}
            Add Demo Threats in Sandbox
          </button>
        </div>

        {/* Path Input + Actions */}
        <div className="mt-4 flex flex-col gap-3 lg:flex-row">
          <input
            type="text"
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            placeholder="Paste a folder path, e.g. C:\Users\You\Documents"
            className="flex-1 rounded-xl border border-slate-300 bg-white px-4 py-2.5 font-mono text-xs text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none"
          />
          <button
            onClick={() => void handleScan()}
            disabled={scanning}
            className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-slate-800 disabled:opacity-50"
          >
            {scanning ? <Loader2 className="h-4 w-4 animate-spin" /> : <FolderSearch className="h-4 w-4" />}
            Scan Folder (Read-Only)
          </button>
          {liveWatch?.watching ? (
            <button
              onClick={() => void handleStopWatch()}
              disabled={watchBusy}
              className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-rose-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-rose-700 disabled:opacity-50"
            >
              <Square className="h-4 w-4" />
              Stop Watching
            </button>
          ) : (
            <button
              onClick={() => void handleStartWatch()}
              disabled={watchBusy}
              className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl border border-blue-300 bg-blue-50 px-4 py-2.5 text-sm font-semibold text-blue-700 transition hover:bg-blue-100 disabled:opacity-50"
            >
              {watchBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Eye className="h-4 w-4" />}
              Live Watch Folder
            </button>
          )}
        </div>

        {/* Upload / Pick Local Files Directly (Works Locally & On Cloud Vercel) */}
        <div className="mt-3 flex flex-col gap-3 rounded-xl border border-dashed border-blue-300 bg-blue-50/40 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-2.5">
            <div className="rounded-lg bg-blue-100 p-2 text-blue-700">
              {uploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
            </div>
            <div>
              <p className="text-xs font-bold text-slate-900">
                Or Pick Files Directly From Your Device
              </p>
              <p className="text-[11px] text-slate-600">
                Checks extensions, hidden EXE headers, ransom-note text &amp; randomness — works both locally and online.
              </p>
            </div>
          </div>
          <label className="inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-blue-700">
            <Upload className="h-3.5 w-3.5" />
            {uploading ? "Scanning..." : "Choose Files to Scan"}
            <input
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                void handleUploadScan(e.target.files);
                e.currentTarget.value = "";
              }}
            />
          </label>
        </div>

        {/* Optional Backup Vault Row */}
        <div className="mt-3 flex flex-col gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3 sm:flex-row sm:items-center">
          <input
            type="text"
            value={vaultLabel}
            onChange={(e) => setVaultLabel(e.target.value)}
            placeholder="Optional backup name (e.g. Important Docs)"
            className="flex-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs text-slate-800 placeholder-slate-400 focus:border-blue-400 focus:outline-none"
          />
          <button
            onClick={() => void handleCreateVault()}
            disabled={backingUp}
            className="inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-1.5 text-xs font-semibold text-emerald-800 transition hover:bg-emerald-100 disabled:opacity-50"
          >
            {backingUp ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
            Save Safe Backup Copy
          </button>
        </div>

        {error && (
          <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 text-xs font-medium text-rose-700">
            {error}
          </div>
        )}
        {notice && (
          <div className="mt-3 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs font-medium text-emerald-800">
            {notice}
          </div>
        )}
      </div>

      {/* Live Local-Folder Monitor Card */}
      {liveWatch?.watching && (
        <div className="card-surface rounded-2xl border-blue-200 p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-blue-600" />
              <div>
                <h3 className="text-base font-bold text-slate-900">
                  Live File Monitoring Active (Read-Only)
                </h3>
                <p className="font-mono text-xs text-slate-500">
                  Watching: {liveWatch.watch_path}
                </p>
              </div>
            </div>
            <span
              className={`rounded-full px-3.5 py-1 text-xs font-bold ${
                liveWatch.risk_level === "High Risk"
                  ? "bg-rose-600 text-white"
                  : liveWatch.risk_level === "Medium Risk"
                    ? "bg-amber-100 text-amber-800"
                    : "bg-emerald-100 text-emerald-800"
              }`}
            >
              {liveWatch.risk_level} ({liveWatch.risk_score.toFixed(0)}/100)
            </span>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl bg-blue-50 p-3 text-center">
              <p className="text-xs font-semibold text-blue-700">Created</p>
              <p className="mt-1 text-2xl font-bold text-blue-800">{liveWatch.counts.created}</p>
            </div>
            <div className="rounded-xl bg-amber-50 p-3 text-center">
              <p className="text-xs font-semibold text-amber-800">Modified</p>
              <p className="mt-1 text-2xl font-bold text-amber-700">{liveWatch.counts.modified}</p>
            </div>
            <div className="rounded-xl bg-rose-50 p-3 text-center">
              <p className="text-xs font-semibold text-rose-700">Deleted</p>
              <p className="mt-1 text-2xl font-bold text-rose-700">{liveWatch.counts.deleted}</p>
            </div>
            <div className="rounded-xl bg-slate-100 p-3 text-center">
              <p className="text-xs font-semibold text-slate-700">Renamed</p>
              <p className="mt-1 text-2xl font-bold text-slate-800">{liveWatch.counts.moved}</p>
            </div>
          </div>

          {liveWatch.affected_files.length > 0 ? (
            <div className="mt-4">
              <h4 className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                Affected &amp; Suspicious Files ({liveWatch.affected_files.length})
              </h4>
              <div className="space-y-1.5">
                {liveWatch.affected_files.slice(0, 8).map((f) => (
                  <div
                    key={`${f.rel_path}-${f.timestamp}`}
                    className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
                      f.risk === "High"
                        ? "border-rose-200 bg-rose-50"
                        : f.risk === "Medium"
                          ? "border-amber-200 bg-amber-50"
                          : "border-slate-200 bg-slate-50"
                    }`}
                  >
                    <span className="font-mono font-semibold text-slate-800">{f.rel_path}</span>
                    <span className="text-slate-600">{f.reason}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                        f.risk === "High"
                          ? "bg-rose-200 text-rose-900"
                          : f.risk === "Medium"
                            ? "bg-amber-200 text-amber-900"
                            : "bg-emerald-100 text-emerald-700"
                      }`}
                    >
                      {f.risk} Risk
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <p className="mt-4 rounded-xl bg-slate-50 px-4 py-3 text-xs text-slate-500">
              No suspicious changes yet. Create, edit, rename, or delete a file in this folder to see live monitoring react instantly.
            </p>
          )}
        </div>
      )}

      {/* Scan Report Output */}
      {report && (
        <div className="card-surface rounded-2xl p-6">
          <div
            className={`flex flex-col gap-3 rounded-2xl border p-5 md:flex-row md:items-center md:justify-between ${
              report.verdict === "Threats Found"
                ? "border-rose-200 bg-rose-50"
                : report.verdict === "Needs Attention"
                  ? "border-amber-200 bg-amber-50"
                  : "border-emerald-200 bg-emerald-50"
            }`}
          >
            <div className="flex items-start gap-3">
              {report.verdict === "Threats Found" ? (
                <ShieldAlert className="mt-0.5 h-7 w-7 shrink-0 text-rose-600" />
              ) : report.verdict === "Needs Attention" ? (
                <AlertTriangle className="mt-0.5 h-7 w-7 shrink-0 text-amber-600" />
              ) : (
                <ShieldCheck className="mt-0.5 h-7 w-7 shrink-0 text-emerald-600" />
              )}
              <div>
                <h3 className="text-lg font-bold text-slate-900">
                  Scan Result: {report.verdict}
                </h3>
                <p className="mt-0.5 text-sm text-slate-700">{report.summary_text}</p>
                <p className="mt-1 font-mono text-[11px] text-slate-500">
                  {report.target_path} · {report.files_scanned} files checked
                </p>
              </div>
            </div>
            <div className="text-left md:text-right">
              <p className="text-xs font-medium text-slate-500">Folder Risk Score</p>
              <p
                className={`font-mono text-3xl font-bold ${
                  report.overall_score >= 65
                    ? "text-rose-600"
                    : report.overall_score >= 30
                      ? "text-amber-600"
                      : "text-emerald-600"
                }`}
              >
                {report.overall_score.toFixed(0)}/100
              </p>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-xl bg-emerald-50 p-3 text-center">
              <p className="text-xs font-semibold text-emerald-700">Safe Files</p>
              <p className="mt-1 text-2xl font-bold text-emerald-700">{report.risk_counts.safe}</p>
            </div>
            <div className="rounded-xl bg-slate-50 p-3 text-center">
              <p className="text-xs font-semibold text-slate-600">Low Warning</p>
              <p className="mt-1 text-2xl font-bold text-slate-700">{report.risk_counts.low}</p>
            </div>
            <div className="rounded-xl bg-amber-50 p-3 text-center">
              <p className="text-xs font-semibold text-amber-800">Needs Review</p>
              <p className="mt-1 text-2xl font-bold text-amber-700">{report.risk_counts.medium}</p>
            </div>
            <div className="rounded-xl bg-rose-50 p-3 text-center">
              <p className="text-xs font-semibold text-rose-700">High Risk</p>
              <p className="mt-1 text-2xl font-bold text-rose-700">{report.risk_counts.high}</p>
            </div>
          </div>

          {report.findings.length > 0 ? (
            <div className="mt-5">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h4 className="text-sm font-semibold text-slate-900">
                  Flagged Files ({report.findings.length})
                </h4>
                {report.findings.some((f) => f.in_sandbox) && (
                  <button
                    onClick={() => {
                      setModalFindings(report.findings);
                      setModalOpen(true);
                    }}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-700"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete Threat Files Popup
                  </button>
                )}
              </div>
              <div className="space-y-2.5">
                {report.findings.map((item) => (
                  <div
                    key={item.full_path}
                    className={`rounded-xl border p-3.5 ${
                      item.risk === "high"
                        ? "border-rose-200 bg-rose-50/60"
                        : item.risk === "medium"
                          ? "border-amber-200 bg-amber-50/50"
                          : "border-slate-200 bg-slate-50"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <FileWarning
                          className={`h-4 w-4 ${
                            item.risk === "high"
                              ? "text-rose-600"
                              : item.risk === "medium"
                                ? "text-amber-600"
                                : "text-slate-500"
                          }`}
                        />
                        <span className="font-mono text-xs font-semibold text-slate-900">
                          {item.rel_path}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold uppercase ${
                            item.risk === "high"
                              ? "bg-rose-200 text-rose-900"
                              : item.risk === "medium"
                                ? "bg-amber-200 text-amber-900"
                                : "bg-slate-200 text-slate-700"
                          }`}
                        >
                          {item.risk} risk · {item.score}/100
                        </span>
                        {item.in_sandbox && (
                          <button
                            onClick={() => void handleConfirmDelete([item.full_path])}
                            disabled={deletingThreats}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-rose-700 hover:bg-rose-600 hover:text-white disabled:opacity-50"
                          >
                            <Trash2 className="h-3 w-3" /> Delete
                          </button>
                        )}
                      </div>
                    </div>
                    <ul className="mt-2 list-disc space-y-0.5 pl-6 text-xs text-slate-700">
                      {item.reasons.map((r, idx) => (
                        <li key={idx}>{r}</li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="mt-5 flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/60 p-4 text-sm text-emerald-800">
              <CheckCircle2 className="h-5 w-5 text-emerald-600" />
              Every scanned file looks clean and healthy.
            </div>
          )}
        </div>
      )}

      {/* Protected Local Backup Vaults */}
      <div className="card-surface rounded-2xl p-6">
        <h3 className="text-base font-bold text-slate-900">
          Your Protected Backup Vaults
        </h3>
        <p className="mt-0.5 text-xs text-slate-500">
          Important local folders you backed up safely. Check for changes or restore lost files anytime.
        </p>

        {vaults.length === 0 ? (
          <p className="mt-4 rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500">
            No local folder backups yet. Enter a folder above and click <strong>Save Safe Backup Copy</strong> to protect it.
          </p>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            {vaults.map((v) => {
              const check = vaultChecks[v.vault_id];
              const isWorking = busyVault === v.vault_id;
              return (
                <div key={v.vault_id} className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <p className="text-sm font-bold text-slate-900">{v.label}</p>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-slate-500">
                        {v.source_path}
                      </p>
                      <p className="mt-1 text-xs text-slate-600">
                        {v.file_count} files backed up · {(v.total_bytes / 1024).toFixed(1)} KB
                      </p>
                    </div>
                  </div>
                  {check && (
                    <div
                      className={`mt-3 rounded-lg px-3 py-2 text-xs font-medium ${
                        check.integrity_pct === 100
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-amber-100 text-amber-900"
                      }`}
                    >
                      {check.matched}/{check.total_files} files unchanged ({check.integrity_pct}%)
                      {check.modified > 0 ? ` · ${check.modified} changed` : ""}
                      {check.missing > 0 ? ` · ${check.missing} missing` : ""}
                    </div>
                  )}
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button
                      onClick={() => void handleVerifyVault(v.vault_id)}
                      disabled={isWorking}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" /> Check Integrity
                    </button>
                    <button
                      onClick={() => void handleRestoreVault(v.vault_id)}
                      disabled={isWorking}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                    >
                      <RotateCcw className="h-3.5 w-3.5" /> Restore Lost Files
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Recent Scans */}
      {history.length > 0 && (
        <div className="card-surface rounded-2xl p-5">
          <h4 className="mb-3 text-sm font-semibold text-slate-900">Recent Local Scans</h4>
          <div className="space-y-2">
            {history.slice(0, 5).map((h) => (
              <div
                key={h.scan_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-100 bg-slate-50 px-3.5 py-2 text-xs"
              >
                <span className="truncate font-mono text-[11px] text-slate-700">
                  {h.target_path}
                </span>
                <div className="flex items-center gap-2">
                  <span className="text-slate-500">{h.files_scanned} files</span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                      h.verdict === "Threats Found"
                        ? "bg-rose-100 text-rose-700"
                        : h.verdict === "Needs Attention"
                          ? "bg-amber-100 text-amber-800"
                          : "bg-emerald-100 text-emerald-700"
                    }`}
                  >
                    {h.verdict}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <ThreatDeleteModal
        open={modalOpen}
        findings={modalFindings}
        busy={deletingThreats}
        onClose={() => setModalOpen(false)}
        onConfirmDelete={(paths) => void handleConfirmDelete(paths)}
      />
    </div>
  );
}
