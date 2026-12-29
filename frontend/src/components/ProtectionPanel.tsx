import { useCallback, useEffect, useState } from "react";
import {
  Shield,
  Server,
  Activity,
  Save,
  RotateCcw,
  Loader2,
  Zap,
  Lock,
} from "lucide-react";
import type { ContinuityStatus, ProtectionSettings, RestorePoint } from "../types";

interface ProtectionPanelProps {
  liveContinuity: ContinuityStatus | null;
  onAfterRestore: () => void;
}

export function ProtectionPanel({ liveContinuity, onAfterRestore }: ProtectionPanelProps) {
  const [settings, setSettings] = useState<ProtectionSettings | null>(null);
  const [continuity, setContinuity] = useState<ContinuityStatus | null>(liveContinuity);
  const [snapshots, setSnapshots] = useState<RestorePoint[]>([]);
  const [snapLabel, setSnapLabel] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [pRes, cRes, sRes] = await Promise.all([
        fetch("/api/protection/status"),
        fetch("/api/continuity/status"),
        fetch("/api/snapshots"),
      ]);
      if (pRes.ok) setSettings(await pRes.json());
      if (cRes.ok) setContinuity(await cRes.json());
      if (sRes.ok) setSnapshots((await sRes.json()).snapshots ?? []);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (liveContinuity) setContinuity(liveContinuity);
  }, [liveContinuity]);

  const updateSettings = async (patch: Partial<Pick<ProtectionSettings, "auto_contain" | "auto_recover" | "critical_folders">>) => {
    setBusy("settings");
    try {
      const res = await fetch("/api/protection/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      if (res.ok) {
        const updated = await res.json();
        setSettings((prev) => (prev ? { ...prev, ...updated } : updated));
      }
    } finally {
      setBusy(null);
    }
  };

  const toggleFolder = (folder: string) => {
    if (!settings) return;
    const set = new Set(settings.critical_folders);
    if (set.has(folder)) set.delete(folder);
    else set.add(folder);
    void updateSettings({ critical_folders: Array.from(set) });
  };

  const handleCreateSnapshot = async () => {
    setBusy("create_snap");
    setNotice(null);
    try {
      const res = await fetch("/api/snapshots/create", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label: snapLabel || undefined }),
      });
      if (res.ok) {
        const data = await res.json();
        setSnapLabel("");
        setNotice(`Saved restore point "${data.label}" (${data.file_count} files).`);
        void loadAll();
      }
    } finally {
      setBusy(null);
    }
  };

  const handleRestoreSnapshot = async (snapshotId: string) => {
    setBusy(snapshotId);
    setNotice(null);
    try {
      const res = await fetch(`/api/snapshots/${snapshotId}/restore`, { method: "POST" });
      if (res.ok) {
        const data = await res.json();
        setNotice(
          `Restored from "${data.label}" — ${data.hashes_matched}/${data.total_files} files verified (${data.success_rate}%) in ${data.recovery_time_ms.toFixed(0)} ms.`
        );
        onAfterRestore();
        void loadAll();
      }
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-5">
      {notice && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm font-medium text-emerald-800">
          {notice}
        </div>
      )}

      {/* 1. Reduce Damage Automatically & Protect Important Systems */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="card-surface rounded-2xl p-6">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-blue-50 p-2.5 text-blue-600">
              <Zap className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900">
                Reduce Damage During Attacks
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                When turned on, CodeLock stops ransomware bursts immediately so most files are saved.
              </p>
            </div>
          </div>

          <div className="mt-5 space-y-3">
            <label className="flex cursor-pointer items-center justify-between rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div>
                <p className="text-sm font-semibold text-slate-900">Auto-Stop Attacks Early</p>
                <p className="text-xs text-slate-500">
                  Instantly halts ransomware bursts the moment they are detected.
                </p>
              </div>
              <input
                type="checkbox"
                checked={settings?.auto_contain ?? true}
                disabled={busy === "settings"}
                onChange={(e) => void updateSettings({ auto_contain: e.target.checked })}
                className="h-5 w-5 accent-blue-600"
              />
            </label>

            <label className="flex cursor-pointer items-center justify-between rounded-xl border border-slate-200 bg-slate-50 p-4">
              <div>
                <p className="text-sm font-semibold text-slate-900">Auto-Recover Files After Stopping</p>
                <p className="text-xs text-slate-500">
                  Automatically restores damaged files from backup right after stopping the attack.
                </p>
              </div>
              <input
                type="checkbox"
                checked={settings?.auto_recover ?? false}
                disabled={busy === "settings"}
                onChange={(e) => void updateSettings({ auto_recover: e.target.checked })}
                className="h-5 w-5 accent-emerald-600"
              />
            </label>
          </div>

          {settings?.last_containment && (
            <div className="mt-4 rounded-xl border border-emerald-200 bg-emerald-50/80 p-4">
              <p className="text-xs font-bold uppercase tracking-wider text-emerald-800">
                Latest Damage Prevented
              </p>
              <p className="mt-1 text-lg font-bold text-slate-900">
                {settings.last_containment.files_saved} of {settings.last_containment.total_files} files saved ({settings.last_containment.damage_prevented_pct.toFixed(0)}%)
              </p>
              <p className="mt-0.5 text-xs text-slate-600">
                Only {settings.last_containment.files_damaged} file(s) touched before CodeLock stopped the attack.
              </p>
            </div>
          )}
        </div>

        {/* Protect Important Systems */}
        <div className="card-surface rounded-2xl p-6">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-emerald-50 p-2.5 text-emerald-600">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900">
                Protect Important Systems &amp; Folders
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Mark critical folders below. Any attack targeting them triggers immediate failover &amp; early stop.
              </p>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2">
            {(settings?.available_folders ?? ["finance", "hr", "engineering", "public"]).map((folder) => {
              const isCritical = settings?.critical_folders.includes(folder) ?? false;
              return (
                <button
                  key={folder}
                  onClick={() => toggleFolder(folder)}
                  className={`flex cursor-pointer items-center justify-between rounded-xl border p-4 text-left transition ${
                    isCritical
                      ? "border-emerald-300 bg-emerald-50/80"
                      : "border-slate-200 bg-slate-50 hover:bg-slate-100"
                  }`}
                >
                  <div>
                    <p className="text-sm font-bold capitalize text-slate-900">{folder}</p>
                    <p className="text-xs text-slate-500">
                      {isCritical ? "High-priority shield ON" : "Standard monitoring"}
                    </p>
                  </div>
                  {isCritical ? (
                    <Lock className="h-5 w-5 text-emerald-600" />
                  ) : (
                    <Shield className="h-5 w-5 text-slate-400" />
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* 2. Keep Services Running Even During Attacks */}
      <div className="card-surface rounded-2xl p-6">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-emerald-50 p-2.5 text-emerald-600">
              <Server className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900">
                Keep Services Running During Attacks (Zero Downtime)
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                During an attack, CodeLock isolates the threat and switches key services to clean failover standby nodes so users stay online.
              </p>
            </div>
          </div>
          {continuity && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-full bg-emerald-100 px-3 py-1 text-xs font-bold text-emerald-800">
                {continuity.online_services}/{continuity.total_services} Online · {continuity.downtime_ms}ms Downtime
              </span>
              <span className="rounded-full bg-slate-100 px-3 py-1 font-mono text-xs font-semibold text-slate-700">
                {continuity.requests_served} live requests served
              </span>
            </div>
          )}
        </div>

        <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {(continuity?.services ?? []).map((svc) => {
            const isFailover = svc.mode === "failover";
            const isAlert = svc.mode === "alert";
            const isShielded = svc.mode === "shielded";
            return (
              <div
                key={svc.id}
                className={`rounded-xl border p-4 ${
                  isFailover
                    ? "border-blue-200 bg-blue-50/70"
                    : isAlert
                      ? "border-amber-200 bg-amber-50/60"
                      : isShielded
                        ? "border-emerald-300 bg-emerald-50/70"
                        : "border-slate-200 bg-slate-50/60"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase text-emerald-700">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />
                    {svc.status}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">
                    {svc.latency_ms}ms
                  </span>
                </div>
                <p className="mt-2 text-sm font-bold text-slate-900">{svc.name}</p>
                <p className="mt-0.5 text-xs text-slate-500">{svc.description}</p>
                <p className="mt-3 rounded-lg bg-white px-2.5 py-1 font-mono text-[11px] text-slate-700">
                  Active: {svc.active_node}
                </p>
              </div>
            );
          })}
        </div>
      </div>

      {/* 3. Named Restore Points (Recover Lost Data) */}
      <div className="card-surface rounded-2xl p-6">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-blue-50 p-2.5 text-blue-600">
              <Activity className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900">
                Saved Restore Points (Time-Travel Recovery)
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Save clean snapshots anytime and roll back lost or damaged data in one click.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={snapLabel}
              onChange={(e) => setSnapLabel(e.target.value)}
              placeholder="Snapshot label (optional)"
              className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder-slate-400 focus:border-blue-500 focus:outline-none"
            />
            <button
              onClick={() => void handleCreateSnapshot()}
              disabled={busy === "create_snap"}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busy === "create_snap" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />}
              Save Restore Point
            </button>
          </div>
        </div>

        {snapshots.length === 0 ? (
          <p className="mt-4 rounded-xl border border-dashed border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-500">
            No custom restore points saved yet (your automatic original backup is always available).
          </p>
        ) : (
          <div className="mt-4 space-y-2">
            {snapshots.map((rp) => (
              <div
                key={rp.snapshot_id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5"
              >
                <div>
                  <p className="text-sm font-semibold text-slate-900">{rp.label}</p>
                  <p className="text-xs text-slate-500">
                    {rp.file_count} files · {(rp.total_bytes / 1024).toFixed(1)} KB · Saved{" "}
                    {new Date(rp.created_at).toLocaleTimeString()}
                  </p>
                </div>
                <button
                  onClick={() => void handleRestoreSnapshot(rp.snapshot_id)}
                  disabled={busy === rp.snapshot_id}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                >
                  {busy === rp.snapshot_id ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RotateCcw className="h-3.5 w-3.5" />
                  )}
                  Restore This Point
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
