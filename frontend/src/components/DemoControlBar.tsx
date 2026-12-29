import {
  FileSpreadsheet,
  ShieldAlert,
  ShieldCheck,
  RotateCcw,
  Loader2,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
} from "lucide-react";
import type { SystemStatus } from "../types";

interface DemoControlBarProps {
  status: SystemStatus;
  activeSimulation: string | null;
  busyAction: string | null;
  damagedCount: number;
  monitoredCount: number;
  onLegitBulk: () => void;
  onRansomware: () => void;
  onRecover: () => void;
  onReset: () => void;
  statusMessage: string | null;
}

export function DemoControlBar({
  status,
  activeSimulation,
  busyAction,
  damagedCount,
  monitoredCount,
  onLegitBulk,
  onRansomware,
  onRecover,
  onReset,
  statusMessage,
}: DemoControlBarProps) {
  const isBusy = busyAction !== null;
  const isCritical = status === "CRITICAL – ATTACK DETECTED";
  const isElevated = status === "ELEVATED";
  const isRecovering = status === "RECOVERING";

  const bannerTheme = isCritical
    ? "border-rose-200 bg-gradient-to-r from-rose-50 via-white to-rose-50"
    : isElevated
      ? "border-amber-200 bg-gradient-to-r from-amber-50 via-white to-amber-50"
      : isRecovering
        ? "border-blue-200 bg-gradient-to-r from-blue-50 via-white to-blue-50"
        : "border-emerald-200 bg-gradient-to-r from-emerald-50/90 via-white to-blue-50/60";

  const headline = isCritical
    ? "Ransomware Attack Detected!"
    : isElevated
      ? "Unusual File Activity Detected"
      : isRecovering
        ? "Restoring Your Files From Safe Backup..."
        : "All Your Files Are Safe";

  const subline = isCritical
    ? `${damagedCount} file(s) were locked or damaged inside the safe demo folder. Click "Step 3: Recover My Files" to restore everything.`
    : isElevated
      ? "Several files are changing rapidly. Monitoring closely for encryption or mass renaming."
      : isRecovering
        ? "Stopping the threat, replacing damaged files, and checking every digital fingerprint."
        : `Watching ${monitoredCount} demo files in real time. Try the 3 simple steps below to see how CodeLock works.`;

  return (
    <div className={`rounded-2xl border p-6 shadow-sm transition-colors ${bannerTheme}`}>
      {/* Plain-English Verdict */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-start gap-4">
          <div
            className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl ${
              isCritical
                ? "bg-rose-600 text-white"
                : isElevated
                  ? "bg-amber-500 text-white"
                  : isRecovering
                    ? "bg-blue-600 text-white"
                    : "bg-emerald-600 text-white"
            }`}
          >
            {isCritical ? (
              <ShieldAlert className="h-6 w-6" />
            ) : isElevated ? (
              <AlertTriangle className="h-6 w-6" />
            ) : isRecovering ? (
              <Loader2 className="h-6 w-6 animate-spin" />
            ) : (
              <CheckCircle2 className="h-6 w-6" />
            )}
          </div>
          <div>
            <h2
              className={`text-xl font-bold tracking-tight ${
                isCritical
                  ? "text-rose-700"
                  : isElevated
                    ? "text-amber-800"
                    : isRecovering
                      ? "text-blue-800"
                      : "text-slate-900"
              }`}
            >
              {headline}
            </h2>
            <p className="mt-1 max-w-2xl text-sm text-slate-600">{subline}</p>
          </div>
        </div>

        <button
          onClick={onReset}
          disabled={isBusy}
          className="inline-flex cursor-pointer items-center justify-center gap-2 self-start rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 shadow-xs transition hover:bg-slate-50 disabled:opacity-50 lg:self-center"
        >
          {busyAction === "reset" ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <RotateCcw className="h-3.5 w-3.5" />
          )}
          Reset Demo
        </button>
      </div>

      {/* Guided 3-Step Demo Buttons */}
      <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-3">
        {/* Step 1 */}
        <button
          onClick={onLegitBulk}
          disabled={isBusy || activeSimulation === "legit_bulk"}
          className="group flex cursor-pointer items-center justify-between rounded-xl border border-blue-200 bg-white p-4 text-left shadow-xs transition hover:border-blue-400 hover:bg-blue-50/50 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <div className="flex items-start gap-3">
            <div className="rounded-lg bg-blue-100 p-2 text-blue-700">
              {activeSimulation === "legit_bulk" || busyAction === "legit" ? (
                <Loader2 className="h-5 w-5 animate-spin" />
              ) : (
                <FileSpreadsheet className="h-5 w-5" />
              )}
            </div>
            <div>
              <p className="text-[11px] font-bold uppercase tracking-wider text-blue-600">
                Step 1 · Normal Work
              </p>
              <p className="mt-0.5 text-sm font-semibold text-slate-900">
                Test Normal Bulk Edit
              </p>
              <p className="mt-0.5 text-xs text-slate-500">
                Updates docs normally — no false alarm.
              </p>
            </div>
          </div>
          <ArrowRight className="h-4 w-4 shrink-0 text-blue-400 transition group-hover:translate-x-0.5" />
        </button>

        {/* Step 2 */}
        <button
          onClick={onRansomware}
          disabled={isBusy || activeSimulation === "ransomware"}
          className="group flex cursor-pointer items-center justify-between rounded-xl border border-rose-200 bg-white p-4 text-left shadow-xs transition hover:border-rose-400 hover:bg-rose-50/60 disabled:cursor-not-allowed disabled:opacity-60"
        >
          <div className="flex items-start gap-3">
            <div className="rounded-lg bg-rose-100 p-2 text-rose-700">
              {activeSimulation === "ransomware" || busyAction === "ransomware" ? (
                <Loader2 className="h-5 w-5 animate-spin" />
              ) : (
                <ShieldAlert className="h-5 w-5" />
              )}
            </div>
            <div>
              <p className="text-[11px] font-bold uppercase tracking-wider text-rose-600">
                Step 2 · Safe Attack Test
              </p>
              <p className="mt-0.5 text-sm font-semibold text-slate-900">
                Simulate Ransomware
              </p>
              <p className="mt-0.5 text-xs text-slate-500">
                Locks dummy files inside <code className="font-mono">./sandbox/</code> only.
              </p>
            </div>
          </div>
          <ArrowRight className="h-4 w-4 shrink-0 text-rose-400 transition group-hover:translate-x-0.5" />
        </button>

        {/* Step 3 */}
        <button
          onClick={onRecover}
          disabled={isBusy}
          className={`group flex cursor-pointer items-center justify-between rounded-xl border p-4 text-left shadow-xs transition disabled:cursor-not-allowed disabled:opacity-60 ${
            isCritical || damagedCount > 0
              ? "border-emerald-600 bg-emerald-600 text-white hover:bg-emerald-700"
              : "border-emerald-200 bg-white hover:border-emerald-400 hover:bg-emerald-50/60"
          }`}
        >
          <div className="flex items-start gap-3">
            <div
              className={`rounded-lg p-2 ${
                isCritical || damagedCount > 0
                  ? "bg-white/20 text-white"
                  : "bg-emerald-100 text-emerald-700"
              }`}
            >
              {busyAction === "recover" ? (
                <Loader2 className="h-5 w-5 animate-spin" />
              ) : (
                <ShieldCheck className="h-5 w-5" />
              )}
            </div>
            <div>
              <p
                className={`text-[11px] font-bold uppercase tracking-wider ${
                  isCritical || damagedCount > 0 ? "text-emerald-100" : "text-emerald-600"
                }`}
              >
                Step 3 · Auto-Recovery
              </p>
              <p
                className={`mt-0.5 text-sm font-semibold ${
                  isCritical || damagedCount > 0 ? "text-white" : "text-slate-900"
                }`}
              >
                Recover My Files
              </p>
              <p
                className={`mt-0.5 text-xs ${
                  isCritical || damagedCount > 0 ? "text-emerald-50" : "text-slate-500"
                }`}
              >
                Restores backup &amp; checks every SHA-256 hash.
              </p>
            </div>
          </div>
          <ArrowRight
            className={`h-4 w-4 shrink-0 transition group-hover:translate-x-0.5 ${
              isCritical || damagedCount > 0 ? "text-white" : "text-emerald-500"
            }`}
          />
        </button>
      </div>

      {/* Live Status Line */}
      {statusMessage && (
        <div className="mt-4 flex items-center gap-2 rounded-xl border border-slate-200 bg-white/90 px-3.5 py-2 text-xs text-slate-700">
          <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-blue-500" />
          <span className="font-medium">{statusMessage}</span>
        </div>
      )}
    </div>
  );
}
