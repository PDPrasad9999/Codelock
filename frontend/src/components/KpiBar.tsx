import {
  ShieldCheck,
  ShieldAlert,
  FolderCheck,
  FileWarning,
  Fingerprint,
  Activity,
} from "lucide-react";
import type { ScoringPayload, SummaryStats, SystemStatus } from "../types";

interface KpiBarProps {
  status: SystemStatus;
  scoring: ScoringPayload;
  summary: SummaryStats;
}

export function KpiBar({ status, scoring, summary }: KpiBarProps) {
  const score = scoring.severity_score;
  const isCritical = status === "CRITICAL – ATTACK DETECTED" || score >= 65;
  const isElevated = !isCritical && (status === "ELEVATED" || score >= 35);

  const riskLabel = isCritical ? "High Risk" : isElevated ? "Medium Risk" : "Low Risk";
  const riskTextColor = isCritical
    ? "text-rose-600"
    : isElevated
      ? "text-amber-600"
      : "text-emerald-600";
  const riskBgColor = isCritical
    ? "bg-rose-50 text-rose-600"
    : isElevated
      ? "bg-amber-50 text-amber-600"
      : "bg-emerald-50 text-emerald-600";
  const riskBarColor = isCritical
    ? "bg-rose-500"
    : isElevated
      ? "bg-amber-500"
      : "bg-emerald-500";

  const damagedCount = summary.compromised;
  const isClean = damagedCount === 0;

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {/* Card 1: Risk Level */}
      <div className={`card-surface rounded-2xl p-5 ${isCritical ? "border-rose-300 alert-pulse" : ""}`}>
        <div className="flex items-start justify-between gap-2">
          <div>
            <p className="text-sm font-medium text-slate-500">Current Risk Level</p>
            <p className={`mt-1.5 text-2xl font-bold tracking-tight ${riskTextColor}`}>
              {riskLabel}
            </p>
          </div>
          <div className={`rounded-xl p-2.5 ${riskBgColor}`}>
            {isCritical ? <ShieldAlert className="h-5 w-5" /> : <Activity className="h-5 w-5" />}
          </div>
        </div>
        <div className="mt-4 flex items-center gap-3">
          <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-slate-100">
            <div
              className={`h-full rounded-full transition-all duration-300 ${riskBarColor}`}
              style={{ width: `${Math.min(100, Math.max(4, score))}%` }}
            />
          </div>
          <span className="font-mono text-sm font-semibold tabular-nums text-slate-700">
            {score.toFixed(0)}/100
          </span>
        </div>
        <p className="mt-2.5 text-xs text-slate-500">
          Under 35 is normal. 65+ triggers an attack alert.
        </p>
      </div>

      {/* Card 2: Protected Files */}
      <div className="card-surface rounded-2xl p-5">
        <div className="flex items-start justify-between gap-2">
          <div>
            <p className="text-sm font-medium text-slate-500">Protected Files</p>
            <p className="mt-1.5 text-2xl font-bold tabular-nums tracking-tight text-slate-900">
              {summary.total_monitored} files
            </p>
          </div>
          <div className="rounded-xl bg-blue-50 p-2.5 text-blue-600">
            <FolderCheck className="h-5 w-5" />
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-2 text-xs font-medium">
          <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-emerald-700">
            {summary.trusted} safe
          </span>
          {summary.restored > 0 && (
            <span className="rounded-full bg-blue-50 px-2.5 py-0.5 text-blue-700">
              {summary.restored} recovered
            </span>
          )}
        </div>
        <p className="mt-2.5 text-xs text-slate-500">
          Watched live across 4 folders inside the safe sandbox.
        </p>
      </div>

      {/* Card 3: Damaged Files */}
      <div className="card-surface rounded-2xl p-5">
        <div className="flex items-start justify-between gap-2">
          <div>
            <p className="text-sm font-medium text-slate-500">Damaged Files</p>
            <p
              className={`mt-1.5 text-2xl font-bold tabular-nums tracking-tight ${
                isClean ? "text-emerald-600" : "text-rose-600"
              }`}
            >
              {damagedCount} {damagedCount === 1 ? "file" : "files"}
            </p>
          </div>
          <div
            className={`rounded-xl p-2.5 ${
              isClean ? "bg-slate-100 text-slate-500" : "bg-rose-50 text-rose-600"
            }`}
          >
            <FileWarning className="h-5 w-5" />
          </div>
        </div>
        <div className="mt-4 flex flex-wrap gap-2 text-xs font-medium">
          <span className={`rounded-full px-2.5 py-0.5 ${summary.encrypted > 0 ? "bg-rose-100 text-rose-700" : "bg-slate-100 text-slate-600"}`}>
            {summary.encrypted} locked
          </span>
          <span className={`rounded-full px-2.5 py-0.5 ${summary.modified > 0 ? "bg-amber-100 text-amber-800" : "bg-slate-100 text-slate-600"}`}>
            {summary.modified} edited
          </span>
          <span className={`rounded-full px-2.5 py-0.5 ${summary.deleted > 0 ? "bg-rose-100 text-rose-700" : "bg-slate-100 text-slate-600"}`}>
            {summary.deleted} deleted
          </span>
        </div>
        <p className="mt-2.5 text-xs text-slate-500">
          {summary.extra_artifacts > 0
            ? `${summary.extra_artifacts} suspicious ransom note(s) also found.`
            : "No locked or missing files right now."}
        </p>
      </div>

      {/* Card 4: Backup Fingerprint Match */}
      <div className="card-surface rounded-2xl p-5">
        <div className="flex items-start justify-between gap-2">
          <div>
            <p className="text-sm font-medium text-slate-500">Backup Integrity</p>
            <p
              className={`mt-1.5 text-2xl font-bold tabular-nums tracking-tight ${
                summary.integrity_pct >= 99.9
                  ? "text-emerald-600"
                  : summary.integrity_pct >= 75
                    ? "text-amber-600"
                    : "text-rose-600"
              }`}
            >
              {summary.integrity_pct.toFixed(0)}% Match
            </p>
          </div>
          <div
            className={`rounded-xl p-2.5 ${
              summary.integrity_pct >= 99.9
                ? "bg-emerald-50 text-emerald-600"
                : "bg-rose-50 text-rose-600"
            }`}
          >
            {summary.integrity_pct >= 99.9 ? (
              <ShieldCheck className="h-5 w-5" />
            ) : (
              <Fingerprint className="h-5 w-5" />
            )}
          </div>
        </div>
        <div className="mt-4 flex items-center gap-3">
          <div className="h-2.5 flex-1 overflow-hidden rounded-full bg-slate-100">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                summary.integrity_pct >= 99.9
                  ? "bg-emerald-500"
                  : summary.integrity_pct >= 75
                    ? "bg-amber-500"
                    : "bg-rose-500"
              }`}
              style={{ width: `${summary.integrity_pct}%` }}
            />
          </div>
          <span className="font-mono text-xs font-semibold tabular-nums text-slate-600">
            {summary.hashes_matched}/{summary.total_monitored}
          </span>
        </div>
        <p className="mt-2.5 text-xs text-slate-500">
          Verified with SHA-256 digital fingerprints.
        </p>
      </div>
    </div>
  );
}
