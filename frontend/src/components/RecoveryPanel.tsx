import { useMemo, useState } from "react";
import {
  ShieldCheck,
  Search,
  CheckCircle2,
  XCircle,
  Clock,
  RotateCcw,
  Trash2,
} from "lucide-react";
import type { RecoveryHistoryItem, RecoveryReport } from "../types";

interface RecoveryPanelProps {
  report: RecoveryReport | null;
  history: RecoveryHistoryItem[];
  onTriggerRecover: () => void;
  busy: boolean;
}

function shortHash(hash: string | null): string {
  if (!hash) return "Missing";
  if (hash.length <= 16) return hash;
  return `${hash.slice(0, 8)}…${hash.slice(-6)}`;
}

export function RecoveryPanel({
  report,
  history,
  onTriggerRecover,
  busy,
}: RecoveryPanelProps) {
  const [query, setQuery] = useState("");
  const [filterMode, setFilterMode] = useState<"all" | "restored" | "mismatch">("all");

  const filteredRows = useMemo(() => {
    if (!report) return [];
    const q = query.trim().toLowerCase();
    return report.files.filter((row) => {
      if (filterMode === "restored" && row.action !== "RESTORED") return false;
      if (filterMode === "mismatch" && row.match_status !== "MISMATCH") return false;
      if (q && !row.rel_path.toLowerCase().includes(q) && !row.before_status.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [report, query, filterMode]);

  if (!report) {
    return (
      <div className="card-surface flex flex-col items-center justify-center rounded-2xl p-14 text-center">
        <div className="mb-4 rounded-2xl bg-emerald-50 p-4 text-emerald-600">
          <ShieldCheck className="h-10 w-10" />
        </div>
        <h3 className="text-lg font-bold text-slate-900">
          No Recovery Report Yet
        </h3>
        <p className="mt-2 max-w-md text-sm text-slate-500">
          Run the simulated ransomware attack on the Dashboard, then click{" "}
          <strong className="text-emerald-700">Recover My Files</strong> to see every damaged file restored and checked with SHA-256 fingerprints.
        </p>
        <button
          onClick={onTriggerRecover}
          disabled={busy}
          className="mt-6 inline-flex cursor-pointer items-center gap-2 rounded-xl bg-emerald-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-emerald-700 disabled:opacity-50"
        >
          <ShieldCheck className="h-4 w-4" />
          Check &amp; Restore Files Now
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Friendly Summary Banner */}
      <div className="rounded-2xl border border-emerald-200 bg-gradient-to-r from-emerald-50 via-white to-blue-50/60 p-5 shadow-xs">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3.5">
            <div className="rounded-xl bg-emerald-600 p-2.5 text-white">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-slate-900">
                Recovery Complete — {report.success_rate.toFixed(0)}% Verified
              </h3>
              <p className="mt-0.5 text-sm text-slate-600">
                Restored <strong>{report.files_restored}</strong> damaged file(s), removed{" "}
                <strong>{report.artifacts_removed}</strong> suspicious artifact(s), and verified{" "}
                <strong>
                  {report.hashes_matched} of {report.total_baseline_files}
                </strong>{" "}
                backup fingerprints in{" "}
                <strong>{(report.recovery_time_ms / 1000).toFixed(2)} seconds</strong>.
              </p>
            </div>
          </div>
          <span className="self-start rounded-full bg-emerald-100 px-3 py-1 text-xs font-bold text-emerald-800 md:self-center">
            {new Date(report.timestamp).toLocaleTimeString()}
          </span>
        </div>
      </div>

      {/* Simple Summary Cards */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <div className="card-surface rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
            <RotateCcw className="h-4 w-4 text-blue-600" /> Files Restored
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-slate-900">
            {report.files_restored}
          </p>
          <p className="mt-1 text-xs text-slate-500">Brought back from backup</p>
        </div>

        <div className="card-surface rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
            <Trash2 className="h-4 w-4 text-rose-600" /> Junk Removed
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-slate-900">
            {report.artifacts_removed}
          </p>
          <p className="mt-1 text-xs text-slate-500">.locked files &amp; notes deleted</p>
        </div>

        <div className="card-surface rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
            <ShieldCheck className="h-4 w-4 text-emerald-600" /> Verified Match
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-emerald-600">
            {report.hashes_matched}/{report.total_baseline_files}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {report.hashes_mismatched} mismatches found
          </p>
        </div>

        <div className="card-surface rounded-2xl p-4">
          <div className="flex items-center gap-2 text-xs font-medium text-slate-500">
            <Clock className="h-4 w-4 text-amber-600" /> Recovery Speed
          </div>
          <p className="mt-2 text-3xl font-bold tabular-nums text-slate-900">
            {(report.recovery_time_ms / 1000).toFixed(2)}s
          </p>
          <p className="mt-1 text-xs text-slate-500">
            ({report.recovery_time_ms.toFixed(0)} ms total)
          </p>
        </div>
      </div>

      {/* Verification Table */}
      <div className="card-surface rounded-2xl p-5">
        <div className="mb-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              File-by-File Verification Proof (SHA-256)
            </h3>
            <p className="text-xs text-slate-500">
              Confirms every file after recovery is byte-for-byte identical to the original backup.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search file name..."
                className="w-48 rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-blue-400 focus:bg-white focus:outline-none"
              />
            </div>
            {(
              [
                { id: "all", label: "All Files" },
                { id: "restored", label: "Only Restored" },
                { id: "mismatch", label: "Problems" },
              ] as const
            ).map((btn) => (
              <button
                key={btn.id}
                onClick={() => setFilterMode(btn.id)}
                className={`cursor-pointer rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  filterMode === btn.id
                    ? "bg-slate-900 text-white"
                    : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                }`}
              >
                {btn.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                <th className="py-3 pr-3">File</th>
                <th className="py-3 pr-3">Before Recovery</th>
                <th className="py-3 pr-3">Backup Fingerprint</th>
                <th className="py-3 pr-3">Restored Fingerprint</th>
                <th className="py-3 pr-3">What We Did</th>
                <th className="py-3 text-right">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredRows.map((row) => {
                const beforeLabel =
                  row.before_status === "ENCRYPTED"
                    ? "Locked"
                    : row.before_status === "MISSING"
                      ? "Deleted"
                      : row.before_status === "MODIFIED"
                        ? "Edited"
                        : "Untouched";

                return (
                  <tr key={row.rel_path} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3 font-medium text-slate-800">
                      <span className="font-mono text-[11px]">{row.rel_path}</span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                          row.before_status === "ENCRYPTED" || row.before_status === "MISSING"
                            ? "bg-rose-100 text-rose-700"
                            : row.before_status === "MODIFIED"
                              ? "bg-amber-100 text-amber-800"
                              : "bg-slate-100 text-slate-600"
                        }`}
                      >
                        {beforeLabel}
                      </span>
                    </td>
                    <td
                      className="py-2.5 pr-3 font-mono text-[11px] text-slate-600"
                      title={row.baseline_sha256}
                    >
                      {shortHash(row.baseline_sha256)}
                    </td>
                    <td
                      className="py-2.5 pr-3 font-mono text-[11px] text-emerald-700"
                      title={row.current_sha256 || ""}
                    >
                      {shortHash(row.current_sha256)}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                          row.action === "RESTORED"
                            ? "bg-blue-100 text-blue-700"
                            : "bg-slate-100 text-slate-600"
                        }`}
                      >
                        {row.action === "RESTORED" ? "Restored" : "Already Safe"}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      {row.match_status === "MATCHED" ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Matches Backup
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-rose-100 px-2.5 py-0.5 text-[11px] font-semibold text-rose-700">
                          <XCircle className="h-3.5 w-3.5" /> Mismatch
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredRows.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-sm text-slate-400">
                    No files match your filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* History */}
      {history.length > 1 && (
        <div className="card-surface rounded-2xl p-5">
          <h4 className="mb-3 text-sm font-semibold text-slate-900">
            Previous Recovery Runs
          </h4>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {history.slice(0, 4).map((h) => (
              <div
                key={h.id}
                className="rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="text-slate-500">
                    {new Date(h.timestamp).toLocaleTimeString()}
                  </span>
                  <span className="font-bold text-emerald-700">
                    {h.success_rate.toFixed(0)}% verified
                  </span>
                </div>
                <p className="mt-1.5 text-slate-700">
                  Restored <strong>{h.files_restored}</strong> files in{" "}
                  <strong>{(h.recovery_time_ms / 1000).toFixed(2)}s</strong>
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
