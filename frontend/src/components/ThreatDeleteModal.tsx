import { useEffect, useState } from "react";
import { ShieldAlert, Trash2, X, Loader2, Lock } from "lucide-react";
import type { ScanFinding } from "../types";

interface ThreatDeleteModalProps {
  open: boolean;
  findings: ScanFinding[];
  busy: boolean;
  onClose: () => void;
  onConfirmDelete: (paths: string[]) => void;
}

export function ThreatDeleteModal({
  open,
  findings,
  busy,
  onClose,
  onConfirmDelete,
}: ThreatDeleteModalProps) {
  const deletable = findings.filter((f) => f.in_sandbox);
  const externalCount = findings.length - deletable.length;
  const [selected, setSelected] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (open) {
      setSelected(new Set(deletable.map((f) => f.full_path)));
    }
  }, [open, findings]);

  if (!open || findings.length === 0) return null;

  const toggle = (path: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const toggleAll = () => {
    if (selected.size === deletable.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(deletable.map((f) => f.full_path)));
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="threat-delete-title"
    >
      <div className="w-full max-w-xl overflow-hidden rounded-2xl border border-rose-200 bg-white shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-rose-100 bg-rose-50 px-6 py-4">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-rose-600 p-2.5 text-white">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h2 id="threat-delete-title" className="text-lg font-bold text-rose-900">
                {findings.length} Threat {findings.length === 1 ? "File" : "Files"} Found!
              </h2>
              <p className="mt-0.5 text-xs text-rose-700">
                Review the suspicious files below and choose whether to delete them now.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            disabled={busy}
            className="cursor-pointer rounded-lg p-1 text-rose-500 hover:bg-rose-100 hover:text-rose-800 disabled:opacity-50"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* File Checklist */}
        <div className="max-h-[340px] space-y-2 overflow-y-auto px-6 py-4">
          {deletable.length > 0 && (
            <div className="mb-2 flex items-center justify-between text-xs text-slate-600">
              <span>Select sandbox threat files to remove:</span>
              <button
                onClick={toggleAll}
                className="cursor-pointer font-semibold text-blue-600 hover:underline"
              >
                {selected.size === deletable.length ? "Clear all" : "Select all"}
              </button>
            </div>
          )}

          {findings.map((file) => {
            const canDelete = Boolean(file.in_sandbox);
            const checked = canDelete && selected.has(file.full_path);

            return (
              <label
                key={file.full_path}
                className={`flex items-start gap-3 rounded-xl border p-3 transition ${
                  !canDelete
                    ? "cursor-not-allowed border-slate-200 bg-slate-50 opacity-75"
                    : checked
                      ? "cursor-pointer border-rose-300 bg-rose-50/60"
                      : "cursor-pointer border-slate-200 bg-white hover:bg-slate-50"
                }`}
              >
                {canDelete ? (
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggle(file.full_path)}
                    className="mt-1 h-4 w-4 accent-rose-600"
                  />
                ) : (
                  <Lock className="mt-1 h-4 w-4 shrink-0 text-slate-400" />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-semibold text-slate-900">
                      {file.rel_path}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                        file.risk === "high"
                          ? "bg-rose-200 text-rose-900"
                          : file.risk === "medium"
                            ? "bg-amber-200 text-amber-900"
                            : "bg-slate-200 text-slate-700"
                      }`}
                    >
                      {file.risk} risk
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-600">
                    {file.reasons[0] || "Suspicious pattern detected"}
                  </p>
                  {!canDelete && (
                    <p className="mt-0.5 text-[10px] font-medium text-slate-500">
                      Outside demo sandbox — protected from one-click deletion for safety.
                    </p>
                  )}
                </div>
              </label>
            );
          })}

          {externalCount > 0 && deletable.length === 0 && (
            <p className="rounded-xl bg-amber-50 px-3.5 py-2.5 text-xs text-amber-800">
              These flagged files are outside <code className="font-mono">./sandbox/</code>, so CodeLock will not auto-delete them. Please inspect them manually or test deletion with demo threat files inside the sandbox.
            </p>
          )}
        </div>

        {/* Footer Buttons */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 bg-slate-50 px-6 py-4">
          <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-500">
            <Lock className="h-3.5 w-3.5" /> Safe delete restricted to{" "}
            <code className="font-mono">./sandbox/</code>
          </span>
          <div className="flex items-center gap-2.5">
            <button
              onClick={onClose}
              disabled={busy}
              className="cursor-pointer rounded-xl border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
            >
              Keep for Now
            </button>
            {deletable.length > 0 && (
              <button
                onClick={() => onConfirmDelete(Array.from(selected))}
                disabled={busy || selected.size === 0}
                className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-rose-600 px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-rose-700 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Trash2 className="h-4 w-4" />
                )}
                Delete Selected ({selected.size})
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
