import { Bell, ShieldAlert, ShieldCheck, AlertTriangle } from "lucide-react";
import type { AlertRecord } from "../types";

interface AlertFeedProps {
  alerts: AlertRecord[];
}

export function AlertFeed({ alerts }: AlertFeedProps) {
  return (
    <div className="card-surface flex h-full flex-col rounded-2xl p-5">
      <div className="mb-4 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg bg-slate-100 p-2 text-slate-700">
            <Bell className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              Recent Alerts
            </h3>
            <p className="text-xs text-slate-500">
              Plain-English summary of events
            </p>
          </div>
        </div>
        <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-xs font-semibold text-slate-600">
          {alerts.length}
        </span>
      </div>

      <div className="flex-1 space-y-2.5 overflow-y-auto pr-1" style={{ maxHeight: "430px" }}>
        {alerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-slate-200 bg-slate-50/70 px-4 py-14 text-center">
            <div className="mb-3 rounded-full bg-emerald-100 p-3 text-emerald-600">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <p className="text-sm font-semibold text-slate-800">
              No Alerts Right Now
            </p>
            <p className="mt-1 max-w-[230px] text-xs text-slate-500">
              Click <strong>Step 1</strong> or <strong>Step 2</strong> above to see how CodeLock reacts and explains what happened.
            </p>
          </div>
        ) : (
          alerts.map((alert) => {
            const isCrit = alert.classification === "Ransomware-Like";
            const isWarn = alert.classification === "Suspicious";
            const boxClass = isCrit
              ? "border-rose-200 bg-rose-50/80"
              : isWarn
                ? "border-amber-200 bg-amber-50/70"
                : "border-emerald-200 bg-emerald-50/60";

            const friendlyTitle = isCrit
              ? "Ransomware Attack Caught"
              : isWarn
                ? "Unusual File Burst"
                : "Files Recovered & Verified";

            return (
              <div key={alert.id} className={`rounded-xl border p-3.5 ${boxClass}`}>
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {isCrit ? (
                      <ShieldAlert className="h-4 w-4 shrink-0 text-rose-600" />
                    ) : isWarn ? (
                      <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600" />
                    ) : (
                      <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600" />
                    )}
                    <span className="text-xs font-bold text-slate-900">
                      {friendlyTitle}
                    </span>
                  </div>
                  <span
                    className={`shrink-0 rounded-full px-2 py-0.5 font-mono text-[11px] font-bold tabular-nums ${
                      isCrit
                        ? "bg-rose-200/70 text-rose-800"
                        : isWarn
                          ? "bg-amber-200/70 text-amber-900"
                          : "bg-emerald-200/70 text-emerald-800"
                    }`}
                  >
                    {alert.severity_score.toFixed(0)}/100
                  </span>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-700">
                  {alert.reason}
                </p>
                <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                  <span>{new Date(alert.timestamp).toLocaleTimeString()}</span>
                  {alert.affected_folder && (
                    <span className="capitalize">Folder: {alert.affected_folder}</span>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
