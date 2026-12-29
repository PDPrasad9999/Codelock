import { useMemo, useState } from "react";
import { ScrollText, Search } from "lucide-react";
import type { FsEventRecord } from "../types";

interface EventLogPanelProps {
  events: FsEventRecord[];
}

export function EventLogPanel({ events }: EventLogPanelProps) {
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState<string>("all");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((ev) => {
      if (typeFilter !== "all" && ev.event_type !== typeFilter) return false;
      if (
        q &&
        !ev.rel_path.toLowerCase().includes(q) &&
        !(ev.dest_rel_path ?? "").toLowerCase().includes(q) &&
        !(ev.details ?? "").toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [events, query, typeFilter]);

  const friendlyAction = (type: string) => {
    if (type === "moved") return "Renamed";
    if (type === "deleted") return "Deleted";
    if (type === "modified") return "Edited";
    if (type === "created") return "Created";
    return type;
  };

  return (
    <div className="card-surface rounded-2xl p-5">
      <div className="mb-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg bg-slate-100 p-2 text-slate-700">
            <ScrollText className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              Detailed File Activity Log
            </h3>
            <p className="text-xs text-slate-500">
              Live record of every file change inside the protected demo folder.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search file..."
              className="w-48 rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-blue-400 focus:bg-white focus:outline-none"
            />
          </div>
          {[
            { id: "all", label: "All" },
            { id: "created", label: "Created" },
            { id: "modified", label: "Edited" },
            { id: "moved", label: "Renamed" },
            { id: "deleted", label: "Deleted" },
          ].map((btn) => (
            <button
              key={btn.id}
              onClick={() => setTypeFilter(btn.id)}
              className={`cursor-pointer rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
                typeFilter === btn.id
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
        <table className="w-full min-w-[720px] text-left text-xs">
          <thead>
            <tr className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              <th className="py-3 pr-3">Time</th>
              <th className="py-3 pr-3">Action</th>
              <th className="py-3 pr-3">File</th>
              <th className="py-3 pr-3 text-right">Risk Score</th>
              <th className="py-3">Notes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filtered.map((ev) => (
              <tr key={ev.id} className="hover:bg-slate-50">
                <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-500">
                  {new Date(ev.timestamp).toLocaleTimeString()}
                </td>
                <td className="py-2.5 pr-3">
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                      ev.event_type === "moved" || ev.event_type === "deleted"
                        ? "bg-rose-100 text-rose-700"
                        : ev.event_type === "modified"
                          ? "bg-amber-100 text-amber-800"
                          : "bg-blue-100 text-blue-700"
                    }`}
                  >
                    {friendlyAction(ev.event_type)}
                  </span>
                </td>
                <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-800">
                  {ev.dest_rel_path ? `${ev.rel_path} → ${ev.dest_rel_path}` : ev.rel_path}
                </td>
                <td
                  className={`py-2.5 pr-3 text-right font-mono font-semibold tabular-nums ${
                    ev.severity_score >= 65
                      ? "text-rose-600"
                      : ev.severity_score >= 35
                        ? "text-amber-600"
                        : "text-emerald-600"
                  }`}
                >
                  {ev.severity_score.toFixed(0)}/100
                </td>
                <td className="py-2.5 text-[11px] text-slate-500">
                  {ev.details || "—"}
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={5} className="py-10 text-center text-sm text-slate-400">
                  No file activity recorded yet. Try Step 1 or Step 2 on the Dashboard.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
