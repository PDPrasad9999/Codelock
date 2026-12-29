import { useCallback, useEffect, useMemo, useState } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from "recharts";
import {
  Clock,
  Search,
  ShieldAlert,
  ShieldCheck,
  FolderSearch,
  Activity,
  RotateCcw,
  RefreshCw,
} from "lucide-react";
import type { FsEventRecord } from "../types";

interface EventLogPanelProps {
  events: FsEventRecord[];
}

type RangeKey = "5m" | "1h" | "1d" | "7d" | "30d" | "365d";

interface TimelineItem {
  id: string;
  timestamp: string;
  category: "event" | "alert" | "scan" | "recovery" | "containment";
  action: string;
  title: string;
  description: string;
  risk: "low" | "medium" | "high";
  severity_score: number;
}

interface TimelineBucket {
  label: string;
  normal_activity: number;
  threats: number;
  recoveries: number;
  scans: number;
  peak_risk: number;
}

interface TimelineResponse {
  range: RangeKey;
  label: string;
  since: string;
  now: string;
  summary: {
    total: number;
    peak_severity: number;
    events: number;
    alerts: number;
    threats_detected: number;
    scans: number;
    recoveries: number;
    containments: number;
  };
  buckets: TimelineBucket[];
  items: TimelineItem[];
}

const TIME_RANGES: { key: RangeKey; label: string }[] = [
  { key: "5m", label: "Last 5 min" },
  { key: "1h", label: "Last 1 hour" },
  { key: "1d", label: "1 day" },
  { key: "7d", label: "Last 1 week" },
  { key: "30d", label: "1 month" },
  { key: "365d", label: "1 year" },
];

export function EventLogPanel({ events }: EventLogPanelProps) {
  const [range, setRange] = useState<RangeKey>("1h");
  const [data, setData] = useState<TimelineResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [catFilter, setCatFilter] = useState<string>("all");

  const fetchTimeline = useCallback(async (selectedRange: RangeKey) => {
    setLoading(true);
    try {
      const res = await fetch(`/api/timeline?range=${selectedRange}&limit=250`);
      if (res.ok) setData(await res.json());
    } catch {
      // ignore transient network errors
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchTimeline(range);
  }, [range, fetchTimeline, events.length]);

  const filtered = useMemo(() => {
    const list = data?.items ?? [];
    const q = query.trim().toLowerCase();
    return list.filter((item) => {
      if (catFilter === "threats" && item.risk !== "high") return false;
      if (catFilter !== "all" && catFilter !== "threats" && item.category !== catFilter) return false;
      if (
        q &&
        !item.title.toLowerCase().includes(q) &&
        !item.description.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [data, query, catFilter]);

  const categoryIcon = (cat: TimelineItem["category"]) => {
    switch (cat) {
      case "alert":
      case "containment":
        return <ShieldAlert className="h-4 w-4 text-rose-600" />;
      case "scan":
        return <FolderSearch className="h-4 w-4 text-blue-600" />;
      case "recovery":
        return <ShieldCheck className="h-4 w-4 text-emerald-600" />;
      default:
        return <Activity className="h-4 w-4 text-slate-600" />;
    }
  };

  return (
    <div className="space-y-5">
      {/* Header + 6 Time Range Pills */}
      <div className="card-surface rounded-2xl p-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3">
            <div className="rounded-xl bg-blue-50 p-2.5 text-blue-600">
              <Clock className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-lg font-bold text-slate-900">
                Activity Timeline
              </h2>
              <p className="mt-0.5 text-sm text-slate-500">
                Track file changes, scans, threats, auto-stops, and recoveries across any timeframe.
              </p>
            </div>
          </div>

          <button
            onClick={() => void fetchTimeline(range)}
            disabled={loading}
            className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50 lg:self-center"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>

        {/* Time Range Selector Buttons */}
        <div className="mt-5 flex flex-wrap gap-2">
          {TIME_RANGES.map((opt) => {
            const active = range === opt.key;
            return (
              <button
                key={opt.key}
                onClick={() => setRange(opt.key)}
                className={`cursor-pointer rounded-xl px-4 py-2 text-xs font-bold transition ${
                  active
                    ? "bg-slate-900 text-white shadow-sm"
                    : "border border-slate-200 bg-white text-slate-700 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700"
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>

        {/* Summary KPIs */}
        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl bg-slate-50 p-3.5">
            <p className="text-xs font-medium text-slate-500">Total Activity</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-slate-900">
              {data?.summary.total ?? 0}
            </p>
            <p className="text-[11px] text-slate-400">{data?.label ?? "Last 1 hour"}</p>
          </div>
          <div className="rounded-xl bg-rose-50 p-3.5">
            <p className="text-xs font-medium text-rose-700">Threats Caught</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-rose-700">
              {data?.summary.threats_detected ?? 0}
            </p>
            <p className="text-[11px] text-rose-500">
              Peak risk {(data?.summary.peak_severity ?? 0).toFixed(0)}/100
            </p>
          </div>
          <div className="rounded-xl bg-blue-50 p-3.5">
            <p className="text-xs font-medium text-blue-700">Local Scans</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-blue-700">
              {data?.summary.scans ?? 0}
            </p>
            <p className="text-[11px] text-blue-500">Read-only &amp; uploaded checks</p>
          </div>
          <div className="rounded-xl bg-emerald-50 p-3.5">
            <p className="text-xs font-medium text-emerald-700">Recoveries</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-emerald-700">
              {data?.summary.recoveries ?? 0}
            </p>
            <p className="text-[11px] text-emerald-600">
              {data?.summary.containments ?? 0} auto-stop(s)
            </p>
          </div>
        </div>
      </div>

      {/* Timeline Chart */}
      <div className="card-surface rounded-2xl p-5">
        <h3 className="mb-3 text-base font-semibold text-slate-900">
          Activity Trend — {data?.label ?? "Last 1 hour"}
        </h3>
        <div className="h-[240px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data?.buckets ?? []} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
              <XAxis dataKey="label" tick={{ fill: "#64748b", fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#ffffff",
                  border: "1px solid #cbd5e1",
                  borderRadius: "12px",
                  fontSize: "12px",
                }}
              />
              <Legend wrapperStyle={{ fontSize: "12px" }} />
              <Bar dataKey="normal_activity" name="Normal Events" stackId="a" fill="#94a3b8" radius={[0, 0, 0, 0]} />
              <Bar dataKey="scans" name="Scans" stackId="a" fill="#2563eb" />
              <Bar dataKey="recoveries" name="Recoveries" stackId="a" fill="#10b981" />
              <Bar dataKey="threats" name="Threats" stackId="a" fill="#e11d48" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Chronological Timeline List */}
      <div className="card-surface rounded-2xl p-5">
        <div className="mb-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <h3 className="text-base font-semibold text-slate-900">
            Timeline Entries ({filtered.length})
          </h3>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search timeline..."
                className="w-48 rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder-slate-400 focus:border-blue-400 focus:bg-white focus:outline-none"
              />
            </div>
            {[
              { id: "all", label: "All" },
              { id: "threats", label: "Threats Only" },
              { id: "scan", label: "Scans" },
              { id: "recovery", label: "Recoveries" },
              { id: "event", label: "File Events" },
            ].map((btn) => (
              <button
                key={btn.id}
                onClick={() => setCatFilter(btn.id)}
                className={`cursor-pointer rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
                  catFilter === btn.id
                    ? "bg-slate-900 text-white"
                    : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                }`}
              >
                {btn.label}
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-200 bg-slate-50 p-10 text-center text-sm text-slate-500">
            <RotateCcw className="mx-auto mb-2 h-6 w-6 text-slate-400" />
            No activity recorded in <strong>{data?.label ?? "this timeframe"}</strong> yet.
            Try running a scan, demo attack, or selecting a wider time range.
          </div>
        ) : (
          <div className="space-y-2.5" style={{ maxHeight: "480px", overflowY: "auto" }}>
            {filtered.map((item) => (
              <div
                key={item.id}
                className={`flex items-start gap-3 rounded-xl border p-3.5 ${
                  item.risk === "high"
                    ? "border-rose-200 bg-rose-50/70"
                    : item.risk === "medium"
                      ? "border-amber-200 bg-amber-50/60"
                      : item.category === "recovery"
                        ? "border-emerald-200 bg-emerald-50/60"
                        : "border-slate-200 bg-slate-50/60"
                }`}
              >
                <div className="mt-0.5 shrink-0 rounded-lg bg-white p-2 shadow-xs">
                  {categoryIcon(item.category)}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="truncate text-xs font-bold text-slate-900">
                      {item.title}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                        item.risk === "high"
                          ? "bg-rose-200 text-rose-900"
                          : item.risk === "medium"
                            ? "bg-amber-200 text-amber-900"
                            : "bg-emerald-100 text-emerald-700"
                      }`}
                    >
                      {item.risk} risk
                    </span>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-600">{item.description}</p>
                  <p className="mt-1 font-mono text-[11px] text-slate-400">
                    {new Date(item.timestamp).toLocaleString()}
                  </p>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
