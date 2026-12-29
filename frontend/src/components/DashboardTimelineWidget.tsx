import { useCallback, useEffect, useState } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import { Clock, ArrowRight, RefreshCw } from "lucide-react";

type RangeKey = "5m" | "1h" | "1d" | "7d" | "30d" | "365d";

interface DashboardTimelineWidgetProps {
  refreshTrigger: number;
  onOpenFullTimeline: () => void;
}

const TIME_RANGES: { key: RangeKey; label: string }[] = [
  { key: "5m", label: "Last 5 min" },
  { key: "1h", label: "Last 1 hour" },
  { key: "1d", label: "1 day" },
  { key: "7d", label: "Last 1 week" },
  { key: "30d", label: "1 month" },
  { key: "365d", label: "1 year" },
];

export function DashboardTimelineWidget({
  refreshTrigger,
  onOpenFullTimeline,
}: DashboardTimelineWidgetProps) {
  const [range, setRange] = useState<RangeKey>("1d");
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<{
    label: string;
    summary: {
      total: number;
      threats_detected: number;
      scans: number;
      recoveries: number;
      peak_severity: number;
    };
    buckets: {
      label: string;
      normal_activity: number;
      threats: number;
      scans: number;
      recoveries: number;
    }[];
  } | null>(null);

  const load = useCallback(async (r: RangeKey) => {
    setLoading(true);
    try {
      const res = await fetch(`/api/timeline?range=${r}&limit=50`);
      if (res.ok) setData(await res.json());
    } catch {
      // ignore transient errors
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(range);
  }, [range, load, refreshTrigger]);

  return (
    <div className="card-surface rounded-2xl p-5">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-2.5">
          <div className="rounded-lg bg-blue-50 p-2 text-blue-600">
            <Clock className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              Activity Timeline
            </h3>
            <p className="text-xs text-slate-500">
              Filter all file changes, local scans, threats, and recoveries by timeframe
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {TIME_RANGES.map((opt) => (
            <button
              key={opt.key}
              onClick={() => setRange(opt.key)}
              className={`cursor-pointer rounded-lg px-3 py-1.5 text-xs font-bold transition ${
                range === opt.key
                  ? "bg-slate-900 text-white shadow-xs"
                  : "border border-slate-200 bg-white text-slate-600 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700"
              }`}
            >
              {opt.label}
            </button>
          ))}
          <button
            onClick={() => void load(range)}
            disabled={loading}
            title="Refresh timeline"
            className="cursor-pointer rounded-lg border border-slate-200 bg-slate-50 p-1.5 text-slate-600 hover:bg-slate-100"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* Quick Stats + Compact Chart */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-1">
          <div className="rounded-xl bg-slate-50 px-3.5 py-2.5">
            <p className="text-[11px] font-medium text-slate-500">Total ({data?.label ?? "1 day"})</p>
            <p className="text-xl font-bold tabular-nums text-slate-900">
              {data?.summary.total ?? 0}
            </p>
          </div>
          <div className="rounded-xl bg-rose-50 px-3.5 py-2.5">
            <p className="text-[11px] font-medium text-rose-700">Threats Detected</p>
            <p className="text-xl font-bold tabular-nums text-rose-700">
              {data?.summary.threats_detected ?? 0}
            </p>
          </div>
          <div className="rounded-xl bg-blue-50 px-3.5 py-2.5">
            <p className="text-[11px] font-medium text-blue-700">Scans Run</p>
            <p className="text-xl font-bold tabular-nums text-blue-700">
              {data?.summary.scans ?? 0}
            </p>
          </div>
          <button
            onClick={onOpenFullTimeline}
            className="inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-slate-900 px-3 py-2 text-xs font-semibold text-white hover:bg-slate-800"
          >
            Open Full Timeline <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="h-[220px] w-full lg:col-span-3">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data?.buckets ?? []} margin={{ top: 8, right: 10, left: -16, bottom: 0 }}>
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
              <Bar dataKey="normal_activity" name="Normal Events" stackId="a" fill="#94a3b8" />
              <Bar dataKey="scans" name="Scans" stackId="a" fill="#2563eb" />
              <Bar dataKey="recoveries" name="Recoveries" stackId="a" fill="#10b981" />
              <Bar dataKey="threats" name="Threats" stackId="a" fill="#e11d48" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
