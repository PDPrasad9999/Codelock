import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";
import { Activity, ArrowRight, RefreshCw } from "lucide-react";
import type { ScoringPayload, TelemetryPoint } from "../types";

type ModeKey = "live" | "5m" | "1h" | "1d" | "7d" | "30d" | "365d";

interface RiskActivityTimelineProps {
  series: TelemetryPoint[];
  scoring: ScoringPayload;
  refreshTrigger: number;
  onOpenFullTimeline: () => void;
}

interface TimelineApiResponse {
  range: string;
  label: string;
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
  buckets: {
    label: string;
    normal_activity: number;
    threats: number;
    scans: number;
    recoveries: number;
    peak_risk: number;
  }[];
}

const MODE_OPTIONS: { key: ModeKey; label: string }[] = [
  { key: "live", label: "Live" },
  { key: "5m", label: "5 min" },
  { key: "1h", label: "1 hour" },
  { key: "1d", label: "1 day" },
  { key: "7d", label: "1 week" },
  { key: "30d", label: "1 month" },
  { key: "365d", label: "1 year" },
];

export function RiskActivityTimeline({
  series,
  scoring,
  refreshTrigger,
  onOpenFullTimeline,
}: RiskActivityTimelineProps) {
  const [mode, setMode] = useState<ModeKey>("live");
  const [loading, setLoading] = useState(false);
  const [historyData, setHistoryData] = useState<TimelineApiResponse | null>(null);
  const [liveScansCount, setLiveScansCount] = useState<number>(0);

  const isLive = mode === "live";

  const fetchTimeline = useCallback(async (targetRange: Exclude<ModeKey, "live">, showSpinner = true) => {
    if (showSpinner) setLoading(true);
    try {
      const res = await fetch(`/api/timeline?range=${targetRange}&limit=50`);
      if (res.ok) {
        const json: TimelineApiResponse = await res.json();
        setHistoryData(json);
        if (targetRange === "1d") {
          setLiveScansCount(json.summary.scans);
        }
      }
    } catch {
      // ignore transient network errors
    } finally {
      if (showSpinner) setLoading(false);
    }
  }, []);

  // Fetch 1-day summary once (and on activity change) so "Scans Run" in Live mode stays accurate
  useEffect(() => {
    if (isLive) {
      void fetch("/api/timeline?range=1d&limit=1")
        .then((r) => (r.ok ? r.json() : null))
        .then((json: TimelineApiResponse | null) => {
          if (json) setLiveScansCount(json.summary.scans);
        })
        .catch(() => {});
    } else {
      void fetchTimeline(mode, true);
    }
  }, [mode, isLive, refreshTrigger, fetchTimeline]);

  const chartBuckets = useMemo(() => {
    return (historyData?.buckets ?? []).map((b) => ({
      label: b.label,
      file_changes: b.normal_activity,
      scans_recoveries: b.scans + b.recoveries,
      threats: b.threats,
      _scans: b.scans,
      _recoveries: b.recoveries,
    }));
  }, [historyData]);

  const handleManualRefresh = () => {
    if (isLive) {
      setLoading(true);
      void fetch("/api/timeline?range=1d&limit=1")
        .then((r) => (r.ok ? r.json() : null))
        .then((json: TimelineApiResponse | null) => {
          if (json) setLiveScansCount(json.summary.scans);
        })
        .finally(() => setLoading(false));
    } else {
      void fetchTimeline(mode, true);
    }
  };

  const activeRangeLabel = historyData?.label ?? "Last 1 day";
  const topCardLabel = isLive ? "Changes / sec" : `Total (${activeRangeLabel})`;
  const topCardValue = isLive
    ? scoring.features.events_per_sec.toFixed(1)
    : String(historyData?.summary.total ?? 0);

  const midCardLabel = isLive ? "Risk Score" : "Threats Detected";
  const midCardValue = isLive
    ? `${scoring.severity_score.toFixed(0)}/100`
    : String(historyData?.summary.threats_detected ?? 0);

  const scansCardValue = isLive
    ? String(liveScansCount)
    : String(historyData?.summary.scans ?? 0);

  return (
    <section className="card-surface rounded-2xl p-5 sm:p-6">
      {/* 1. Single Top Row Header */}
      <div className="flex flex-col gap-3 border-b border-slate-100 pb-4 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex items-start gap-3">
          <div className="rounded-xl bg-blue-50 p-2 text-blue-600">
            <Activity className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg">
              Risk &amp; Activity Timeline
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Real-time risk monitoring and historical file activity, scans, threats, and recoveries.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {MODE_OPTIONS.map((opt) => {
            const active = mode === opt.key;
            return (
              <button
                key={opt.key}
                type="button"
                onClick={() => setMode(opt.key)}
                className={`cursor-pointer rounded-full px-3 py-1.5 text-xs font-semibold transition ${
                  active
                    ? "bg-slate-900 text-white shadow-xs"
                    : "border border-slate-200 bg-white text-slate-600 hover:border-blue-300 hover:bg-blue-50 hover:text-blue-700"
                }`}
              >
                {opt.label}
              </button>
            );
          })}
          <button
            type="button"
            onClick={handleManualRefresh}
            disabled={loading}
            title="Refresh timeline"
            aria-label="Refresh timeline"
            className="ml-0.5 cursor-pointer rounded-full border border-slate-200 bg-slate-50 p-2 text-slate-600 transition hover:bg-slate-100 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* 2. Body: Left Summary Sidebar + Right Chart Area */}
      <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Left Summary Sidebar */}
        <div className="flex flex-col justify-between gap-2.5 lg:col-span-3">
          <div className="grid grid-cols-3 gap-2.5 lg:grid-cols-1">
            {/* Stat 1: Total Events / Changes per sec */}
            <div className="rounded-xl border border-slate-100 bg-slate-50 px-3.5 py-3">
              <p className="text-[11px] font-medium text-slate-500 truncate">
                {topCardLabel}
              </p>
              <p className="mt-1 text-2xl font-bold tabular-nums tracking-tight text-slate-900">
                {topCardValue}
              </p>
            </div>

            {/* Stat 2: Threats Detected / Risk Score (Red tinted) */}
            <div className="rounded-xl border border-rose-100 bg-rose-50/85 px-3.5 py-3">
              <p className="text-[11px] font-semibold text-rose-700 truncate">
                {midCardLabel}
              </p>
              <p className="mt-1 text-2xl font-bold tabular-nums tracking-tight text-rose-700">
                {midCardValue}
              </p>
            </div>

            {/* Stat 3: Scans Run (Blue tinted) */}
            <div className="rounded-xl border border-blue-100 bg-blue-50/85 px-3.5 py-3">
              <p className="text-[11px] font-semibold text-blue-700 truncate">
                Scans Run
              </p>
              <p className="mt-1 text-2xl font-bold tabular-nums tracking-tight text-blue-700">
                {scansCardValue}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onOpenFullTimeline}
            className="inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-slate-800"
          >
            Open Full Timeline <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Right Main Chart Area */}
        <div className="flex flex-col lg:col-span-9">
          {/* Dynamic Legend (top-right of chart area) */}
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500">
              {isLive ? "Live stream · updates every second" : `Historical breakdown · ${activeRangeLabel}`}
            </span>

            {isLive ? (
              <div className="flex flex-wrap items-center gap-4 text-xs font-medium text-slate-600">
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-rose-500" />
                  Risk Score
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-blue-600" />
                  Changes / sec
                </span>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-4 text-xs font-medium text-slate-600">
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-xs bg-slate-400" />
                  File Changes
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-xs bg-blue-600" />
                  Scans / Recoveries
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-xs bg-rose-600" />
                  Threats
                </span>
              </div>
            )}
          </div>

          {/* Chart Canvas */}
          <div className="h-[268px] w-full">
            {isLive ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={series} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                  <defs>
                    <linearGradient id="unifiedGradRisk" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#e11d48" stopOpacity={0.22} />
                      <stop offset="95%" stopColor="#e11d48" stopOpacity={0.01} />
                    </linearGradient>
                    <linearGradient id="unifiedGradSpeed" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#2563eb" stopOpacity={0.18} />
                      <stop offset="95%" stopColor="#2563eb" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis
                    dataKey="time"
                    tick={{ fill: "#64748b", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                    minTickGap={24}
                  />
                  <YAxis
                    domain={[0, 100]}
                    tick={{ fill: "#64748b", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "12px",
                      fontSize: "12px",
                      color: "#0f172a",
                      boxShadow: "0 10px 25px rgba(15,23,42,0.08)",
                    }}
                    formatter={(value: number, name: string) => {
                      if (name === "Risk Score") return [`${value.toFixed(0)} / 100`, name];
                      return [`${value.toFixed(1)} files/sec`, "Changes / sec"];
                    }}
                  />
                  <ReferenceLine
                    y={65}
                    stroke="#e11d48"
                    strokeDasharray="5 4"
                    strokeOpacity={0.78}
                    label={{
                      value: "Attack Alert Line (65)",
                      fill: "#be123c",
                      fontSize: 11,
                      fontWeight: 600,
                      position: "insideTopRight",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="severity"
                    name="Risk Score"
                    stroke="#e11d48"
                    strokeWidth={2.4}
                    fillOpacity={1}
                    fill="url(#unifiedGradRisk)"
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="eventsPerSec"
                    name="Changes / sec"
                    stroke="#2563eb"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#unifiedGradSpeed)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartBuckets} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis
                    dataKey="label"
                    tick={{ fill: "#64748b", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "#64748b", fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#ffffff",
                      border: "1px solid #cbd5e1",
                      borderRadius: "12px",
                      fontSize: "12px",
                      color: "#0f172a",
                      boxShadow: "0 10px 25px rgba(15,23,42,0.08)",
                    }}
                    formatter={(value: number, name: string, item: { payload?: { _scans?: number; _recoveries?: number } }) => {
                      if (name === "Scans / Recoveries" && item?.payload) {
                        return [
                          `${value} (${item.payload._scans ?? 0} scans, ${item.payload._recoveries ?? 0} recoveries)`,
                          name,
                        ];
                      }
                      return [value, name];
                    }}
                  />
                  <Bar dataKey="file_changes" name="File Changes" stackId="a" fill="#94a3b8" />
                  <Bar dataKey="scans_recoveries" name="Scans / Recoveries" stackId="a" fill="#2563eb" />
                  <Bar dataKey="threats" name="Threats" stackId="a" fill="#e11d48" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
