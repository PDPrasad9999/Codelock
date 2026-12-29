import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";
import { CheckCircle2, AlertCircle, Activity, ListChecks } from "lucide-react";
import type { ScoringPayload, TelemetryPoint } from "../types";

interface LiveTelemetryChartProps {
  series: TelemetryPoint[];
  scoring: ScoringPayload;
}

export function LiveTelemetryChart({ series, scoring }: LiveTelemetryChartProps) {
  const f = scoring.features;

  const checks = [
    {
      label: "File contents scrambled",
      detail:
        f.avg_entropy_delta >= 1.2
          ? `Randomness jumped sharply (+${f.avg_entropy_delta.toFixed(1)})`
          : "Contents look like normal readable files",
      flagged: f.avg_entropy_delta >= 1.2,
    },
    {
      label: "Suspicious file extensions",
      detail:
        f.suspicious_ext_count > 0
          ? `${f.suspicious_ext_count} file(s) renamed to .locked`
          : "No .locked or encrypted extensions found",
      flagged: f.suspicious_ext_count > 0,
    },
    {
      label: "Rapid mass renaming",
      detail:
        f.rename_count >= 2
          ? `${f.rename_count} files renamed in the last 10 seconds`
          : "Normal rename pace",
      flagged: f.rename_count >= 2,
    },
    {
      label: "High-speed burst activity",
      detail:
        f.events_per_sec >= 5
          ? `${f.events_per_sec.toFixed(0)} file changes every second`
          : `${f.events_per_sec.toFixed(1)} changes/sec (normal speed)`,
      flagged: f.events_per_sec >= 5,
    },
    {
      label: "Spread across folders",
      detail:
        f.folders_affected >= 3 && (f.suspicious_ext_count > 0 || f.avg_entropy_delta >= 1.0)
          ? `Attack hitting ${f.folders_affected} different folders at once`
          : "Activity contained normally",
      flagged: f.folders_affected >= 3 && (f.suspicious_ext_count > 0 || f.avg_entropy_delta >= 1.0),
    },
    {
      label: "Ransom note dropped",
      detail:
        f.ransom_notes > 0
          ? `${f.ransom_notes} suspicious note file(s) detected`
          : "No ransom notes detected",
      flagged: f.ransom_notes > 0,
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
      {/* Live Chart */}
      <div className="card-surface rounded-2xl p-5 xl:col-span-2">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <div className="rounded-lg bg-blue-50 p-2 text-blue-600">
              <Activity className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                Live Risk &amp; Activity Timeline
              </h3>
              <p className="text-xs text-slate-500">
                Updates automatically every second. Normal work stays low; attacks spike above the red line.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs font-medium text-slate-600">
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-rose-500" /> Risk Score
            </span>
            <span className="flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-blue-500" /> Changes / sec
            </span>
          </div>
        </div>

        <div className="h-[270px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={series} margin={{ top: 10, right: 12, left: -16, bottom: 0 }}>
              <defs>
                <linearGradient id="lightGradRisk" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#e11d48" stopOpacity={0.22} />
                  <stop offset="95%" stopColor="#e11d48" stopOpacity={0.01} />
                </linearGradient>
                <linearGradient id="lightGradSpeed" x1="0" y1="0" x2="0" y2="1">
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
                strokeOpacity={0.75}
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
                fill="url(#lightGradRisk)"
                isAnimationActive={false}
              />
              <Area
                type="monotone"
                dataKey="eventsPerSec"
                name="Changes / sec"
                stroke="#2563eb"
                strokeWidth={2}
                fillOpacity={1}
                fill="url(#lightGradSpeed)"
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Plain-English Checklist: Why is the score at this level? */}
      <div className="card-surface rounded-2xl p-5">
        <div className="mb-4 flex items-center gap-2.5">
          <div className="rounded-lg bg-slate-100 p-2 text-slate-700">
            <ListChecks className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-slate-900">
              Why This Risk Score?
            </h3>
            <p className="text-xs text-slate-500">
              6 warning signs CodeLock checks automatically
            </p>
          </div>
        </div>

        <div className="space-y-2.5">
          {checks.map((item) => (
            <div
              key={item.label}
              className={`flex items-start gap-2.5 rounded-xl border p-2.5 transition ${
                item.flagged
                  ? "border-rose-200 bg-rose-50/70"
                  : "border-slate-100 bg-slate-50/70"
              }`}
            >
              {item.flagged ? (
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
              ) : (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
              )}
              <div className="min-w-0 flex-1">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`text-xs font-semibold ${
                      item.flagged ? "text-rose-800" : "text-slate-800"
                    }`}
                  >
                    {item.label}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                      item.flagged
                        ? "bg-rose-200/70 text-rose-800"
                        : "bg-emerald-100 text-emerald-700"
                    }`}
                  >
                    {item.flagged ? "Alert" : "OK"}
                  </span>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-600">{item.detail}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
