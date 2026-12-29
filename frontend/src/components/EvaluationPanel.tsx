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
import { CheckCircle2, ShieldAlert, BarChart3, Award } from "lucide-react";
import type { EvaluationPayload } from "../types";

interface EvaluationPanelProps {
  evaluation: EvaluationPayload | null;
}

export function EvaluationPanel({ evaluation }: EvaluationPanelProps) {
  if (!evaluation) {
    return (
      <div className="card-surface rounded-2xl p-12 text-center text-sm text-slate-500">
        Loading test results...
      </div>
    );
  }

  const { metrics, confusion_matrix: cm, comparison, runs } = evaluation;
  const totalAttacks = cm.true_positives + cm.false_negatives;
  const totalNormal = cm.true_negatives + cm.false_positives;

  return (
    <div className="space-y-5">
      {/* Simple Plain-English Explainer Banner */}
      <div className="card-surface rounded-2xl p-6">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div>
            <h3 className="text-lg font-bold text-slate-900">
              Does CodeLock Catch Real Attacks Without False Alarms?
            </h3>
            <p className="mt-1 text-sm text-slate-600">
              Every time you run Step 1 (Normal Work) or Step 2 (Ransomware Simulation), results are saved here automatically.
            </p>
          </div>
          <span className="self-start rounded-full bg-blue-50 px-3 py-1 text-xs font-semibold text-blue-700 md:self-center">
            {metrics.live_runs} live demo runs + {metrics.calibration_runs} baseline tests
          </span>
        </div>

        {/* 4 Clear Outcomes */}
        <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 p-4">
            <p className="text-xs font-semibold text-emerald-800">Overall Accuracy</p>
            <p className="mt-1 text-3xl font-bold tabular-nums text-emerald-700">
              {metrics.accuracy.toFixed(0)}%
            </p>
            <p className="mt-1 text-xs text-slate-600">Correct decisions overall</p>
          </div>

          <div className="rounded-xl border border-rose-200 bg-rose-50/60 p-4">
            <p className="text-xs font-semibold text-rose-800">Attacks Caught</p>
            <p className="mt-1 text-3xl font-bold tabular-nums text-rose-700">
              {cm.true_positives}/{totalAttacks}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              Recall: {metrics.recall.toFixed(0)}% detected
            </p>
          </div>

          <div className="rounded-xl border border-blue-200 bg-blue-50/60 p-4">
            <p className="text-xs font-semibold text-blue-800">False Alarms</p>
            <p className="mt-1 text-3xl font-bold tabular-nums text-blue-700">
              {cm.false_positives}/{totalNormal}
            </p>
            <p className="mt-1 text-xs text-slate-600">
              False-positive rate: {metrics.false_positive_rate.toFixed(1)}%
            </p>
          </div>

          <div className="rounded-xl border border-emerald-200 bg-white p-4">
            <p className="text-xs font-semibold text-slate-700">Backup Recovery Rate</p>
            <p className="mt-1 text-3xl font-bold tabular-nums text-emerald-600">
              {metrics.recovery_success_rate.toFixed(0)}%
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Verified with SHA-256 hashes
            </p>
          </div>
        </div>
      </div>

      {/* Bar Chart + Simple Result Card */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="card-surface rounded-2xl p-5 xl:col-span-2">
          <div className="mb-4 flex items-center gap-2.5">
            <div className="rounded-lg bg-blue-50 p-2 text-blue-600">
              <BarChart3 className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                Why Ransomware Looks Completely Different From Normal Work
              </h3>
              <p className="text-xs text-slate-500">
                Average measurements across all recorded test runs
              </p>
            </div>
          </div>

          <div className="h-[270px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparison} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                <XAxis dataKey="metric" tick={{ fill: "#475569", fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: "#64748b", fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#ffffff",
                    border: "1px solid #cbd5e1",
                    borderRadius: "12px",
                    fontSize: "12px",
                  }}
                />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Bar dataKey="ransomware" name="Ransomware Attack" fill="#e11d48" radius={[6, 6, 0, 0]} />
                <Bar dataKey="legit_bulk" name="Normal Bulk Edit" fill="#2563eb" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Simple Breakdown Card */}
        <div className="card-surface rounded-2xl p-5">
          <div className="mb-4 flex items-center gap-2.5">
            <div className="rounded-lg bg-emerald-50 p-2 text-emerald-600">
              <Award className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900">
                Test Scorecard
              </h3>
              <p className="text-xs text-slate-500">Precision {metrics.precision.toFixed(0)}% · F1 {metrics.f1_score.toFixed(0)}%</p>
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex items-center justify-between rounded-xl bg-emerald-50 px-4 py-3">
              <div>
                <p className="text-xs font-bold text-emerald-900">Attacks Correctly Caught</p>
                <p className="text-[11px] text-emerald-700">True Positives</p>
              </div>
              <span className="text-2xl font-bold text-emerald-700">{cm.true_positives}</span>
            </div>
            <div className="flex items-center justify-between rounded-xl bg-blue-50 px-4 py-3">
              <div>
                <p className="text-xs font-bold text-blue-900">Normal Work Allowed</p>
                <p className="text-[11px] text-blue-700">True Negatives</p>
              </div>
              <span className="text-2xl font-bold text-blue-700">{cm.true_negatives}</span>
            </div>
            <div className="flex items-center justify-between rounded-xl bg-slate-50 px-4 py-3">
              <div>
                <p className="text-xs font-bold text-slate-800">False Alarms</p>
                <p className="text-[11px] text-slate-500">Normal work flagged wrongly</p>
              </div>
              <span className="text-2xl font-bold text-slate-700">{cm.false_positives}</span>
            </div>
            <div className="flex items-center justify-between rounded-xl bg-slate-50 px-4 py-3">
              <div>
                <p className="text-xs font-bold text-slate-800">Missed Attacks</p>
                <p className="text-[11px] text-slate-500">Attacks not detected</p>
              </div>
              <span className="text-2xl font-bold text-slate-700">{cm.false_negatives}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Run History Table */}
      <div className="card-surface rounded-2xl p-5">
        <h3 className="mb-3 text-base font-semibold text-slate-900">
          All Recorded Test Runs
        </h3>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                <th className="py-3 pr-3">Test Scenario</th>
                <th className="py-3 pr-3">Type</th>
                <th className="py-3 pr-3">Actual</th>
                <th className="py-3 pr-3">CodeLock Verdict</th>
                <th className="py-3 pr-3 text-right">Peak Risk</th>
                <th className="py-3 pr-3 text-right">Speed (files/s)</th>
                <th className="py-3 text-right">Recovery</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {runs.map((run) => {
                const isRansom = run.run_type === "ransomware";
                const right = run.is_true_positive === 1 || run.is_true_negative === 1;
                return (
                  <tr key={run.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3 font-medium text-slate-800">
                      <span className="inline-flex items-center gap-2">
                        {isRansom ? (
                          <ShieldAlert className="h-4 w-4 text-rose-500" />
                        ) : (
                          <CheckCircle2 className="h-4 w-4 text-blue-500" />
                        )}
                        {run.label}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                          run.source === "live_run"
                            ? "bg-emerald-100 text-emerald-700"
                            : "bg-slate-100 text-slate-600"
                        }`}
                      >
                        {run.source === "live_run" ? "LIVE DEMO" : "BASELINE"}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600">
                      {run.ground_truth === "Ransomware-Like" ? "Attack" : "Normal Work"}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                          right
                            ? "bg-emerald-100 text-emerald-700"
                            : "bg-rose-100 text-rose-700"
                        }`}
                      >
                        {run.predicted_class === "Ransomware-Like"
                          ? "Attack Caught"
                          : run.predicted_class === "Suspicious"
                            ? "Suspicious"
                            : "Safe / Normal"}
                      </span>
                    </td>
                    <td
                      className={`py-2.5 pr-3 text-right font-mono font-semibold tabular-nums ${
                        run.peak_severity >= 65 ? "text-rose-600" : "text-emerald-600"
                      }`}
                    >
                      {run.peak_severity.toFixed(0)}/100
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-slate-600">
                      {run.events_per_sec.toFixed(1)}
                    </td>
                    <td className="py-2.5 text-right font-mono font-semibold text-emerald-700">
                      {run.recovery_success_rate !== null
                        ? `${run.recovery_success_rate.toFixed(0)}%`
                        : "Pending"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
