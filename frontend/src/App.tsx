import { useCallback, useEffect, useRef, useState } from "react";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Loader2,
  LayoutDashboard,
  FileCheck2,
  BarChart3,
  ScrollText,
  Lock,
  FolderSearch,
  Shield,
  Server,
  Zap,
  Bug,
} from "lucide-react";
import type {
  AlertRecord,
  ContinuityStatus,
  EvaluationPayload,
  FilesResponse,
  FsEventRecord,
  ProtectionSettings,
  RecoveryHistoryItem,
  RecoveryReport,
  ScanFinding,
  ScoringPayload,
  StateResponse,
  SystemStatus,
  TelemetryPoint,
} from "./types";
import { KpiBar } from "./components/KpiBar";
import { DemoControlBar } from "./components/DemoControlBar";
import { LiveTelemetryChart } from "./components/LiveTelemetryChart";
import { BlastRadiusView } from "./components/BlastRadiusView";
import { AlertFeed } from "./components/AlertFeed";
import { RecoveryPanel } from "./components/RecoveryPanel";
import { EvaluationPanel } from "./components/EvaluationPanel";
import { EventLogPanel } from "./components/EventLogPanel";
import { LocalScannerPanel } from "./components/LocalScannerPanel";
import { ProtectionPanel } from "./components/ProtectionPanel";
import { ThreatDeleteModal } from "./components/ThreatDeleteModal";
import { DashboardTimelineWidget } from "./components/DashboardTimelineWidget";

type TabKey = "overview" | "scanner" | "protection" | "recovery" | "evaluation" | "events";

const EMPTY_SCORING: ScoringPayload = {
  severity_score: 0,
  classification: "Normal",
  features: {
    events_in_window: 0,
    events_per_sec: 0,
    files_touched_10s: 0,
    rename_count: 0,
    rename_ratio: 0,
    extension_changes: 0,
    suspicious_ext_count: 0,
    avg_entropy_delta: 0,
    max_entropy_delta: 0,
    ransom_notes: 0,
    delete_count: 0,
    folders_affected: 0,
  },
  factor_breakdown: {
    entropy: 0,
    suspicious_extensions: 0,
    rename_ratio: 0,
    velocity: 0,
    multi_folder_spread: 0,
    ransom_note_indicator: 0,
  },
  reasons: [],
};

const EMPTY_FILES: FilesResponse = {
  files: [],
  extra_files: [],
  folders: [],
  summary: {
    total_monitored: 0,
    hashes_matched: 0,
    integrity_pct: 100,
    trusted: 0,
    restored: 0,
    modified: 0,
    encrypted: 0,
    deleted: 0,
    compromised: 0,
    extra_artifacts: 0,
  },
};

function StatusPill({ status }: { status: SystemStatus }) {
  if (status === "CRITICAL – ATTACK DETECTED") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-600 px-3.5 py-1.5 text-xs font-bold text-white shadow-xs">
        <ShieldAlert className="h-3.5 w-3.5" />
        Attack Detected
      </span>
    );
  }
  if (status === "ELEVATED") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-100 px-3.5 py-1.5 text-xs font-bold text-amber-800">
        <AlertTriangle className="h-3.5 w-3.5" />
        Watching Closely
      </span>
    );
  }
  if (status === "RECOVERING") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-blue-100 px-3.5 py-1.5 text-xs font-bold text-blue-800">
        <Loader2 className="h-3.5 w-3.5 animate-spin" />
        Recovering Files
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-100 px-3.5 py-1.5 text-xs font-bold text-emerald-800">
      <ShieldCheck className="h-3.5 w-3.5" />
      Protected &amp; Safe
    </span>
  );
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  const [wsConnected, setWsConnected] = useState(false);
  const [systemStatus, setSystemStatus] = useState<SystemStatus>("SECURE");
  const [activeSim, setActiveSim] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const [scoring, setScoring] = useState<ScoringPayload>(EMPTY_SCORING);
  const [filesData, setFilesData] = useState<FilesResponse>(EMPTY_FILES);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [events, setEvents] = useState<FsEventRecord[]>([]);
  const [series, setSeries] = useState<TelemetryPoint[]>([]);
  const [recoveryReport, setRecoveryReport] = useState<RecoveryReport | null>(null);
  const [recoveryHistory, setRecoveryHistory] = useState<RecoveryHistoryItem[]>([]);
  const [evaluation, setEvaluation] = useState<EvaluationPayload | null>(null);
  const [protection, setProtection] = useState<ProtectionSettings | null>(null);
  const [continuity, setContinuity] = useState<ContinuityStatus | null>(null);
  const [threatModalOpen, setThreatModalOpen] = useState(false);
  const [threatFindings, setThreatFindings] = useState<ScanFinding[]>([]);
  const [deletingThreats, setDeletingThreats] = useState(false);

  const filesRefreshTimer = useRef<number | null>(null);

  const pushTelemetryPoint = useCallback((s: ScoringPayload) => {
    const label = new Date().toLocaleTimeString([], {
      hour12: false,
      minute: "2-digit",
      second: "2-digit",
    });
    const pt: TelemetryPoint = {
      time: label,
      severity: Number(s.severity_score.toFixed(1)),
      eventsPerSec: Number(Math.min(100, s.features.events_per_sec).toFixed(1)),
      entropyDelta: Number(Math.min(100, s.features.avg_entropy_delta * 10).toFixed(1)),
    };
    setSeries((prev) => [...prev.slice(-44), pt]);
  }, []);

  const fetchFiles = useCallback(async () => {
    try {
      const res = await fetch("/api/files");
      if (res.ok) setFilesData(await res.json());
    } catch {
      // ignore transient restarts
    }
  }, []);

  const scheduleFilesRefresh = useCallback(() => {
    if (filesRefreshTimer.current !== null) return;
    filesRefreshTimer.current = window.setTimeout(() => {
      filesRefreshTimer.current = null;
      void fetchFiles();
    }, 350);
  }, [fetchFiles]);

  const fetchEvaluation = useCallback(async () => {
    try {
      const res = await fetch("/api/evaluation");
      if (res.ok) setEvaluation(await res.json());
    } catch {
      // ignore
    }
  }, []);

  const fetchRecovery = useCallback(async () => {
    try {
      const res = await fetch("/api/recovery/latest");
      if (res.ok) {
        const data = await res.json();
        setRecoveryReport(data.latest);
        setRecoveryHistory(data.history ?? []);
      }
    } catch {
      // ignore
    }
  }, []);

  const hydrateAll = useCallback(async () => {
    try {
      const [stateRes, filesRes, alertsRes, eventsRes, recRes, evalRes] =
        await Promise.all([
          fetch("/api/state"),
          fetch("/api/files"),
          fetch("/api/alerts?limit=50"),
          fetch("/api/events?limit=150"),
          fetch("/api/recovery/latest"),
          fetch("/api/evaluation"),
        ]);

      if (stateRes.ok) {
        const st: StateResponse = await stateRes.json();
        setSystemStatus(st.system_status);
        setActiveSim(st.active_simulation);
        setScoring(st.scoring);
        if (st.protection) setProtection(st.protection);
        if (st.continuity) setContinuity(st.continuity);
        pushTelemetryPoint(st.scoring);
      }
      if (filesRes.ok) setFilesData(await filesRes.json());
      if (alertsRes.ok) setAlerts((await alertsRes.json()).alerts ?? []);
      if (eventsRes.ok) setEvents((await eventsRes.json()).events ?? []);
      if (recRes.ok) {
        const r = await recRes.json();
        setRecoveryReport(r.latest);
        setRecoveryHistory(r.history ?? []);
      }
      if (evalRes.ok) setEvaluation(await evalRes.json());
    } catch {
      setStatusMessage("Connecting to the CodeLock backend server...");
    }
  }, [pushTelemetryPoint]);

  useEffect(() => {
    void hydrateAll();
  }, [hydrateAll]);

  // Fallback polling when WebSocket is unavailable (e.g., serverless cloud deploy)
  useEffect(() => {
    if (wsConnected) return;
    const poll = window.setInterval(() => {
      void fetch("/api/state")
        .then((r) => (r.ok ? r.json() : null))
        .then((st: StateResponse | null) => {
          if (!st) return;
          setSystemStatus(st.system_status);
          setActiveSim(st.active_simulation);
          setScoring(st.scoring);
          if (st.protection) setProtection(st.protection);
          if (st.continuity) setContinuity(st.continuity);
          pushTelemetryPoint(st.scoring);
        })
        .catch(() => {});
      void fetchFiles();
    }, 3000);
    return () => window.clearInterval(poll);
  }, [wsConnected, fetchFiles, pushTelemetryPoint]);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let unmounted = false;

    const connect = () => {
      if (unmounted) return;
      const protocol = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${protocol}://${window.location.host}/ws/monitor`);

      ws.onopen = () => {
        if (!unmounted) setWsConnected(true);
      };

      ws.onclose = () => {
        if (unmounted) return;
        setWsConnected(false);
        reconnectTimer = window.setTimeout(connect, 1800);
      };

      ws.onerror = () => ws?.close();

      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(msg.data);
          if (data.type === "connected" || data.type === "telemetry") {
            if (data.system_status) setSystemStatus(data.system_status);
            if (typeof data.active_simulation !== "undefined") {
              setActiveSim(data.active_simulation);
            }
            if (data.scoring) {
              setScoring(data.scoring);
              pushTelemetryPoint(data.scoring);
            }
            if (data.continuity) setContinuity(data.continuity);
          } else if (data.type === "event") {
            if (data.system_status) setSystemStatus(data.system_status);
            if (data.scoring) {
              setScoring(data.scoring);
              pushTelemetryPoint(data.scoring);
            }
            if (data.event) setEvents((prev) => [data.event, ...prev].slice(0, 200));
            if (data.alert) setAlerts((prev) => [data.alert, ...prev].slice(0, 60));
            scheduleFilesRefresh();
          } else if (data.type === "containment") {
            if (data.alert) setAlerts((prev) => [data.alert, ...prev].slice(0, 60));
            if (data.continuity) setContinuity(data.continuity);
            if (data.containment) {
              setProtection((prev) =>
                prev ? { ...prev, last_containment: data.containment, containment_active: true } : prev
              );
            }
            setStatusMessage(data.message);
            void fetchFiles();
          } else if (data.type === "protection_updated" && data.protection) {
            setProtection(data.protection);
          } else if (data.type === "simulation_status") {
            setStatusMessage(data.message);
            if (data.state === "running") {
              setActiveSim(data.mode);
            } else {
              setActiveSim(null);
              void fetchFiles();
              void fetchEvaluation();
            }
          } else if (data.type === "recovery_status") {
            setSystemStatus("RECOVERING");
            setStatusMessage(data.message);
          } else if (data.type === "recovery_complete") {
            setSystemStatus("SECURE");
            setActiveSim(null);
            if (data.alert) setAlerts((prev) => [data.alert, ...prev].slice(0, 60));
            setStatusMessage(
              `Recovery done! ${data.summary.hashes_matched} of ${data.summary.total_baseline_files} files matched their backup (${data.summary.success_rate}%) in ${(data.summary.recovery_time_ms / 1000).toFixed(2)}s.`
            );
            void fetchFiles();
            void fetchRecovery();
            void fetchEvaluation();
          } else if (data.type === "reset") {
            setSystemStatus("SECURE");
            setActiveSim(null);
            setAlerts([]);
            setEvents([]);
            setScoring(EMPTY_SCORING);
            setStatusMessage("Demo reset. All files are back to their clean starting state.");
            void fetchFiles();
          }
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();
    return () => {
      unmounted = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (filesRefreshTimer.current) window.clearTimeout(filesRefreshTimer.current);
      ws?.close();
    };
  }, [fetchEvaluation, fetchFiles, fetchRecovery, pushTelemetryPoint, scheduleFilesRefresh]);

  const handleSeedDemoThreats = async () => {
    setBusyAction("seed_threats");
    try {
      const res = await fetch("/api/sandbox/seed-threats", { method: "POST" });
      if (res.ok) {
        const data = await res.json();
        setThreatFindings(data.report?.findings ?? []);
        setThreatModalOpen((data.report?.findings?.length ?? 0) > 0);
        setStatusMessage(`Added ${data.created.length} demo threat file(s) in ./sandbox/ — choose files to delete in the popup.`);
        void fetchFiles();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmDeleteThreats = async (paths: string[]) => {
    setDeletingThreats(true);
    try {
      const res = await fetch("/api/sandbox/threats/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ paths }),
      });
      if (res.ok) {
        const data = await res.json();
        setThreatFindings(data.report?.findings ?? []);
        if ((data.report?.findings?.length ?? 0) === 0) {
          setThreatModalOpen(false);
        }
        setStatusMessage(`Deleted ${data.deleted.length} threat file(s) safely from ./sandbox/.`);
        void fetchFiles();
      }
    } finally {
      setDeletingThreats(false);
    }
  };

  const handleToggleAutoContain = async () => {
    const next = !(protection?.auto_contain ?? true);
    const res = await fetch("/api/protection/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ auto_contain: next }),
    });
    if (res.ok) setProtection(await res.json());
  };

  const handleLegitBulk = async () => {
    setBusyAction("legit");
    try {
      await fetch("/api/simulate/legit-bulk", { method: "POST" });
      setStatusMessage("Step 1 running: Making normal document edits and backup copies...");
    } finally {
      setBusyAction(null);
    }
  };

  const handleRansomware = async () => {
    setBusyAction("ransomware");
    try {
      await fetch("/api/simulate/ransomware", { method: "POST" });
      setStatusMessage("Step 2 running: Simulating ransomware locking demo files inside ./sandbox/...");
    } finally {
      setBusyAction(null);
    }
  };

  const handleRecover = async () => {
    setBusyAction("recover");
    try {
      const res = await fetch("/api/recover", { method: "POST" });
      if (res.ok) {
        const report: RecoveryReport = await res.json();
        setRecoveryReport(report);
        setSystemStatus("SECURE");
        setScoring(EMPTY_SCORING);
        void fetchFiles();
        void fetchRecovery();
        void fetchEvaluation();
        setActiveTab("recovery");
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleReset = async () => {
    setBusyAction("reset");
    try {
      const res = await fetch("/api/simulate/reset", { method: "POST" });
      if (res.ok) {
        setAlerts([]);
        setEvents([]);
        setScoring(EMPTY_SCORING);
        setSystemStatus("SECURE");
        setStatusMessage("Demo reset. All files are back to their clean starting state.");
        await fetchFiles();
      }
    } finally {
      setBusyAction(null);
    }
  };

  const tabs: { key: TabKey; label: string; icon: typeof LayoutDashboard; badge?: number }[] = [
    { key: "overview", label: "Dashboard", icon: LayoutDashboard },
    { key: "scanner", label: "Scan My PC", icon: FolderSearch },
    { key: "protection", label: "Protect & Uptime", icon: Shield },
    { key: "recovery", label: "Recovery Report", icon: FileCheck2, badge: recoveryReport?.files_restored },
    { key: "evaluation", label: "Accuracy Proof", icon: BarChart3 },
    { key: "events", label: "Activity Timeline", icon: ScrollText, badge: events.length },
  ];

  return (
    <div className="min-h-screen px-4 py-6 sm:px-6 lg:px-8">
      <div className="mx-auto max-w-[1380px] space-y-5">
        {/* Clean Top Header */}
        <header className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-slate-900 text-white shadow-sm">
              <Lock className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-extrabold tracking-tight text-slate-900">
                  CodeLock
                </h1>
                <span className="rounded-md bg-blue-100 px-2 py-0.5 text-[11px] font-bold text-blue-700">
                  PS 07 · v2
                </span>
              </div>
              <p className="text-xs text-slate-500">
                Local file scanner · Early attack stop · Critical protection · Zero-downtime recovery
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                wsConnected
                  ? "border-emerald-200 bg-white text-emerald-700"
                  : "border-amber-200 bg-amber-50 text-amber-700"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  wsConnected ? "animate-pulse bg-emerald-500" : "bg-amber-500"
                }`}
              />
              {wsConnected ? "Live Monitoring On" : "Reconnecting..."}
            </span>
            <StatusPill status={systemStatus} />
          </div>
        </header>

        {/* Simple Navigation Tabs */}
        <nav className="card-surface inline-flex flex-wrap items-center gap-1 rounded-2xl p-1.5">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.key;
            return (
              <button
                key={tab.key}
                onClick={() => setActiveTab(tab.key)}
                className={`inline-flex cursor-pointer items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition sm:text-sm ${
                  active
                    ? "bg-slate-900 text-white shadow-xs"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon className="h-4 w-4" />
                {tab.label}
                {typeof tab.badge === "number" && tab.badge > 0 && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[11px] font-bold ${
                      active ? "bg-white/20 text-white" : "bg-slate-200 text-slate-700"
                    }`}
                  >
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Main Content */}
        {activeTab === "overview" && (
          <div className="space-y-5">
            <DemoControlBar
              status={systemStatus}
              activeSimulation={activeSim}
              busyAction={busyAction}
              damagedCount={filesData.summary.compromised}
              monitoredCount={filesData.summary.total_monitored}
              onLegitBulk={() => void handleLegitBulk()}
              onRansomware={() => void handleRansomware()}
              onRecover={() => void handleRecover()}
              onReset={() => void handleReset()}
              statusMessage={statusMessage}
            />

            {/* Compact Resilience Quick Strip */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <button
                onClick={() => void handleToggleAutoContain()}
                className={`card-surface flex cursor-pointer items-center justify-between rounded-2xl px-4 py-3 text-left transition ${
                  protection?.auto_contain !== false ? "border-blue-200 bg-blue-50/50" : ""
                }`}
              >
                <div className="flex items-center gap-3">
                  <div className={`rounded-xl p-2 ${protection?.auto_contain !== false ? "bg-blue-100 text-blue-700" : "bg-slate-100 text-slate-500"}`}>
                    <Zap className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="text-xs font-bold text-slate-900">
                      Auto-Stop Attacks: {protection?.auto_contain !== false ? "ON" : "OFF"}
                    </p>
                    <p className="text-[11px] text-slate-500">
                      {protection?.last_containment
                        ? `Last attack saved ${protection.last_containment.files_saved}/${protection.last_containment.total_files} files`
                        : "Click to toggle early damage control"}
                    </p>
                  </div>
                </div>
                <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${protection?.auto_contain !== false ? "bg-blue-600 text-white" : "bg-slate-200 text-slate-700"}`}>
                  {protection?.auto_contain !== false ? "Active" : "Paused"}
                </span>
              </button>

              <button
                onClick={() => setActiveTab("protection")}
                className="card-surface flex cursor-pointer items-center justify-between rounded-2xl px-4 py-3 text-left transition hover:border-emerald-300"
              >
                <div className="flex items-center gap-3">
                  <div className="rounded-xl bg-emerald-50 p-2 text-emerald-700">
                    <Server className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="text-xs font-bold text-slate-900">
                      Services Uptime: {continuity?.online_services ?? 4}/{continuity?.total_services ?? 4} Online
                    </p>
                    <p className="text-[11px] text-slate-500">
                      {continuity?.overall_state ?? "All Services Online"} · {continuity?.downtime_ms ?? 0}ms downtime
                    </p>
                  </div>
                </div>
                <span className="rounded-full bg-emerald-100 px-2.5 py-0.5 text-[11px] font-bold text-emerald-800">
                  100%
                </span>
              </button>

              <button
                onClick={() => setActiveTab("scanner")}
                className="card-surface flex cursor-pointer items-center justify-between rounded-2xl border-blue-200 bg-blue-50/35 px-4 py-3 text-left transition hover:border-blue-400 hover:bg-blue-50"
              >
                <div className="flex items-center gap-3">
                  <div className="rounded-xl bg-blue-100 p-2 text-blue-700">
                    <FolderSearch className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="text-xs font-bold text-slate-900">
                      Scan Local Files
                    </p>
                    <p className="text-[11px] text-slate-600">
                      Pick files or folders to detect threats
                    </p>
                  </div>
                </div>
                <span className="rounded-full bg-blue-600 px-2.5 py-0.5 text-[11px] font-bold text-white">
                  Scan
                </span>
              </button>

              <button
                onClick={() => void handleSeedDemoThreats()}
                disabled={busyAction === "seed_threats"}
                className="card-surface flex cursor-pointer items-center justify-between rounded-2xl border-rose-200 bg-rose-50/50 px-4 py-3 text-left transition hover:border-rose-400 hover:bg-rose-50 disabled:opacity-50"
              >
                <div className="flex items-center gap-3">
                  <div className="rounded-xl bg-rose-100 p-2 text-rose-700">
                    {busyAction === "seed_threats" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Bug className="h-4 w-4" />}
                  </div>
                  <div>
                    <p className="text-xs font-bold text-slate-900">
                      Test Threat Delete Popup
                    </p>
                    <p className="text-[11px] text-slate-600">
                      Adds 4 demo threats in sandbox &amp; opens delete popup
                    </p>
                  </div>
                </div>
                <span className="rounded-full bg-rose-600 px-2.5 py-0.5 text-[11px] font-bold text-white">
                  Try
                </span>
              </button>
            </div>

            <KpiBar
              status={systemStatus}
              scoring={scoring}
              summary={filesData.summary}
            />

            <LiveTelemetryChart series={series} scoring={scoring} />

            <DashboardTimelineWidget
              refreshTrigger={events.length + alerts.length}
              onOpenFullTimeline={() => setActiveTab("events")}
            />

            <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
              <div className="xl:col-span-2">
                <BlastRadiusView
                  files={filesData.files}
                  extraFiles={filesData.extra_files}
                  folders={filesData.folders}
                />
              </div>
              <div>
                <AlertFeed alerts={alerts} />
              </div>
            </div>
          </div>
        )}

        {activeTab === "scanner" && <LocalScannerPanel />}

        {activeTab === "protection" && (
          <ProtectionPanel
            liveContinuity={continuity}
            onAfterRestore={() => void fetchFiles()}
          />
        )}

        {activeTab === "recovery" && (
          <RecoveryPanel
            report={recoveryReport}
            history={recoveryHistory}
            onTriggerRecover={() => void handleRecover()}
            busy={busyAction === "recover"}
          />
        )}

        {activeTab === "evaluation" && (
          <EvaluationPanel evaluation={evaluation} />
        )}

        {activeTab === "events" && <EventLogPanel events={events} />}

        {/* Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-2 pb-4 pt-2 text-xs text-slate-500">
          <span>
            Safe Mode: Simulations only run in <code className="font-mono text-slate-700">./sandbox/</code>. Local PC scans are strictly read-only.
          </span>
          <span>Domain 04: Cyber in Disruption Defense · PS 07</span>
        </footer>
      </div>

      <ThreatDeleteModal
        open={threatModalOpen}
        findings={threatFindings}
        busy={deletingThreats}
        onClose={() => setThreatModalOpen(false)}
        onConfirmDelete={(paths) => void handleConfirmDeleteThreats(paths)}
      />
    </div>
  );
}
