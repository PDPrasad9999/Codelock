export type SystemStatus =
  | "SECURE"
  | "ELEVATED"
  | "CRITICAL – ATTACK DETECTED"
  | "RECOVERING";

export type Classification = "Normal" | "Suspicious" | "Ransomware-Like";

export type FileStatus =
  | "Trusted"
  | "Modified"
  | "Encrypted/Locked"
  | "Deleted"
  | "Restored"
  | "Created";

export interface DetectionFeatures {
  events_in_window: number;
  events_per_sec: number;
  files_touched_10s: number;
  rename_count: number;
  rename_ratio: number;
  extension_changes: number;
  suspicious_ext_count: number;
  avg_entropy_delta: number;
  max_entropy_delta: number;
  ransom_notes: number;
  delete_count: number;
  folders_affected: number;
}

export interface FactorBreakdown {
  entropy: number;
  suspicious_extensions: number;
  rename_ratio: number;
  velocity: number;
  multi_folder_spread: number;
  ransom_note_indicator: number;
}

export interface ScoringPayload {
  severity_score: number;
  classification: Classification;
  features: DetectionFeatures;
  factor_breakdown: FactorBreakdown;
  reasons: string[];
}

export interface SummaryStats {
  total_monitored: number;
  hashes_matched: number;
  integrity_pct: number;
  trusted: number;
  restored: number;
  modified: number;
  encrypted: number;
  deleted: number;
  compromised: number;
  extra_artifacts: number;
}

export interface FolderStats {
  name: string;
  total: number;
  trusted: number;
  modified: number;
  encrypted: number;
  deleted: number;
  restored: number;
}

export interface FileEntry {
  rel_path: string;
  active_path?: string;
  folder: string;
  filename: string;
  extension: string;
  status: FileStatus;
  baseline_sha256: string | null;
  current_sha256: string | null;
  baseline_entropy: number | null;
  current_entropy: number | null;
  entropy_delta: number | null;
  size_bytes: number;
  is_artifact: boolean;
}

export interface FilesResponse {
  files: FileEntry[];
  extra_files: FileEntry[];
  folders: FolderStats[];
  summary: SummaryStats;
}

export interface FsEventRecord {
  id: number;
  timestamp: string;
  event_type: string;
  rel_path: string;
  dest_rel_path: string | null;
  folder: string;
  extension_before: string | null;
  extension_after: string | null;
  entropy: number | null;
  entropy_delta: number | null;
  severity_score: number;
  classification: Classification;
  details: string | null;
}

export interface AlertRecord {
  id: number;
  timestamp: string;
  severity_score: number;
  classification: Classification;
  title: string;
  reason: string;
  features: Record<string, unknown>;
  affected_folder: string | null;
}

export interface RecoveryFileRow {
  rel_path: string;
  folder: string;
  filename: string;
  before_status: "UNMODIFIED" | "ENCRYPTED" | "MISSING" | "MODIFIED";
  before_sha256: string | null;
  baseline_sha256: string;
  current_sha256: string | null;
  action: "VERIFIED" | "RESTORED";
  match_status: "MATCHED" | "MISMATCH";
}

export interface RecoveryReport {
  timestamp: string;
  total_baseline_files: number;
  files_restored: number;
  artifacts_removed: number;
  hashes_matched: number;
  hashes_mismatched: number;
  recovery_time_ms: number;
  success_rate: number;
  files: RecoveryFileRow[];
}

export interface RecoveryHistoryItem {
  id: number;
  timestamp: string;
  total_baseline_files: number;
  files_restored: number;
  artifacts_removed: number;
  hashes_matched: number;
  hashes_mismatched: number;
  recovery_time_ms: number;
  success_rate: number;
}

export interface SimulationRun {
  id: number;
  timestamp: string;
  run_type: "ransomware" | "legit_bulk";
  label: string;
  source: "live_run" | "baseline_eval";
  ground_truth: string;
  predicted_class: string;
  peak_severity: number;
  max_entropy_delta: number;
  events_per_sec: number;
  rename_ratio: number;
  ext_changes: number;
  files_touched: number;
  duration_ms: number;
  recovery_success_rate: number | null;
  is_true_positive: number;
  is_false_positive: number;
  is_true_negative: number;
  is_false_negative: number;
}

export interface EvaluationPayload {
  metrics: {
    total_runs: number;
    live_runs: number;
    calibration_runs: number;
    accuracy: number;
    precision: number;
    recall: number;
    false_positive_rate: number;
    f1_score: number;
    recovery_success_rate: number;
    avg_recovery_time_ms: number;
  };
  confusion_matrix: {
    true_positives: number;
    false_positives: number;
    true_negatives: number;
    false_negatives: number;
  };
  comparison: {
    metric: string;
    ransomware: number;
    legit_bulk: number;
    unit: string;
  }[];
  runs: SimulationRun[];
}

export interface TelemetryPoint {
  time: string;
  severity: number;
  eventsPerSec: number;
  entropyDelta: number;
}

export interface StateResponse {
  timestamp: string;
  system_status: SystemStatus;
  active_simulation: string | null;
  scoring: ScoringPayload;
  summary: SummaryStats;
  folders: FolderStats[];
  snapshot: {
    id: number;
    snapshot_name: string;
    file_count: number;
    total_bytes: number;
    root_hash: string;
    created_at: string;
  } | null;
  latest_recovery_summary: Omit<RecoveryReport, "files"> | null;
  sandbox_path: string;
  baseline_path: string;
  protection?: ProtectionSettings;
  continuity?: ContinuityStatus;
}

export interface ScanPreset {
  label: string;
  path: string;
}

export interface ScanFinding {
  rel_path: string;
  full_path: string;
  filename: string;
  extension: string;
  size_bytes: number;
  entropy: number | null;
  risk: "high" | "medium" | "low";
  score: number;
  reasons: string[];
  categories: string[];
  sha256: string | null;
  in_sandbox?: boolean;
}

export interface ScanReport {
  scan_id: string;
  timestamp: string;
  target_path: string;
  read_only: boolean;
  verdict: "Safe" | "Needs Attention" | "Threats Found";
  overall_score: number;
  summary_text: string;
  files_scanned: number;
  total_bytes: number;
  skipped_unreadable: number;
  truncated: boolean;
  risk_counts: { high: number; medium: number; low: number; safe: number };
  category_counts: Record<string, number>;
  findings: ScanFinding[];
}

export interface ScanHistoryItem {
  scan_id: string;
  timestamp: string;
  target_path: string;
  verdict: string;
  overall_score: number;
  files_scanned: number;
  high_risk_count: number;
  medium_risk_count: number;
}

export interface ProtectedVault {
  vault_id: string;
  label: string;
  source_path: string;
  vault_path: string;
  file_count: number;
  total_bytes: number;
  root_hash: string;
  created_at: string;
}

export interface VaultVerifyResult {
  vault_id: string;
  label: string;
  source_path: string;
  total_files: number;
  matched: number;
  modified: number;
  missing: number;
  integrity_pct: number;
  checked_at: string;
}

export interface ContainmentEvent {
  id?: number;
  timestamp: string;
  trigger_reason: string;
  affected_folder: string | null;
  files_damaged: number;
  files_saved: number;
  total_files: number;
  damage_prevented_pct: number;
  auto_recovered: boolean | number;
}

export interface ProtectionSettings {
  auto_contain: boolean;
  auto_recover: boolean;
  critical_folders: string[];
  available_folders: string[];
  containment_active: boolean;
  containment_reason: string | null;
  last_containment: ContainmentEvent | null;
  history?: ContainmentEvent[];
}

export interface ServiceItem {
  id: string;
  name: string;
  description: string;
  status: string;
  active_node: string;
  standby_node: string;
  latency_ms: number;
  mode: "normal" | "failover" | "shielded" | "alert";
}

export interface ContinuityStatus {
  overall_state: string;
  continuity_pct: number;
  online_services: number;
  total_services: number;
  failover_active_count: number;
  uptime_seconds: number;
  requests_served: number;
  downtime_ms: number;
  containment_active: boolean;
  containment_reason: string | null;
  services: ServiceItem[];
}

export interface RestorePoint {
  snapshot_id: string;
  label: string;
  file_count: number;
  total_bytes: number;
  root_hash: string;
  created_at: string;
}
