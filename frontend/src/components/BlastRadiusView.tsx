import { useState } from "react";
import {
  Folder,
  CheckCircle2,
  Lock,
  Trash2,
  Pencil,
  RotateCcw,
  FileWarning,
  X,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import type { FileEntry, FileStatus, FolderStats } from "../types";

interface BlastRadiusViewProps {
  files: FileEntry[];
  extraFiles: FileEntry[];
  folders: FolderStats[];
}

const STATUS_META: Record<
  FileStatus,
  { chip: string; badge: string; label: string; help: string }
> = {
  Trusted: {
    chip: "border-emerald-200 bg-emerald-50 text-emerald-800 hover:bg-emerald-100",
    badge: "bg-emerald-100 text-emerald-700",
    label: "Safe",
    help: "This file matches your trusted backup exactly.",
  },
  Restored: {
    chip: "border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100",
    badge: "bg-blue-100 text-blue-700",
    label: "Recovered",
    help: "This file was restored from backup and verified with SHA-256.",
  },
  Modified: {
    chip: "border-amber-200 bg-amber-50 text-amber-900 hover:bg-amber-100",
    badge: "bg-amber-100 text-amber-800",
    label: "Edited",
    help: "This file changed from the backup (normal text edit, not encrypted).",
  },
  "Encrypted/Locked": {
    chip: "border-rose-300 bg-rose-100 text-rose-900 hover:bg-rose-200/80",
    badge: "bg-rose-100 text-rose-700",
    label: "Locked",
    help: "Warning: this file was scrambled and locked with a suspicious extension.",
  },
  Deleted: {
    chip: "border-rose-300 border-dashed bg-rose-50/80 text-rose-800 hover:bg-rose-100",
    badge: "bg-rose-100 text-rose-700",
    label: "Deleted",
    help: "This file is missing from the folder and needs recovery from backup.",
  },
  Created: {
    chip: "border-sky-200 bg-sky-50 text-sky-800 hover:bg-sky-100",
    badge: "bg-sky-100 text-sky-700",
    label: "New Copy",
    help: "A newly created archive/copy file inside the demo folder.",
  },
};

function StatusIcon({ status }: { status: FileStatus }) {
  switch (status) {
    case "Trusted":
      return <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />;
    case "Restored":
      return <RotateCcw className="h-3.5 w-3.5 shrink-0 text-blue-600" />;
    case "Modified":
      return <Pencil className="h-3.5 w-3.5 shrink-0 text-amber-600" />;
    case "Encrypted/Locked":
      return <Lock className="h-3.5 w-3.5 shrink-0 text-rose-600" />;
    case "Deleted":
      return <Trash2 className="h-3.5 w-3.5 shrink-0 text-rose-600" />;
    default:
      return <FileWarning className="h-3.5 w-3.5 shrink-0 text-sky-600" />;
  }
}

export function BlastRadiusView({ files, extraFiles, folders }: BlastRadiusViewProps) {
  const [selected, setSelected] = useState<FileEntry | null>(null);
  const [expandedFolder, setExpandedFolder] = useState<string | null>(null);
  const [showAllFiles, setShowAllFiles] = useState(true);

  const grouped = new Map<string, FileEntry[]>();
  for (const f of files) {
    if (!grouped.has(f.folder)) grouped.set(f.folder, []);
    grouped.get(f.folder)!.push(f);
  }

  const artifacts = extraFiles.filter((e) => e.is_artifact);
  const benignCreated = extraFiles.filter((e) => !e.is_artifact);

  return (
    <div className="card-surface rounded-2xl p-5">
      <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h3 className="text-base font-semibold text-slate-900">
            Folder Health Overview
          </h3>
          <p className="text-xs text-slate-500">
            See which folders were affected. Click any file to check if it matches its safe backup.
          </p>
        </div>

        <button
          onClick={() => setShowAllFiles((v) => !v)}
          className="inline-flex cursor-pointer items-center gap-1.5 self-start rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 sm:self-auto"
        >
          {showAllFiles ? (
            <>
              <ChevronUp className="h-3.5 w-3.5" /> Hide File Tiles
            </>
          ) : (
            <>
              <ChevronDown className="h-3.5 w-3.5" /> Show All Files
            </>
          )}
        </button>
      </div>

      {/* Simple Color Legend */}
      <div className="mb-4 flex flex-wrap gap-2 text-xs">
        {(["Trusted", "Restored", "Modified", "Encrypted/Locked", "Deleted"] as FileStatus[]).map(
          (st) => (
            <span
              key={st}
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 font-medium ${STATUS_META[st].badge}`}
            >
              <StatusIcon status={st} />
              {STATUS_META[st].label}
            </span>
          )
        )}
      </div>

      {/* 4 Clean Folder Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {folders.map((folder) => {
          const items = grouped.get(folder.name) ?? [];
          const damaged = folder.encrypted + folder.deleted + folder.modified;
          const pctSafe = folder.total
            ? Math.round(((folder.trusted + folder.restored) / folder.total) * 100)
            : 100;
          const isOpen = showAllFiles || expandedFolder === folder.name;

          return (
            <div
              key={folder.name}
              className={`rounded-2xl border p-4 transition ${
                folder.encrypted > 0 || folder.deleted > 0
                  ? "border-rose-200 bg-rose-50/40"
                  : folder.modified > 0
                    ? "border-amber-200 bg-amber-50/35"
                    : "border-slate-200 bg-slate-50/50"
              }`}
            >
              <button
                onClick={() =>
                  setExpandedFolder((prev) => (prev === folder.name ? null : folder.name))
                }
                className="flex w-full cursor-pointer items-center justify-between text-left"
              >
                <div className="flex items-center gap-2.5">
                  <div
                    className={`rounded-lg p-2 ${
                      folder.encrypted > 0 || folder.deleted > 0
                        ? "bg-rose-100 text-rose-600"
                        : folder.modified > 0
                          ? "bg-amber-100 text-amber-700"
                          : "bg-white text-blue-600 shadow-xs"
                    }`}
                  >
                    <Folder className="h-4 w-4" />
                  </div>
                  <div>
                    <p className="text-sm font-bold capitalize text-slate-900">
                      {folder.name} Folder
                    </p>
                    <p className="text-xs text-slate-500">
                      {folder.trusted + folder.restored} safe
                      {damaged > 0 ? ` · ${damaged} affected` : " · All intact"}
                    </p>
                  </div>
                </div>
                <span
                  className={`rounded-full px-2.5 py-1 text-xs font-bold ${
                    pctSafe === 100
                      ? "bg-emerald-100 text-emerald-700"
                      : folder.encrypted > 0 || folder.deleted > 0
                        ? "bg-rose-100 text-rose-700"
                        : "bg-amber-100 text-amber-800"
                  }`}
                >
                  {pctSafe}% Safe
                </span>
              </button>

              {/* Progress bar */}
              <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-white">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    pctSafe === 100
                      ? "bg-emerald-500"
                      : folder.encrypted > 0 || folder.deleted > 0
                        ? "bg-rose-500"
                        : "bg-amber-500"
                  }`}
                  style={{ width: `${pctSafe}%` }}
                />
              </div>

              {isOpen && (
                <div className="mt-3.5 grid grid-cols-2 gap-1.5 sm:grid-cols-3">
                  {items.map((file) => {
                    const meta = STATUS_META[file.status];
                    return (
                      <button
                        key={file.rel_path}
                        onClick={() => setSelected(file)}
                        title={`${file.filename} — ${meta.label}`}
                        className={`flex cursor-pointer items-center gap-1.5 rounded-lg border px-2 py-1.5 text-left transition ${meta.chip}`}
                      >
                        <StatusIcon status={file.status} />
                        <span className="truncate text-[11px] font-medium">
                          {file.filename}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* Suspicious Notes or New Archive Copies */}
      {(artifacts.length > 0 || benignCreated.length > 0) && (
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3">
          {artifacts.map((art) => (
            <button
              key={art.rel_path}
              onClick={() => setSelected(art)}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-rose-200 bg-rose-50 px-3 py-1 text-xs font-medium text-rose-700 hover:bg-rose-100"
            >
              <FileWarning className="h-3.5 w-3.5" />
              Suspicious note: {art.rel_path}
            </button>
          ))}
          {benignCreated.map((arc) => (
            <button
              key={arc.rel_path}
              onClick={() => setSelected(arc)}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-sky-200 bg-sky-50 px-3 py-1 text-xs font-medium text-sky-700 hover:bg-sky-100"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              Backup copy: {arc.filename}
            </button>
          ))}
        </div>
      )}

      {/* Simple File Inspector */}
      {selected && (
        <div className="mt-4 rounded-2xl border border-blue-200 bg-blue-50/50 p-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold text-slate-900">
                  {selected.active_path || selected.rel_path}
                </span>
                <span
                  className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ${STATUS_META[selected.status].badge}`}
                >
                  {STATUS_META[selected.status].label}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-600">
                {STATUS_META[selected.status].help}
              </p>
            </div>
            <button
              onClick={() => setSelected(null)}
              className="cursor-pointer rounded-lg p-1 text-slate-400 hover:bg-white hover:text-slate-700"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2.5 text-xs md:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-3">
              <span className="block text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                Original Backup Fingerprint (SHA-256)
              </span>
              <span className="mt-1 block break-all font-mono text-[11px] text-emerald-700">
                {selected.baseline_sha256 || "Not part of original backup"}
              </span>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-3">
              <span className="block text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                Current File Fingerprint (SHA-256)
              </span>
              <span
                className={`mt-1 block break-all font-mono text-[11px] ${
                  selected.current_sha256 && selected.current_sha256 === selected.baseline_sha256
                    ? "text-emerald-700"
                    : "text-rose-600"
                }`}
              >
                {selected.current_sha256 || "File is missing / deleted"}
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
