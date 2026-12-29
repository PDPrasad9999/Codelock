"""Configuration and strict sandbox path guards for CodeLock."""

from __future__ import annotations

from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SANDBOX_DIR = (ROOT_DIR / "sandbox").resolve()
SNAPSHOTS_DIR = (ROOT_DIR / "snapshots").resolve()
BASELINE_DIR = (SNAPSHOTS_DIR / "baseline").resolve()
BACKEND_DIR = Path(__file__).resolve().parent
DATA_DIR = (BACKEND_DIR / "data").resolve()
DB_PATH = DATA_DIR / "codelock.db"

SUBDIRS = ("finance", "hr", "engineering", "public")

SUSPICIOUS_EXTENSIONS = {
    ".locked",
    ".encrypted",
    ".enc",
    ".crypto",
    ".crypt",
    ".lock",
    ".ransom",
    ".wcry",
    ".wnry",
    ".locky",
    ".zepto",
    ".cerber",
    ".dark",
    ".petya",
}

RANSOM_NOTE_PREFIX = "README_RESTORE_"

SLIDING_WINDOW_SECONDS = 10.0
ENTROPY_SAMPLE_BYTES = 131_072  # 128 KiB sample window

# Detection thresholds (0-100 score)
SUSPICIOUS_THRESHOLD = 35.0
RANSOMWARE_THRESHOLD = 65.0

# Ensure core directories exist on import
SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
BASELINE_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR.mkdir(parents=True, exist_ok=True)


def assert_inside_sandbox(path: Path) -> Path:
    """Resolve `path` and raise ValueError if it escapes `./sandbox/`."""
    resolved = path.resolve()
    try:
        resolved.relative_to(SANDBOX_DIR)
    except ValueError as exc:
        raise ValueError(f"Sandbox guard blocked path outside sandbox: {resolved}") from exc
    return resolved


def assert_inside_baseline(path: Path) -> Path:
    """Resolve `path` and raise ValueError if it escapes `./snapshots/baseline/`."""
    resolved = path.resolve()
    try:
        resolved.relative_to(BASELINE_DIR)
    except ValueError as exc:
        raise ValueError(f"Snapshot guard blocked path outside baseline: {resolved}") from exc
    return resolved


def sandbox_rel_path(path: Path) -> str:
    """Return a normalized POSIX relative path inside `./sandbox/`."""
    resolved = assert_inside_sandbox(path)
    return resolved.relative_to(SANDBOX_DIR).as_posix()


def ensure_dirs() -> None:
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for sub in SUBDIRS:
        (SANDBOX_DIR / sub).mkdir(parents=True, exist_ok=True)
        (BASELINE_DIR / sub).mkdir(parents=True, exist_ok=True)
