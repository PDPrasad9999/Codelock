"""Hashing, Shannon entropy, and file inspection utilities."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path

from .config import ENTROPY_SAMPLE_BYTES


def compute_sha256(path: Path) -> str:
    """Compute hex SHA-256 hash of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_entropy_bytes(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_file_entropy(path: Path, max_bytes: int = ENTROPY_SAMPLE_BYTES) -> float:
    """Compute Shannon entropy of up to `max_bytes` from `path`."""
    try:
        with path.open("rb") as fh:
            data = fh.read(max_bytes)
        return compute_entropy_bytes(data)
    except OSError:
        return 0.0
