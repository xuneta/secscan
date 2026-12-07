"""Baseline state and NEW-finding diffing for secscan.

A tiny JSON file holds the fingerprints of the previous scan. On the next run
any finding whose fingerprint is absent is flagged ``is_new`` so the report can
surface only what changed.
"""
from __future__ import annotations

import json
import os
from typing import Iterable, Set


def default_state_path() -> str:
    """Where to keep the baseline: system-wide for root, per-user otherwise."""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return "/var/lib/secscan/state.json"
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(base, "secscan", "state.json")


def fingerprint(finding) -> str:
    """Stable identity of a finding: its check name plus its title."""
    return f"{finding.check}\x00{finding.title}"


def load_keys(path: str) -> Set[str]:
    try:
        with open(path) as fh:
            return set(json.load(fh).get("keys", []))
    except Exception:
        return set()


def save_keys(path: str, findings: Iterable) -> None:
    keys = sorted({fingerprint(f) for f in findings})
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump({"keys": keys}, fh, indent=2)
    os.replace(tmp, path)


def mark_new(findings: Iterable, prev_keys: Set[str]) -> int:
    """Flag findings missing from the previous scan; return new FAIL/WARN count."""
    new = 0
    for f in findings:
        if fingerprint(f) not in prev_keys:
            f.is_new = True
            if f.status in ("FAIL", "WARN"):
                new += 1
    return new
