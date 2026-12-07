"""secscan core: finding model, local command helpers and run context.

Read-only by design. This module only reads local state and, when not in
offline mode, makes the minimal outbound probes needed (public-IP echo, PTR).
No scan result is ever uploaded anywhere.
"""
from __future__ import annotations

import re
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass
from typing import List, Optional

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"
INFO = "INFO"

# Numeric ranking used to pick the worst finding in a report.
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Finding:
    """One result line: a check name, a verdict, and an optional fix."""

    check: str
    status: str
    title: str
    detail: str = ""
    severity: str = "info"
    fix: str = ""
    fix_id: str = ""
    is_new: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Context:
    """Shared, mutable state for one audit run."""

    offline: bool = False
    hostname: str = ""
    domains: tuple = ()
    allowlist: str = ""
    known_keys: str = ""
    _pub_ip: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.hostname:
            try:
                self.hostname = socket.getfqdn()
            except Exception:
                self.hostname = socket.gethostname()

    def public_ip(self) -> str:
        """Best-effort public IP address; empty string when unknown/offline."""
        if self.offline:
            return ""
        if self._pub_ip is not None:
            return self._pub_ip
        import urllib.request

        for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    ip = resp.read(64).decode("ascii", "replace").strip()
                if re.match(r"^[0-9a-fA-F:.]+$", ip):
                    self._pub_ip = ip
                    return ip
            except Exception:
                continue
        self._pub_ip = ""
        return ""


def run(cmd: List[str], timeout: int = 15, stdin: Optional[str] = None):
    """Run a local command; return (returncode, combined stdout+stderr)."""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, input=stdin
        )
        return proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except FileNotFoundError:
        return 127, "not installed"
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except PermissionError as exc:
        return 126, str(exc)
    except Exception as exc:  # a probe must never crash the whole audit
        return 1, str(exc)


def has(tool: str) -> bool:
    """True when an executable is available on PATH."""
    return shutil.which(tool) is not None


def read_file(path: str, limit: int = 400_000) -> Optional[str]:
    """Read a file defensively; return None when unreadable."""
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read(limit)
    except Exception:
        return None
