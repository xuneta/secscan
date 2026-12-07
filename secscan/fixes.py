"""Safe, opt-in auto-fixes for secscan (only applied with --fix).

Every fix is deliberately conservative: it never reboots, never touches the
firewall, ports or SSH config, and never runs dist-upgrade or autoremove.
``plan_fixes`` produces the dry-run plan; ``apply_fixes`` runs it.
"""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from typing import Callable, List

from .core import Context, Finding, read_file, run


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _backup(path: str):
    try:
        bak = path + ".secscan.bak"
        shutil.copy2(path, bak)
        return bak
    except Exception:
        return None


# ---------------------------------------------------------------- target selectors


def _targets_autoindex(findings: List[Finding]) -> List[Finding]:
    return [f for f in findings if f.check == "Web exposure" and "autoindex" in f.title.lower() and f.detail]


def _targets_fail2ban(findings: List[Finding]) -> List[Finding]:
    return [f for f in findings if f.check == "SSH" and "fail2ban" in f.title.lower() and f.status in ("WARN", "FAIL")]


def _targets_apt(findings: List[Finding]) -> List[Finding]:
    return [f for f in findings if f.check == "System updates" and f.status in ("FAIL", "WARN") and "update" in f.title.lower()]


# ---------------------------------------------------------------- plans


def _plan_autoindex(ctx, targets) -> List[str]:
    return [f"edit {t.detail}: 'autoindex on;' -> 'autoindex off;'" for t in targets] + ["nginx -t", "systemctl reload nginx"]


def _plan_fail2ban(ctx, targets) -> List[str]:
    return ["apt-get update", "apt-get install -y fail2ban", "write /etc/fail2ban/jail.d/secscan-sshd.local ([sshd] enabled = true)", "systemctl enable --now fail2ban"]


def _plan_apt(ctx, targets) -> List[str]:
    return ["apt-get update", "apt-get -y upgrade   (plain upgrade only; no dist-upgrade, no autoremove)"]


# ---------------------------------------------------------------- applies


def _apply_autoindex(ctx, targets) -> List[str]:
    if not _is_root():
        return ["skipped: not running as root"]
    log, changed = [], []
    for t in targets:
        path = t.detail
        content = read_file(path)
        if not content or "autoindex on" not in content:
            continue
        _backup(path)
        try:
            with open(path, "w") as fh:
                fh.write(re.sub(r"autoindex\s+on\s*;", "autoindex off;", content))
            changed.append(path)
        except Exception as exc:
            log.append(f"{path}: write failed: {exc}")
    if not changed:
        return ["no nginx config changed"]
    rc, _ = run(["nginx", "-t"], timeout=15)
    log.append(f"nginx -t rc={rc}")
    if rc == 0:
        rc, _ = run(["systemctl", "reload", "nginx"], timeout=30)
        log.append(f"systemctl reload nginx rc={rc}")
    else:
        for path in changed:
            try:
                shutil.copy2(path + ".secscan.bak", path)
            except Exception:
                pass
        log.append("nginx -t failed; reverted config")
    return log


def _apply_fail2ban(ctx, targets) -> List[str]:
    if not _is_root():
        return ["skipped: not running as root"]
    log = []
    rc, _ = run(["apt-get", "update"], timeout=300)
    log.append(f"apt-get update rc={rc}")
    rc, _ = run(["apt-get", "install", "-y", "fail2ban"], timeout=300)
    log.append(f"apt-get install fail2ban rc={rc}")
    jail = "/etc/fail2ban/jail.d/secscan-sshd.local"
    try:
        os.makedirs(os.path.dirname(jail), exist_ok=True)
        with open(jail, "w") as fh:
            fh.write("[sshd]\nenabled = true\n")
        log.append(f"wrote {jail}")
    except Exception as exc:
        log.append(f"jail write failed: {exc}")
    rc, _ = run(["systemctl", "enable", "--now", "fail2ban"], timeout=60)
    log.append(f"systemctl enable --now fail2ban rc={rc}")
    return log


def _apply_apt(ctx, targets) -> List[str]:
    if not _is_root():
        return ["skipped: not running as root"]
    log = []
    rc, _ = run(["apt-get", "update"], timeout=600)
    log.append(f"apt-get update rc={rc}")
    rc, _ = run(["apt-get", "-y", "upgrade"], timeout=1800)
    log.append(f"apt-get -y upgrade rc={rc}")
    return log


@dataclass
class Fix:
    id: str
    title: str
    targets: Callable[[List[Finding]], List[Finding]]
    plan: Callable[..., List[str]]
    apply: Callable[..., List[str]]


FIXES = [
    Fix("nginx-autoindex", "Turn off nginx directory listing (autoindex)", _targets_autoindex, _plan_autoindex, _apply_autoindex),
    Fix("fail2ban", "Install and enable fail2ban (sshd jail)", _targets_fail2ban, _plan_fail2ban, _apply_fail2ban),
    Fix("apt-upgrade", "Apply pending package updates (plain upgrade)", _targets_apt, _plan_apt, _apply_apt),
]


def tag_findings(findings: List[Finding]) -> None:
    for fx in FIXES:
        for f in fx.targets(findings):
            if not f.fix_id:
                f.fix_id = fx.id


def plan_fixes(findings: List[Finding]):
    return [(fx, fx.targets(findings)) for fx in FIXES if fx.targets(findings)]


def render_plan(plan) -> str:
    lines = ["Auto-fix plan (dry-run; nothing applied):"]
    if not plan:
        lines.append("  nothing to fix.")
        return "\n".join(lines)
    for fx, targets in plan:
        lines.append(f"  [ ] {fx.id}: {fx.title}")
        for step in fx.plan(None, targets):
            lines.append(f"        - {step}")
    lines.append("  run with --fix to apply.")
    return "\n".join(lines)


def apply_fixes(plan, ctx: Context, findings: List[Finding]) -> dict:
    return {fx.id: fx.apply(ctx, targets) for fx, targets in plan}


def render_apply(logs: dict) -> str:
    if not logs:
        return "No safe fixes applied."
    lines = ["Auto-fix results:"]
    for fid, entries in logs.items():
        lines.append(f"  {fid}:")
        for entry in entries:
            lines.append(f"        {entry}")
    return "\n".join(lines)
