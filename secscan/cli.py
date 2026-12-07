"""secscan command-line interface (v0.2.0)."""
from __future__ import annotations

import argparse
import os
import sys
from typing import List

from . import __version__, checks, checks_extra, fixes, schedule, state
from .core import FAIL, Context, Finding
from .report import render_html, render_json, render_terminal, summarize


def _all_checks():
    return [
        checks.check_ip_exposure,
        checks.check_ports,
        checks.check_ssh,
        checks.check_firewall,
        checks.check_system,
        checks.check_users,
        checks.check_web,
        checks.check_tls,
        checks_extra.check_tls_domains,
        checks_extra.check_docker,
        checks_extra.check_suspicious,
        checks_extra.check_services_inventory,
        checks_extra.check_world_writable_web,
        checks_extra.check_authorized_keys,
    ]


def scan(ctx: Context) -> List[Finding]:
    findings: List[Finding] = []
    for fn in _all_checks():
        try:
            findings.extend(fn(ctx))
        except Exception as exc:  # a broken check must not kill the audit
            findings.append(Finding(fn.__name__, "INFO", "check failed to run", str(exc)[:200]))
    return findings


def _color(args) -> bool:
    return (not args.no_color) and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _write_reports(args, findings, ctx) -> None:
    written = []
    if not args.no_json:
        try:
            with open(args.json, "w") as fh:
                fh.write(render_json(findings, ctx.hostname, __version__))
            written.append(args.json)
        except Exception as exc:
            print(f"could not write {args.json}: {exc}", file=sys.stderr)
    if not args.no_html:
        try:
            with open(args.html, "w") as fh:
                fh.write(render_html(findings, ctx.hostname, __version__))
            written.append(args.html)
        except Exception as exc:
            print(f"could not write {args.html}: {exc}", file=sys.stderr)
    if written and not args.quiet:
        print("\nReports written: " + ", ".join(written))


def _summary(findings, host) -> str:
    counts = summarize(findings)["counts"]
    text = f"secscan {host}: PASS {counts['PASS']} WARN {counts['WARN']} FAIL {counts['FAIL']}"
    new = [f for f in findings if f.is_new and f.status == FAIL]
    if new:
        text += "\nNew FAILs:\n" + "\n".join(f"- {f.title}" for f in new[:10])
    return text


def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(prog="secscan", description="Read-only server security audit for Ubuntu/Debian.")
    parser.add_argument("--offline", action="store_true", help="skip all outbound network probes")
    parser.add_argument("--json", metavar="PATH", default="report.json", help="JSON report path (default report.json)")
    parser.add_argument("--html", metavar="PATH", default="report.html", help="HTML report path (default report.html)")
    parser.add_argument("--no-json", action="store_true", help="do not write a JSON report")
    parser.add_argument("--no-html", action="store_true", help="do not write an HTML report")
    parser.add_argument("--no-color", action="store_true", help="plain terminal output")
    parser.add_argument("--quiet", action="store_true", help="suppress terminal output (for scheduled runs)")
    parser.add_argument("--fix", action="store_true", help="apply safe, low-risk fixes then re-scan")
    parser.add_argument("--dry-run", action="store_true", help="show the fix plan without applying it")
    parser.add_argument("--state", metavar="PATH", help="baseline state file (default: /var/lib/secscan/state.json for root)")
    parser.add_argument("--webhook", metavar="URL", help="POST a summary here when new FAILs appear")
    parser.add_argument("--webhook-chat", metavar="ID", help="chat_id to include (Telegram webhook)")
    parser.add_argument("--domain", action="append", default=[], metavar="HOST", help="check TLS certificate expiry for HOST (repeatable)")
    parser.add_argument("--allowlist", metavar="FILE", help="service allowlist file (created from the current scan if missing)")
    parser.add_argument("--known-keys", metavar="FILE", help="known SSH key fingerprints file (created from the current scan if missing)")
    parser.add_argument("--install-schedule", action="store_true", help="install a weekly systemd timer (cron fallback)")
    parser.add_argument("--uninstall-schedule", action="store_true", help="remove the scheduled scan")
    parser.add_argument("--schedule-weekday", default="Mon", help="weekday for the weekly run (default Mon)")
    parser.add_argument("--schedule-at", default="03:00", metavar="HH:MM", help="time for the weekly run (default 03:00)")
    parser.add_argument("--version", action="version", version=f"secscan {__version__}")
    args = parser.parse_args(argv)

    if args.install_schedule:
        rc, msg = schedule.install_schedule(args.webhook or "", args.schedule_weekday, args.schedule_at)
        print(msg)
        return rc
    if args.uninstall_schedule:
        rc, msg = schedule.uninstall_schedule()
        print(msg)
        return rc

    ctx = Context(offline=args.offline, domains=tuple(args.domain), allowlist=args.allowlist or "", known_keys=args.known_keys or "")
    findings = scan(ctx)
    fixes.tag_findings(findings)
    plan = fixes.plan_fixes(findings)

    if args.dry_run:
        print(fixes.render_plan(plan))
        if not args.quiet:
            print(render_terminal(findings, ctx.hostname, color=_color(args)))
        _write_reports(args, findings, ctx)
        return 0

    if args.fix:
        print(fixes.render_plan(plan))
        logs = fixes.apply_fixes(plan, ctx, findings)
        print(fixes.render_apply(logs))
        findings = scan(ctx)
        fixes.tag_findings(findings)

    state_path = args.state or state.default_state_path()
    baseline = not os.path.exists(state_path)
    prev = state.load_keys(state_path)
    if not baseline:
        state.mark_new(findings, prev)

    if not args.quiet:
        print(render_terminal(findings, ctx.hostname, color=_color(args)))
    _write_reports(args, findings, ctx)

    new_fails = [f for f in findings if f.is_new and f.status == FAIL]
    if args.webhook and new_fails:
        ok, info = schedule.send_webhook(args.webhook, _summary(findings, ctx.hostname), args.webhook_chat or "")
        print(f"webhook: {'sent' if ok else 'failed'} ({info})")

    try:
        state.save_keys(state_path, findings)
    except Exception as exc:
        print(f"could not save state {state_path}: {exc}", file=sys.stderr)

    return 2 if any(f.status == FAIL for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
