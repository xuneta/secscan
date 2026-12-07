"""Additional secscan checks (v0.2.0).

Read-only like the rest of secscan. These add: TLS expiry for configured
domains, Docker root/privileged containers, suspicious scheduled tasks, a
listening-service allowlist, world-writable web roots and an SSH authorized_keys
audit. Missing tools degrade to INFO instead of failing.
"""
from __future__ import annotations

import datetime as _dt
import glob
import hashlib
import json
import os
import re
import stat
from typing import List

from . import checks
from .core import FAIL, INFO, PASS, WARN, Context, Finding, has, read_file, run

# ---------------------------------------------------------------- TLS domains


def _tls_domain(domain, port=443):
    if not has("openssl"):
        return None
    _, out = run(
        ["openssl", "s_client", "-connect", f"{domain}:{port}", "-servername", domain],
        timeout=12, stdin="",
    )
    if "BEGIN CERTIFICATE" not in out:
        return None
    proto = re.search(r"Protocol\s*:\s*(\S+)", out)
    start = out.index("-----BEGIN CERTIFICATE-----")
    end = out.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")
    _, info = run(["openssl", "x509", "-noout", "-enddate", "-subject"], timeout=10, stdin=out[start:end] + "\n")
    na = re.search(r"notAfter=(.+)", info)
    subj = re.search(r"subject=(.+)", info)
    return {
        "protocol": proto.group(1) if proto else None,
        "notAfter": na.group(1).strip() if na else None,
        "subject": subj.group(1).strip() if subj else None,
    }


def check_tls_domains(ctx: Context) -> List[Finding]:
    f = []
    if not ctx.domains:
        return f
    if ctx.offline:
        f.append(Finding("TLS domains", INFO, "Domain TLS checks skipped (offline mode)", ""))
        return f
    now = _dt.datetime.now(_dt.timezone.utc)
    for domain in ctx.domains:
        info = _tls_domain(domain)
        if not info:
            f.append(Finding("TLS domains", WARN, f"Could not check certificate for {domain}", "", severity="low", fix="Verify DNS and that the host serves HTTPS on 443."))
            continue
        if info["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            f.append(Finding("TLS domains", FAIL, f"Weak protocol on {domain}: {info['protocol']}", "", severity="high", fix="Disable TLS below 1.2 in the server config."))
        notafter = info["notAfter"]
        if not notafter:
            f.append(Finding("TLS domains", INFO, f"Certificate on {domain} present", info["subject"] or ""))
            continue
        try:
            exp = _dt.datetime.strptime(re.sub(r"\s+", " ", notafter), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
            days = (exp - now).days
        except Exception:
            f.append(Finding("TLS domains", INFO, f"Certificate on {domain}", notafter))
            continue
        if days < 0:
            f.append(Finding("TLS domains", FAIL, f"Certificate for {domain} EXPIRED", f"expired {abs(days)} days ago", severity="high", fix="Renew the certificate (certbot renew / provider)."))
        elif days < 30:
            f.append(Finding("TLS domains", WARN, f"Certificate for {domain} expires in {days} days", notafter, severity="medium", fix="Renew before expiry and ensure auto-renewal is active."))
        else:
            f.append(Finding("TLS domains", PASS, f"Certificate for {domain} valid for {days} days", notafter))
    return f


# ---------------------------------------------------------------- Docker


def parse_docker_inspect(text: str):
    """Summarise `docker inspect` JSON into [{name, user, privileged}]."""
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    if not isinstance(data, list):
        return out
    for c in data:
        out.append({
            "name": (c.get("Name") or "").lstrip("/"),
            "user": (c.get("Config") or {}).get("User") or "",
            "privileged": bool((c.get("HostConfig") or {}).get("Privileged")),
        })
    return out


def check_docker(ctx: Context) -> List[Finding]:
    f = []
    if not has("docker"):
        return f
    rc, txt = run(["docker", "ps", "-q"], timeout=15)
    if rc != 0:
        f.append(Finding("Docker", INFO, "Cannot query Docker", (txt.strip() or "permission denied")[:120], severity="low"))
        return f
    ids = [x for x in txt.split() if x]
    if not ids:
        f.append(Finding("Docker", PASS, "No running containers", ""))
        return f
    _, inspect = run(["docker", "inspect"] + ids, timeout=30)
    conts = parse_docker_inspect(inspect)
    for c in conts:
        if c["privileged"]:
            f.append(Finding("Docker", FAIL, f"Container '{c['name']}' runs privileged", "", severity="high", fix="Remove --privileged; grant only the specific capabilities/devices needed."))
        if c["user"] in ("", "root", "0"):
            f.append(Finding("Docker", WARN, f"Container '{c['name']}' runs as root", f"User={c['user'] or 'root (default)'}", severity="medium", fix="Set a non-root USER in the image or via --user."))
    if not any(x.status in ("FAIL", "WARN") for x in f):
        f.append(Finding("Docker", PASS, f"{len(conts)} container(s) non-privileged and non-root", ""))
    return f


# ---------------------------------------------------------------- scheduled tasks

SUSPICIOUS_RE = re.compile(
    r"(?:curl|wget)[^\n|]*\|\s*(?:sh|bash)|base64\s+-d|/dev/tcp/|nc\s+-e|bash\s+-i|"
    r"(?:perl|python[0-9.]*)[^\n]*(?:socket|urllib|urlopen|requests\.|https?://|/dev/tcp)|"
    r"chmod\s+\+x\s+/tmp|/tmp/[^\s]*\.sh",
    re.I,
)

# The standard certbot renewal cron/timer is expected, not suspicious.
CERTBOT_RE = re.compile(r"/usr/bin/certbot\b|\bcertbot\b[^\n]*renew|test\s+-x\s+/usr/bin/certbot", re.I)


def is_whitelisted(line: str) -> bool:
    return bool(CERTBOT_RE.search(line))


def suspicious_line(line: str):
    """Return the matched snippet when a scheduled-task line looks suspicious."""
    stripped = line.split("#", 1)[0].strip()
    if not stripped or is_whitelisted(stripped):
        return None
    m = SUSPICIOUS_RE.search(stripped)
    return m.group(0) if m else None


def check_suspicious(ctx: Context) -> List[Finding]:
    f = []
    hits = []
    files = (
        ["/etc/crontab"]
        + glob.glob("/etc/cron.d/*")
        + glob.glob("/etc/cron.hourly/*")
        + glob.glob("/etc/cron.daily/*")
        + glob.glob("/var/spool/cron/crontabs/*")
        + glob.glob("/var/spool/cron/*")
    )
    for path in files:
        content = read_file(path)
        if not content:
            continue
        for line in content.splitlines():
            reason = suspicious_line(line)
            if reason:
                hits.append(f"{path}: {line.strip()[:120]}")
    for path in glob.glob("/etc/systemd/system/*.timer") + glob.glob("/lib/systemd/system/*.timer"):
        content = read_file(path)
        if not content:
            continue
        for line in content.splitlines():
            if line.lstrip().startswith(("ExecStart", "OnCalendar")):
                reason = suspicious_line(line)
                if reason:
                    hits.append(f"{path}: {line.strip()[:120]}")
    if hits:
        f.append(Finding("Suspicious", WARN, f"{len(hits)} suspicious scheduled task(s)", "; ".join(hits[:6]), severity="high", fix="Review each entry; remove anything you did not create."))
    else:
        f.append(Finding("Suspicious", PASS, "No suspicious cron/timer entries", ""))
    return f


# ---------------------------------------------------------------- services allowlist


def parse_allowlist(text: str):
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            out.add(line)
    return out


def check_services_inventory(ctx: Context) -> List[Finding]:
    f = []
    listeners = checks._listeners()
    if not listeners:
        f.append(Finding("Services", INFO, "Could not enumerate listening services", ""))
        return f
    keys = sorted({f"{p}/{port}" for p, _h, port, _proc in listeners})
    if not ctx.allowlist:
        f.append(Finding("Services", INFO, f"{len(keys)} listening service(s)", ", ".join(keys)))
        return f
    if not os.path.exists(ctx.allowlist):
        try:
            directory = os.path.dirname(ctx.allowlist)
            if directory:
                os.makedirs(directory, exist_ok=True)
            with open(ctx.allowlist, "w") as fh:
                fh.write("# secscan service allowlist (proto/port)\n" + "\n".join(keys) + "\n")
        except Exception as exc:
            f.append(Finding("Services", WARN, f"Could not create allowlist {ctx.allowlist}", str(exc)[:120], severity="low"))
            return f
        f.append(Finding("Services", PASS, f"Allowlist created: {ctx.allowlist}", ", ".join(keys)))
        return f
    allowed = parse_allowlist(read_file(ctx.allowlist) or "")
    unexpected = [k for k in keys if k not in allowed]
    if unexpected:
        f.append(Finding("Services", WARN, f"{len(unexpected)} listening service(s) not in the allowlist", ", ".join(unexpected), severity="medium", fix=f"Confirm each is intended, then add it to {ctx.allowlist} or close the port."))
    else:
        f.append(Finding("Services", PASS, "All listening services are in the allowlist", f"{len(keys)} checked."))
    return f


# ---------------------------------------------------------------- web-root permissions


def check_world_writable_web(ctx: Context) -> List[Finding]:
    f = []
    roots = checks._web_roots()
    if not roots:
        return f
    ww = []
    for root in sorted(roots):
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                path = os.path.join(dirpath, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_mode & 0o002:
                    ww.append(path)
        if len(ww) > 30:
            break
    if ww:
        f.append(Finding("Permissions", WARN, f"{len(ww)} world-writable file(s) in web roots", ", ".join(ww[:10]), severity="medium", fix="chmod o-w on each; web roots should not be writable by all users."))
    else:
        f.append(Finding("Permissions", PASS, "No world-writable files in web roots", ""))
    return f


# ---------------------------------------------------------------- authorized_keys


def parse_authorized_keys(text: str):
    """Return [{type, fingerprint, comment}] for each authorized key line."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        fp = hashlib.sha256(parts[1].encode()).hexdigest()[:16]
        out.append({"type": parts[0], "fingerprint": fp, "comment": parts[2] if len(parts) > 2 else ""})
    return out


def check_authorized_keys(ctx: Context) -> List[Finding]:
    f = []
    keys = []
    for path in ["/root/.ssh/authorized_keys"] + sorted(glob.glob("/home/*/.ssh/authorized_keys")):
        content = read_file(path)
        if not content:
            continue
        for k in parse_authorized_keys(content):
            k["path"] = path
            keys.append(k)
    if not keys:
        return f
    if not ctx.known_keys:
        f.append(Finding("SSH keys", INFO, f"{len(keys)} authorized key(s)", ", ".join(f"{k['fingerprint']} ({k['comment'] or k['type']})" for k in keys[:8])))
        return f
    if not os.path.exists(ctx.known_keys):
        try:
            directory = os.path.dirname(ctx.known_keys)
            if directory:
                os.makedirs(directory, exist_ok=True)
            with open(ctx.known_keys, "w") as fh:
                fh.write("# secscan known SSH key fingerprints\n" + "\n".join(k["fingerprint"] for k in keys) + "\n")
        except Exception as exc:
            f.append(Finding("SSH keys", WARN, f"Could not create known-keys file {ctx.known_keys}", str(exc)[:120], severity="low"))
            return f
        f.append(Finding("SSH keys", PASS, f"Known-keys baseline created: {ctx.known_keys}", f"{len(keys)} key(s)."))
        return f
    known = parse_allowlist(read_file(ctx.known_keys) or "")
    unknown = [k for k in keys if k["fingerprint"] not in known]
    if unknown:
        f.append(Finding("SSH keys", WARN, f"{len(unknown)} unknown authorized key(s)", ", ".join(f"{k['fingerprint']} {k['path']}" for k in unknown[:6]), severity="high", fix=f"Verify each key; remove unneeded ones and update {ctx.known_keys}."))
    else:
        f.append(Finding("SSH keys", PASS, "All authorized keys are known", f"{len(keys)} key(s)."))
    return f
