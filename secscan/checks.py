"""All read-only checks for secscan.

Every check returns a list of Finding objects. Nothing here writes to the
system, exploits anything or uploads data; missing tools degrade to an INFO
finding instead of crashing the audit.
"""
from __future__ import annotations

import datetime as _dt
import glob
import os
import re
import socket
import ssl
import stat
import urllib.request
import uuid
from typing import List

from .core import FAIL, INFO, PASS, WARN, Context, Finding, has, read_file, run

# ---------------------------------------------------------------- constants

DB_PORTS = {
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    11211: "Memcached",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    5984: "CouchDB",
    9042: "Cassandra",
    1433: "MSSQL",
    1521: "Oracle",
    2379: "etcd",
}
ADMIN_PORTS = {
    2375: "Docker API (plaintext)",
    2376: "Docker API (TLS)",
    6443: "Kubernetes API",
    5601: "Kibana",
    9090: "Cockpit/Prometheus",
    10000: "Webmin",
    8888: "Jupyter",
    3000: "Grafana/Node",
    8080: "HTTP alt/admin",
    8443: "HTTPS alt/admin",
}
WEB_PORTS = (80, 443, 8080, 8443, 8000, 3000, 5000, 8888)
TLS_PORTS = (443, 8443, 9443, 465, 993, 995, 636)

# ---------------------------------------------------------------- parsing


def parse_listeners(text: str):
    """Parse `ss -tulpnH` (or netstat) output into (proto, host, port, proc)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp"):
            continue
        proc = ""
        m = re.search(r'users:\(\("([^"]+)"', line)
        if m:
            proc = m.group(1)
        else:
            m = re.search(r"\d+/(\S+)", parts[-1])
            if m:
                proc = m.group(1)
        local = ""
        for tok in parts[3:7]:
            if tok.startswith("users:") or tok.startswith("("):
                continue
            if ":" in tok:
                local = tok
                break
        if not local:
            continue
        host, _, port = local.rpartition(":")
        host = host.split("%")[0].strip("[]")
        if not port.isdigit():
            continue
        out.append((proto, host, int(port), proc))
    return out


def parse_sshd_config(text: str) -> dict:
    """Parse the effective options of an sshd_config file (last wins)."""
    cfg = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            cfg[parts[0].lower()] = parts[1].strip()
    return cfg


def _listeners():
    if has("ss"):
        _, txt = run(["ss", "-tulpnH"])
    elif has("netstat"):
        _, txt = run(["netstat", "-tulpn"])
    else:
        return []
    return parse_listeners(txt)


def _is_public_bind(host: str) -> bool:
    return host in ("", "*", "0.0.0.0", "::")


# ---------------------------------------------------------------- 1. IP exposure


def _http_get(host, port, path, tls=False, timeout=5):
    scheme = "https" if tls else "http"
    url = f"{scheme}://{host}:{port}{path}"
    req = urllib.request.Request(url, headers={"User-Agent": "secscan"})
    ctx = ssl._create_unverified_context() if tls else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.status, dict(resp.headers), resp.read(4096).decode("utf-8", "replace")


def _web_header_leak(ctx: Context, ip: str) -> List[Finding]:
    f = []
    leaks = []
    for proto, host, port, proc in _listeners():
        if port not in WEB_PORTS:
            continue
        tls = port in (443, 8443)
        try:
            _, headers, body = _http_get("127.0.0.1", port, "/", tls=tls)
        except Exception:
            continue
        for h in ("Server", "X-Powered-By", "X-Backend-Server", "X-Real-IP"):
            val = headers.get(h, "")
            if val and (ctx.hostname and ctx.hostname.split(".")[0] in val):
                leaks.append(f"{h}: {val}")
        if ip and ip in body:
            leaks.append(f"public IP {ip} in response body")
        elif ctx.hostname and ctx.hostname.split(".")[0] in body:
            leaks.append("hostname in response body")
    if leaks:
        f.append(
            Finding(
                "IP exposure", WARN, "Web responses reveal host identity",
                "; ".join(leaks[:5]), severity="medium",
                fix="Hide version banners (server_tokens off; ServerTokens Prod) and strip backend/host headers at the proxy.",
            )
        )
    return f


def _origin_exposure(ctx: Context, ip: str) -> List[Finding]:
    f = []
    if not ip:
        return f
    try:
        resolved = socket.gethostbyname(ctx.hostname)
    except Exception:
        return f
    if resolved == ip:
        f.append(
            Finding(
                "IP exposure", INFO, "Heuristic: origin IP may be directly reachable (no CDN in front)",
                f"{ctx.hostname} resolves to {resolved}, this server's own public IP.",
                severity="info",
                fix="If a CDN/proxy is intended, point DNS at the CDN and firewall the origin to the CDN's IP ranges only.",
            )
        )
    else:
        f.append(
            Finding(
                "IP exposure", PASS, "Hostname does not resolve straight to this server",
                f"{ctx.hostname} -> {resolved}, server IP {ip}.",
            )
        )
    return f


def check_ip_exposure(ctx: Context) -> List[Finding]:
    f = []
    ip = ctx.public_ip()
    if ctx.offline:
        f.append(Finding("IP exposure", INFO, "Public-IP lookup skipped (offline mode)", ""))
    elif ip:
        f.append(Finding("IP exposure", INFO, "Public IP detected", f"Public IP: {ip}"))
    else:
        f.append(
            Finding(
                "IP exposure", WARN, "Could not determine the public IP",
                "No IP-echo service was reachable.", severity="low",
                fix="Check outbound HTTPS, or run without --offline.",
            )
        )
    if ip:
        try:
            ptr = socket.gethostbyaddr(ip)
            f.append(Finding("IP exposure", INFO, "Reverse DNS (PTR) present", f"{ip} -> {ptr[0]}"))
        except Exception:
            f.append(
                Finding(
                    "IP exposure", WARN, "No reverse DNS (PTR) for the public IP",
                    f"{ip} has no PTR record.", severity="low",
                    fix="Add a PTR record with your host/VPS provider (helps mail reputation and looks less like a throwaway host).",
                )
            )
    resolv = read_file("/etc/resolv.conf") or ""
    ns = re.findall(r"^\s*nameserver\s+(\S+)", resolv, re.M)
    private_ns = [n for n in ns if re.match(r"^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:)", n)]
    if ns and len(private_ns) == len(ns):
        f.append(Finding("IP exposure", PASS, "DNS resolver is local/private", ", ".join(ns)))
    elif ns:
        f.append(
            Finding(
                "IP exposure", WARN, "DNS resolver points at a public server",
                "nameservers: " + ", ".join(ns), severity="low",
                fix="Run a local caching resolver (systemd-resolved/unbound) so DNS query patterns don't leak to a third party.",
            )
        )
    f += _web_header_leak(ctx, ip)
    f += _origin_exposure(ctx, ip)
    return f


# ---------------------------------------------------------------- 2. Open ports


def check_ports(ctx: Context) -> List[Finding]:
    f = []
    listeners = _listeners()
    if not listeners:
        f.append(Finding("Open ports", INFO, "Could not enumerate listeners", "ss/netstat unavailable."))
        return f
    exposed = []
    for proto, host, port, proc in listeners:
        public = _is_public_bind(host)
        if public:
            exposed.append(f"{proto}/{port}")
        if port in DB_PORTS and public:
            f.append(
                Finding(
                    "Open ports", FAIL, f"{DB_PORTS[port]} exposed on {proto} {host}:{port}",
                    f"process: {proc or '?'}", severity="critical",
                    fix=f"Bind {DB_PORTS[port]} to 127.0.0.1 and/or block port {port} with the firewall; require auth + TLS.",
                )
            )
        elif port in DB_PORTS:
            f.append(Finding("Open ports", PASS, f"{DB_PORTS[port]} is bound to localhost only", f"{host}:{port}"))
        if port in ADMIN_PORTS and public:
            f.append(
                Finding(
                    "Open ports", WARN, f"Admin/management service exposed: {ADMIN_PORTS[port]} ({port})",
                    f"{proto} {host}:{port} process={proc or '?'}", severity="high",
                    fix=f"Restrict port {port} to trusted IPs (firewall/VPN/SSH tunnel) or bind it to localhost.",
                )
            )
    if not any(x.status == FAIL for x in f) and not any(x.severity == "high" for x in f):
        f.append(Finding("Open ports", PASS, "No dangerous services exposed to the internet", f"{len(exposed)} public listener(s)."))
    else:
        f.append(Finding("Open ports", INFO, "Publicly bound listeners", ", ".join(exposed) or "none"))
    return f


# ---------------------------------------------------------------- 3. SSH


def root_login_finding(permit_root_login: str, password_auth: str) -> Finding:
    """Decide the root-login verdict.

    ``without-password`` is the legacy OpenSSH spelling of
    ``prohibit-password``: root may log in with a key only, never a password,
    so it is a PASS. Only an explicit ``yes`` (or an unset value combined with
    password authentication) is a FAIL.
    """
    pr = (permit_root_login or "").lower()
    pa = (password_auth or "").lower()
    if pr in ("no", "prohibit-password", "without-password", "forced-commands-only"):
        return Finding("SSH", PASS, f"Root login restricted (PermitRootLogin {pr})", "")
    if pr == "yes":
        return Finding("SSH", FAIL, "Root login allowed (PermitRootLogin yes)", "", severity="high", fix="Set 'PermitRootLogin no' (or 'prohibit-password') and reload sshd.")
    if pa == "yes":
        return Finding("SSH", FAIL, "PermitRootLogin not set and password authentication is on", "Root could log in with a password.", severity="high", fix="Set 'PermitRootLogin no' (or 'prohibit-password') and reload sshd.")
    return Finding("SSH", PASS, "Root login not password-enabled (PermitRootLogin default)", "")


def check_ssh(ctx: Context) -> List[Finding]:
    f = []
    cfg = {}
    rc, txt = run(["sshd", "-T"], timeout=10)
    if rc == 0 and txt.strip():
        for line in txt.splitlines():
            key, _, val = line.partition(" ")
            if val.strip():
                cfg[key.strip().lower()] = val.strip()
    else:
        blob = ""
        for path in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
            blob += (read_file(path) or "") + "\n"
        cfg = parse_sshd_config(blob)
    if not cfg:
        f.append(Finding("SSH", INFO, "Could not read sshd configuration", "sshd -T failed and no config found.", severity="low"))
        return f

    pa = cfg.get("passwordauthentication", "?").lower()
    if pa == "no":
        f.append(Finding("SSH", PASS, "SSH password authentication disabled", ""))
    elif pa == "yes":
        f.append(
            Finding(
                "SSH", FAIL, "SSH password authentication enabled",
                "PasswordAuthentication yes", severity="high",
                fix="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config (use keys), then reload sshd.",
            )
        )
    else:
        f.append(Finding("SSH", WARN, "PasswordAuthentication not explicitly set", f"value={pa}", severity="low", fix="Set it explicitly to no."))

    f.append(root_login_finding(cfg.get("permitrootlogin", ""), pa))

    f.append(Finding("SSH", INFO, f"SSH port: {cfg.get('port', '22')}", ""))

    if has("fail2ban-client"):
        rc2, _ = run(["fail2ban-client", "status"], timeout=10)
        if rc2 == 0:
            f.append(Finding("SSH", PASS, "fail2ban is running", ""))
        else:
            f.append(Finding("SSH", WARN, "fail2ban installed but not running", "", severity="medium", fix="systemctl enable --now fail2ban"))
    else:
        f.append(
            Finding(
                "SSH", WARN, "fail2ban not installed", "No brute-force protection detected.", severity="medium",
                fix="apt-get install fail2ban, or rely on key-only auth plus a firewall.",
            )
        )

    keys = []
    for base in ["/root/.ssh/authorized_keys"] + sorted(glob.glob("/home/*/.ssh/authorized_keys")):
        content = read_file(base)
        if content is None:
            continue
        count = sum(1 for l in content.splitlines() if l.strip() and not l.strip().startswith("#"))
        keys.append(f"{base}: {count} key(s)")
        try:
            mode = os.stat(base).st_mode & 0o777
        except OSError:
            continue
        if mode & 0o077:
            f.append(
                Finding(
                    "SSH", WARN, f"authorized_keys permissions too open: {base}", oct(mode),
                    severity="medium", fix=f"chmod 600 {base}",
                )
            )
    if keys:
        f.append(Finding("SSH", INFO, "SSH authorized_keys", "; ".join(keys)))
    return f


# ---------------------------------------------------------------- 4. Firewall


def check_firewall(ctx: Context) -> List[Finding]:
    f = []
    active = False
    if has("ufw"):
        _, txt = run(["ufw", "status", "verbose"], timeout=10)
        if "Status: active" in txt:
            active = True
            f.append(Finding("Firewall", PASS, "ufw is active", ""))
            if "Default: deny (incoming)" not in txt:
                f.append(Finding("Firewall", WARN, "ufw default incoming policy is not deny", "", severity="medium", fix="ufw default deny incoming && ufw default allow outgoing"))
        else:
            f.append(Finding("Firewall", WARN, "ufw installed but inactive", "", severity="high", fix="ufw enable"))
    if has("nft"):
        rc, txt = run(["nft", "list", "ruleset"], timeout=10)
        if rc == 0 and "chain" in txt:
            active = True
            f.append(Finding("Firewall", PASS, "nftables ruleset present", ""))
    if has("iptables"):
        rc, txt = run(["iptables", "-S"], timeout=10)
        if rc == 0 and re.search(r"^-A\s", txt, re.M):
            active = True
            f.append(Finding("Firewall", INFO, "iptables rules present", ""))
        elif rc == 0:
            f.append(Finding("Firewall", WARN, "iptables has no rules (default ACCEPT)", "", severity="high", fix="Add a default-deny firewall (ufw or nftables)."))
    if not active:
        f.append(
            Finding(
                "Firewall", FAIL, "No active host firewall detected", "ufw/iptables/nftables show no rules.", severity="high",
                fix="apt-get install ufw && ufw default deny incoming && ufw allow 22/tcp && ufw enable (or use your provider's firewall).",
            )
        )
    return f


# ---------------------------------------------------------------- 5. System


def kernel_heuristic_finding(kernel_release: str):
    """Coarse kernel-age heuristic. INFO only: it flags, it does not prove."""
    m = re.match(r"(\d+)\.(\d+)", kernel_release or "")
    if m and (int(m.group(1)), int(m.group(2))) < (5, 4):
        # shortcut: coarse EOL heuristic, upgrade when a maintained kernel index is wired in
        return Finding("Kernel", INFO, f"Heuristic: old kernel series {m.group(1)}.{m.group(2)}", "Predates many recent CVE fixes; verify against your distro's support window.", severity="info", fix="Upgrade the distro/kernel and reboot; enable automatic kernel security updates.")
    return None


def check_system(ctx: Context) -> List[Finding]:
    f = []
    if has("apt-get"):
        _, txt = run(
            ["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=90
        )
        sec = [l for l in txt.splitlines() if l.startswith("Inst ") and "security" in l.lower()]
        allu = [l for l in txt.splitlines() if l.startswith("Inst ")]
        if sec:
            f.append(Finding("System updates", FAIL, f"{len(sec)} security update(s) pending", "", severity="high", fix="apt-get update && apt-get -y upgrade (or enable unattended-upgrades)."))
        elif allu:
            f.append(Finding("System updates", WARN, f"{len(allu)} package update(s) pending", "", severity="medium", fix="apt-get upgrade regularly."))
        else:
            f.append(Finding("System updates", PASS, "No pending package upgrades", ""))
    if os.path.exists("/var/run/reboot-required"):
        f.append(Finding("System updates", WARN, "Reboot required", read_file("/var/run/reboot-required.pkgs") or "", severity="medium", fix="Reboot to apply a kernel/libc update."))
    if os.path.exists("/etc/apt/apt.conf.d/20auto-upgrades"):
        f.append(Finding("System updates", PASS, "unattended-upgrades configured", ""))
    else:
        f.append(Finding("System updates", WARN, "Automatic security updates not configured", "", severity="low", fix="apt-get install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"))
    _, kern = run(["uname", "-r"], timeout=5)
    kern = kern.strip()
    f.append(Finding("Kernel", INFO, f"Running kernel {kern}", ""))
    heur = kernel_heuristic_finding(kern)
    if heur:
        f.append(heur)
    return f


# ---------------------------------------------------------------- 6. Users / permissions


def check_users(ctx: Context) -> List[Finding]:
    f = []
    sudo = set()
    for line in (read_file("/etc/group") or "").splitlines():
        if line.startswith(("sudo:", "admin:")):
            parts = line.split(":")
            if len(parts) >= 4:
                sudo.update(x for x in parts[3].split(",") if x)
    for path in sorted(glob.glob("/etc/sudoers.d/*")):
        if (read_file(path) or "").strip():
            sudo.add(f"(rules in {os.path.basename(path)})")
    f.append(Finding("Users", INFO, "sudo-capable accounts", ", ".join(sorted(sudo)) or "none found"))

    shadow = read_file("/etc/shadow")
    if shadow is None:
        f.append(Finding("Users", WARN, "Cannot read /etc/shadow (run as root)", "", severity="low", fix="Run secscan with sudo for full checks."))
    else:
        empties = [l.split(":")[0] for l in shadow.splitlines() if len(l.split(":")) >= 2 and l.split(":")[1] == ""]
        if empties:
            f.append(Finding("Users", FAIL, "Accounts with empty passwords", ", ".join(empties), severity="critical", fix="passwd -l <user> to lock, or set a password immediately."))
        else:
            f.append(Finding("Users", PASS, "No accounts with empty passwords", ""))

    ww = []
    for dirpath, _dirs, files in os.walk("/etc"):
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
        f.append(Finding("Permissions", WARN, f"{len(ww)} world-writable file(s) under /etc", ", ".join(ww[:10]), severity="medium", fix="chmod o-w on each; investigate unexpected ones."))
    else:
        f.append(Finding("Permissions", PASS, "No world-writable files under /etc", ""))

    cron = []
    for path in ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*")):
        for line in (read_file(path) or "").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                cron.append(line)
    for path in sorted(glob.glob("/var/spool/cron/crontabs/*")) + sorted(glob.glob("/var/spool/cron/*")):
        if os.path.isfile(path):
            cron.append(f"(crontab) {os.path.basename(path)}")
    if cron:
        f.append(Finding("Cron", INFO, f"{len(cron)} cron entr(ies)", "; ".join(cron[:8])))
    else:
        f.append(Finding("Cron", PASS, "No custom cron entries", ""))

    if has("systemctl"):
        _, txt = run(["systemctl", "list-timers", "--all", "--no-legend"], timeout=10)
        f.append(Finding("Systemd", INFO, f"{len([l for l in txt.splitlines() if l.strip()])} systemd timer(s)", ""))
    return f


# ---------------------------------------------------------------- 7. Web exposure


def _web_roots():
    roots = set()
    for cfg in glob.glob("/etc/nginx/**/*", recursive=True) + [
        "/etc/nginx/nginx.conf",
        "/etc/apache2/apache2.conf",
    ] + glob.glob("/etc/apache2/sites-enabled/*"):
        content = read_file(cfg)
        if not content:
            continue
        for m in re.finditer(r"^\s*(?:root|DocumentRoot)\s+(\S+)", content, re.M):
            roots.add(m.group(1).strip(';"'))
    roots.update(p for p in ("/var/www/html", "/var/www") if os.path.isdir(p))
    return roots


ENV_LINE_RE = re.compile(r"^[A-Z_][A-Z0-9_]*=", re.M)
GIT_CONFIG_RE = re.compile(r"^\s*\[core\]", re.M)


def is_html_response(headers, body: str) -> bool:
    """True when the response is HTML (by Content-Type or a 2000-char prefix)."""
    for key, value in (headers or {}).items():
        if key.lower() == "content-type" and "text/html" in (value or "").lower():
            return True
    return "<html" in body[:2000].lower()


def looks_like_file(path: str, body: str) -> bool:
    """True when the body actually looks like the requested secret file."""
    if path.endswith(".env"):
        return bool(ENV_LINE_RE.search(body))
    if path.endswith(".git/config"):
        return bool(GIT_CONFIG_RE.search(body))
    return False


def is_real_file_leak(path, status, headers, body, probe_status, probe_body) -> bool:
    """True only when the response really is the requested secret file.

    Rejects HTML responses (SPAs return their index for any path) and SPA
    fallbacks, where a random nonexistent path returns the same status and body
    length as the probed path.
    """
    if status != 200 or not body.strip():
        return False
    if probe_status == status and len(probe_body) == len(body):
        return False
    if is_html_response(headers, body):
        return False
    return looks_like_file(path, body)


def check_web(ctx: Context) -> List[Finding]:
    f = []
    roots = _web_roots()
    if not roots:
        f.append(Finding("Web exposure", INFO, "No web document roots detected", ""))
    sensitive = [".env", ".git/config", ".git/HEAD", ".htpasswd", ".DS_Store", "wp-config.php.bak", "config.php.bak"]
    for root in sorted(roots):
        for name in sensitive:
            path = os.path.join(root, name)
            if os.path.exists(path):
                f.append(Finding("Web exposure", FAIL, f"Sensitive file present in web root: {name}", path, severity="high", fix=f"Move {name} outside the document root and block dotfiles in the web server."))
        for pattern in ("*.bak", "*.sql", "*.zip", "*.tar.gz", "*.old", "*.swp"):
            for b in glob.glob(os.path.join(root, pattern)):
                f.append(Finding("Web exposure", WARN, f"Backup/archive in web root: {os.path.basename(b)}", b, severity="medium", fix="Remove backups from the web root."))

    for cfg in glob.glob("/etc/nginx/**/*", recursive=True):
        if re.search(r"autoindex\s+on", read_file(cfg) or ""):
            f.append(Finding("Web exposure", WARN, "nginx autoindex on (directory listing)", cfg, severity="medium", fix="Set 'autoindex off;' unless listing is intended."))

    for proto, host, port, proc in _listeners():
        if port not in WEB_PORTS:
            continue
        tls = port in (443, 8443)
        probe_path = "/secscan-probe-" + uuid.uuid4().hex
        try:
            probe_status, _ph, probe_body = _http_get("127.0.0.1", port, probe_path, tls=tls)
        except Exception:
            probe_status, probe_body = 0, ""
        for path in ("/.env", "/.git/config"):
            try:
                status, headers, body = _http_get("127.0.0.1", port, path, tls=tls)
            except Exception:
                continue
            if is_real_file_leak(path, status, headers, body, probe_status, probe_body):
                f.append(Finding("Web exposure", FAIL, f"{path} served live on {proto}:{port}", "HTTP 200 with content", severity="high", fix="Block dotfiles/backups in the web server and move secrets out of the web root."))

    if not any(x.status == FAIL for x in f):
        f.append(Finding("Web exposure", PASS, "No exposed secrets or backups found in web roots", ""))
    return f


# ---------------------------------------------------------------- 8. TLS


def _openssl_tls(port):
    if not has("openssl"):
        return None
    _, out = run(["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost"], timeout=12, stdin="")
    if "BEGIN CERTIFICATE" not in out:
        return None
    proto = re.search(r"Protocol\s*:\s*(\S+)", out)
    cipher = re.search(r"Cipher\s*:\s*(\S+)", out)
    start = out.index("-----BEGIN CERTIFICATE-----")
    end = out.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")
    _, info = run(["openssl", "x509", "-noout", "-enddate", "-subject"], timeout=10, stdin=out[start:end] + "\n")
    notafter = re.search(r"notAfter=(.+)", info)
    return {
        "protocol": proto.group(1) if proto else None,
        "cipher": cipher.group(1) if cipher else None,
        "notAfter": notafter.group(1).strip() if notafter else None,
    }


def check_tls(ctx: Context) -> List[Finding]:
    f = []
    ports = set()
    for proto, host, port, proc in _listeners():
        if port in TLS_PORTS or "ssl" in proc.lower() or "https" in proc.lower():
            ports.add(port)
    if not ports:
        f.append(Finding("TLS", INFO, "No HTTPS listeners detected", "Checked common TLS ports."))
        return f
    now = _dt.datetime.now(_dt.timezone.utc)
    for port in sorted(ports):
        info = _openssl_tls(port)
        if not info:
            f.append(Finding("TLS", INFO, f"Could not inspect TLS on :{port}", "openssl unavailable or handshake failed."))
            continue
        proto = info["protocol"] or "?"
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            f.append(Finding("TLS", FAIL, f"Weak protocol on :{port}: {proto}", "", severity="high", fix="Disable TLS below 1.2 in the server config."))
        notafter = info["notAfter"]
        if notafter:
            try:
                exp = _dt.datetime.strptime(re.sub(r"\s+", " ", notafter), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
                days = (exp - now).days
                if days < 0:
                    f.append(Finding("TLS", FAIL, f"Certificate on :{port} EXPIRED", f"expired {abs(days)} days ago", severity="high", fix="Renew the certificate (certbot renew / provider)."))
                elif days < 30:
                    f.append(Finding("TLS", WARN, f"Certificate on :{port} expires in {days} days", notafter, severity="medium", fix="Renew before expiry and ensure auto-renewal is active."))
                else:
                    f.append(Finding("TLS", PASS, f"Certificate on :{port} valid for {days} days", f"{proto}, {info['cipher'] or '?'}"))
            except Exception:
                f.append(Finding("TLS", INFO, f"Certificate on :{port} present", notafter))
        else:
            f.append(Finding("TLS", INFO, f"TLS on :{port}: {proto}", info["cipher"] or ""))
    return f
