# secscan

A **read-only** server security audit for Ubuntu 22.04 / 24.04 and Debian, now
with safe auto-fixes, weekly scheduling and baseline diffing. It reports whether
a server leaks its IP or is exposed to common threats, with `PASS` / `WARN` /
`FAIL` per check, a severity, and a concrete fix for every problem.

## 0.2.1 fixes

* **SSH root login** — `PermitRootLogin without-password` (the legacy spelling
  of `prohibit-password`) now passes instead of being reported as "Root login
  allowed". It is only a FAIL for an explicit `yes`, or when `PermitRootLogin`
  is unset *and* password authentication is on.
* **Web exposure** — an HTML page (e.g. an SPA that answers 200 for any path) is
  no longer mistaken for a leaked `.env` / `.git/config`. The check now looks for
  `<html` in the first 2000 characters, honours the `Content-Type`, requires the
  body to actually look like the claimed file (an `KEY=` line for `.env`, a
  `[core]` section for `.git/config`) and rules out SPA fallbacks.
* **Suspicious cron** — the standard certbot renewal cron/timer is whitelisted;
  bare `perl -e` / `python -c` no longer match unless combined with a network
  fetch or execution.
* **Heuristics** — the kernel-age and origin/CDN checks are now INFO-only and
  titled `Heuristic:`, so they never appear as FAIL/WARN.

## Install (one command)

```bash
pip install .
```

(The hosted `curl … | bash` installer lives at
`https://terekoondishir.vibetty.xyz/secscan/install.sh`.)

## Run

```bash
sudo secscan                       # full audit, writes report.html + report.json
sudo secscan --offline             # skip all outbound probes (no public-IP lookup)
sudo secscan --dry-run             # show the auto-fix plan, change nothing
sudo secscan --fix                 # apply the safe fixes, then re-scan to verify
sudo secscan --domain example.com  # also check the TLS cert expiry for a domain
sudo secscan --allowlist /etc/secscan/services   # flag unexpected listening services
sudo secscan --known-keys /etc/secscan/keys      # flag unknown SSH authorized_keys
sudo secscan --webhook https://...  # POST a summary when NEW FAILs appear
sudo secscan --install-schedule    # weekly systemd timer (cron fallback)
```

Run with `sudo` for the user/shadow and firewall checks. The exit code is `2`
when any check `FAIL`s, `0` otherwise — handy for cron.

## Auto-fix (`--fix`)

`--fix` only ever applies **safe, low-risk** changes, and always shows the plan
first. Use `--dry-run` to see exactly what would change without applying it.

| Fix id | What it does |
|--------|--------------|
| `nginx-autoindex` | rewrites `autoindex on;` → `autoindex off;`, tests with `nginx -t`, reloads nginx (reverts if the test fails) |
| `fail2ban` | `apt-get install -y fail2ban`, writes an `[sshd]` jail, enables the service |
| `apt-upgrade` | `apt-get update` + `apt-get -y upgrade` (**plain upgrade only** — never `dist-upgrade`, never `autoremove`) |

It never reboots, never changes the firewall, ports or SSH config. After applying,
secscan re-runs the scan so you see the result.

## Scheduled scans (`--install-schedule`)

Installs a weekly **systemd timer** (`secscan.timer`, cron fallback) that runs
`/usr/local/bin/secscan-scheduled`. Each run writes timestamped reports to
`/var/log/secscan/report-<timestamp>.json` and `.html`. A webhook (if given) is
stored in `/etc/secscan/webhook` (mode 600) and is only called when **new FAILs**
appear versus the previous run.

```bash
sudo secscan --install-schedule --webhook https://api.telegram.org/bot<TOKEN>/sendMessage --webhook-chat <CHAT_ID>
sudo secscan --install-schedule --schedule-weekday Sun --schedule-at 04:30
sudo secscan --uninstall-schedule
```

The webhook receives a JSON body `{"text": "<summary>", "chat_id": "<id>"}` — that
is exactly what the Telegram bot API's `sendMessage` expects, so pointing it at
your bot URL works directly. Any endpoint that accepts JSON works too.

## Baseline / diff

The previous scan's finding fingerprints are stored in a state file
(`/var/lib/secscan/state.json` when run as root, `--state PATH` to override).
On each run, findings that are new since that baseline are marked `NEW` and
listed at the top of the report and in the HTML banner. The first run only
establishes the baseline.

## What it checks

| Area | Checks |
|------|--------|
| **IP exposure** | public IP, reverse DNS/PTR, DNS resolver leak, origin IP in web headers/error pages, origin reachable behind a CDN |
| **Open ports** | every listening TCP/UDP socket, service fingerprint, databases (MySQL/Postgres/Redis/MongoDB/Memcached/Elasticsearch), admin panels, Docker daemon |
| **SSH** | password auth, root login, port, fail2ban, `authorized_keys` and their permissions |
| **SSH keys** | authorized_keys audit — flags keys not in your known-keys file |
| **Firewall** | ufw / iptables / nftables status and default policy |
| **System** | pending security updates, unattended-upgrades, reboot-required, kernel version heuristic |
| **Users/permissions** | sudo accounts, empty passwords, world-writable files under `/etc` and in web roots, cron entries |
| **Suspicious** | cron jobs and systemd timers that look like `curl \| sh`, `/dev/tcp`, `base64 -d`, `bash -i`, … |
| **Services** | listening-service inventory compared against an allowlist file |
| **Web exposure** | exposed `.env`, `.git`, backups and directory listing in web roots |
| **TLS** | certificate expiry and weak protocol/cipher on HTTPS listeners |
| **TLS domains** | certificate expiry for domains passed with `--domain` |
| **Docker** | running containers that are `privileged` or run as root |

## Output

* a colour terminal report,
* `report.json` (machine-readable, includes the `is_new` flag),
* `report.html` (self-contained, with a "New since last scan" banner).

## Safety

* **Read-only by default.** Nothing changes unless you pass `--fix`.
* **Local only.** No data is sent anywhere except the webhook you configure.
  The only outbound probes are the public-IP/PTR lookups and the `--domain` TLS
  checks; `--offline` disables even those.
* No third-party Python dependencies — the standard library only.
