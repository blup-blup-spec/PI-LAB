# PI-LAB: a home SOC for phishing defense, network IDS and EDR

I built this on my own home network, not a simulation: a Raspberry Pi mail server that
catches phishing before it's opened, wired into a small layered detection stack, file
and mail scanning, host EDR, network IDS, and a central SIEM. Every log and screenshot
below came from this setup actually running, nothing staged for the page.

Full build log, mistakes included, is in the Obsidian vault (`../Obsidian`), not here.
The actual commands run to build this, start to finish, are in [SETUP.md](SETUP.md).
This file is the "what it is and how to prove it works" summary.

---

## Architecture

```mermaid
flowchart LR
    Gmail[Gmail] -->|MX record| CFRoute[Cloudflare Email Routing]
    CFRoute --> Worker[Cloudflare Worker]
    Worker -->|HTTPS, HMAC secret| Receiver["receiver.py :8025, loopback only"]

    subgraph Pi["Raspberry Pi, zia, 192.168.9.45"]
        Receiver --> Postfix["Postfix :25"]
        Postfix -->|content_filter| Scan["scan_filter.py -> analyze.py (YARA, VT, AbuseIPDB)"]
        Scan -->|clean| Maildir["/home/analyst/Maildir"]
        Scan -->|malicious| Quarantine["quarantine/"]
        Maildir --> Dovecot["Dovecot :143"]
        Maildir --> Roundcube["Roundcube :80"]
        Scan --> Dashboard["PhishLab dashboard :8088"]
        Suricata["Suricata, network IDS"]
        LC["LimaCharlie sensor, host EDR"]
        F2B["fail2ban, SSH jail"]
        WAgent["Wazuh agent"]
    end

    LC -->|independent of everything else here| LCCloud["app.limacharlie.io, D&R rules, Timeline"]
    WAgent -->|:1514 / :1515| WManager["Wazuh manager, indexer, dashboard - Docker on the Windows PC"]
```

## How mail actually moves through this

Gmail doesn't deliver straight to the Pi. A Cloudflare Email Worker catches mail for
`firebx.online` and POSTs the raw bytes, over HTTPS with an HMAC secret, to `receiver.py`
on the Pi (`receiver/receiver.py`, listening on `127.0.0.1:8025`, not reachable from the
LAN). `receiver.py` hands it to Postfix on port 25 the same way any SMTP client would.

Postfix doesn't deliver it straight to a mailbox either. `analyzer/install.sh` wires a
content filter into `/etc/postfix/master.cf`:

```
phishscan unix - n n - 1 pipe flags=q user=phishlab null_sender= argv=/usr/bin/python3 /opt/phishlab/scan_filter.py --sender=${sender} -- ${recipient}
```

Every mail that reaches Postfix gets piped through `scan_filter.py` first. It calls
`analyze.py` (YARA rules, header checks, VirusTotal/AbuseIPDB lookups), then either
hands the mail back to `sendmail` with a verdict header added, or writes it straight to
`/var/lib/phishlab/quarantine/` and never delivers it. If the analyzer itself errors,
`scan_filter.py` exits `75`, which tells Postfix to keep the mail queued rather than
bounce or lose it.

Mail that clears the filter lands in `/home/analyst/Maildir/`, read over Dovecot (IMAP,
port 143) and Roundcube (port 80). The dashboard on port 8088 just reads the same
`scans.jsonl` the filter writes to. There's no database behind any of this.

Ports on the Pi: **25** Postfix/SMTP, **143** Dovecot/IMAP, **80** Apache/Roundcube,
**8025** the receiver (loopback only), **8088** the PhishLab dashboard.

Suricata watches the Pi's network interface directly. The LimaCharlie sensor watches
the Pi's processes and reports straight to `app.limacharlie.io`, independent of
everything else here, and it would keep working even if Wazuh were down. fail2ban reads
`auth.log` for SSH brute-force attempts. The Wazuh agent on the Pi reports over ports
1514/1515 to a Wazuh manager running in Docker on a separate machine, the Windows PC.

| Layer | Tool | Catches | Misses |
|---|---|---|---|
| Mail / file | PhishLab analyzer + YARA on the Pi | A malicious attachment the instant it lands, before it's opened | Anything that never touches disk |
| Host | LimaCharlie EDR sensor | The process that actually runs, its parent, persistence attempts | Needs the sensor installed and online |
| Network | Suricata on the Pi | A ping, a port scan, any connection the Pi's interface sees | Only traffic that actually crosses the Pi |
| SIEM | Wazuh (manager on the Windows PC, agent on the Pi) | Correlates logs, file integrity, auth events | Only as good as what feeds it |

---

## What's actually running

| Component | Where | Status |
|---|---|---|
| Postfix + Cloudflare Tunnel (receives Gmail) | Pi | ✅ working |
| PhishLab analyzer + dashboard (`:8088`) | Pi, `/opt/phishlab` | ✅ working, scores and quarantines mail |
| Roundcube webmail (`:80`) | Pi | ✅ receiving; sending fixed (SMTP on port 25) |
| fail2ban (SSH jail) | Pi | ✅ installed, tested, bans confirmed |
| Suricata | Pi | ✅ installed, ping + port-scan rules confirmed firing |
| LimaCharlie sensor | Pi | ✅ online, 5+ D&R rules live |
| Wazuh agent ↔ manager | Pi ↔ Windows Docker | ✅ connected (`Active`) |
| Wazuh dashboard | Windows, `https://localhost` | ✅ up (Docker: `wazuh-docker/single-node`) |
| Victim VM + LimaCharlie on it | - | ⏳ not yet built |
| Email alerting | Pi | ⏳ switched off |

---

## Why the mail analyzer works, concretely

Real run on an actual phishing sample (`sample1.eml`, a wire-transfer scam with a
malicious `.iso` attachment):

```
=== SENDER ===
  from         paol.reggiani@moss.it
  return_path  attacker@example.test
=== AUTHENTICATION ===
  SPF=not found  DKIM=not found  DMARC=none
=== ATTACHMENTS ===
  quotation.iso  114688 bytes
    SHA-256 75fdb848eac332b4ca7d88f497e7ba7ebbb9a798d825b28cf1f87b9d7149e87f
=== REPUTATION ===
  VirusTotal: malicious 38, suspicious 0
=== FINDINGS ===
  [return_path_differs] [auth_missing] [risky_extension] [urgency_language] [vt_malicious]
VERDICT: MALICIOUS (likely)   score 115
```

Same result lands on the dashboard automatically, no manual scan needed, for any mail
that actually arrives through Postfix:

![PhishLab dashboard: 7 scanned, 2 malicious and quarantined, 1 suspicious](docs/screenshots/phishlab-dashboard.png)

It also handles a mail *reported* as an attachment (the "forward this to security" flow):

![Roundcube showing a reported .eml attachment and its phishing content](docs/screenshots/roundcube-mail-sample.png)

Where the data lives: plain files, no database, nothing lost on reboot.

| Data | Path |
|---|---|
| Scan results | `/var/lib/phishlab/scans.jsonl` |
| Quarantined mail | `/var/lib/phishlab/quarantine/` |
| Delivered mail | `/home/analyst/Maildir/` |

---

## Host EDR: LimaCharlie

Five Detect & Response rules, enabled and live on the Pi's sensor:

![LimaCharlie D&R rules: lab-fim, lab-persistence, lab-reverse-shell, lab-tmp-exec, all enabled](docs/screenshots/limacharlie-dr-rules.png)

| Rule | Fires on | MITRE ATT&CK |
|---|---|---|
| `lab-tmp-exec` | A process runs from `/tmp` | T1059 |
| `lab-fim` | A watched file changes | T1565 |
| `lab-reverse-shell` | A process is spawned by `nc`, port-independent | T1059.004, T1071.001 |
| `lab-ssh-activity` | `sshd` process activity | T1021.004 |
| `lab-persistence` | A crontab edit or new systemd unit | T1053.003, T1543.002 |
| `lab-outbound-handler-conn` (added, see below) | Outbound connection to a known handler port | T1071 |

**Proof it catches a real reverse shell, not just `nc`:** a `msfvenom`-generated
`linux/aarch64/shell_reverse_tcp` payload (matched to the Pi's actual CPU, ARM64, not
x86, which was the first thing that silently failed) was run on the Pi. The
listener caught a live session, and LimaCharlie's own Timeline independently recorded
the outbound connection:

![LimaCharlie Timeline event: outbound connection 192.168.9.46 → 192.168.9.33:4444](docs/screenshots/limacharlie-reverseshell-event.png)

That event is the real sensor telemetry: destination port 4444, protocol `tcp4`,
`IS_OUTGOING: 1`, not the attacker's own log. Because `nc`'s detection is keyed to
its exact parent process name, a standalone payload like this doesn't trip
`lab-reverse-shell` by name; `lab-outbound-handler-conn` closes that gap by watching
the connection itself instead of the binary:

![The lab-outbound-handler-conn rule, matching NETWORK_CONNECTIONS on common handler ports](docs/screenshots/limacharlie-outbound-rule.png)

Live process and network activity from the same sensor, for scale:

![LimaCharlie live feed: processes, FIM hits, network connections streaming in real time](docs/screenshots/limacharlie-live-feed.png)
![LimaCharlie timeline: NEW_PROCESS, NETWORK_CONNECTIONS, CODE_IDENTITY events](docs/screenshots/limacharlie-livefeed-events.png)

**Known gap:** Suricata deliberately has no port-based reverse-shell rule. A real
attacker picks any port, so that's a weak detection by design. The honest layer for
this is the process/network view above, in the EDR, not the network IDS.

---

## Network IDS: Suricata

Two rules, chosen to be ones that actually generalize (no "block port 4444" rules):

```
alert icmp any any -> $HOME_NET any (msg:"LAB ping to Pi"; itype:8; sid:1000001; rev:1;)
alert tcp any any -> $HOME_NET any (msg:"LAB possible port scan"; flags:S; flow:stateless;
  threshold: type both, track by_src, count 20, seconds 10; sid:1000002; rev:1;)
```

Confirmed firing against a real `ping` and a real `nmap -sS` scan from another machine
on the network:

![Terminal: fast.log showing "LAB ping to Pi" and "LAB possible port scan" after a real nmap scan](docs/screenshots/suricata-fastlog-nmap.png)

---

## SIEM: Wazuh

Manager, indexer and dashboard run in Docker on the Windows PC
(`wazuh-docker/single-node`, image `4.14.12-rc1`, started on `4.7.0`, upgraded to match
the Pi agent's version after a hard version-mismatch error). The Pi's agent reports in
continuously:

![Wazuh agent stats for sensor zia: connected, 1376 messages sent, active log sources](docs/screenshots/wazuh-agent-stats.png)

**Caveat:** the reverse-shell test above does **not** show up in Wazuh. That's expected,
not a bug. Wazuh here watches log files and file integrity, not live process/network
activity; that job belongs to LimaCharlie. Wiring Suricata's own alerts into Wazuh is
still open (see To-dos).

---

## Repo layout

| Folder | Contents | Goes to |
|---|---|---|
| `analyzer/` | scanner, filter, dashboard, rules, installer | Pi `~/analyzer` → `/opt/phishlab` |
| `receiver/` | mail receiver + its systemd service | Pi `~/receiver.py`, `/etc/systemd/system/` |
| `cloudflare/` | Worker code, tunnel config example | Cloudflare dashboard, Pi `/etc/cloudflared/config.yml` |
| `configs/` | list of changed system settings | reference |
| `docs/screenshots/` | evidence referenced above | - |

### Deploy / update the analyzer
```powershell
cd "C:\IOT PROJECTS\PI-LAB\analyzer"
scp analyze.py enrich.py rules.yml rules.yar keys.yml scan_filter.py dashboard.py install.sh uninstall.sh zia@192.168.9.45:~/analyzer/
```
On the Pi: `sudo bash ~/analyzer/install.sh`

### Never publish
`keys.yml`, the receiver secret, `cert.pem`, the tunnel `.json`, real captured mail,
malware samples, the dashboard password (`/etc/phishlab/dash.pass` on the Pi).

---

## To-do, honestly

- [ ] Victim VM behind the Pi as gateway, LimaCharlie sensor on it
- [ ] Wire Suricata alerts into the Wazuh dashboard
- [ ] Email/push alerting (nothing notifies you today, you have to open the dashboard)
- [ ] Reserve the Windows PC's LAN IP in the router (agent reconnection breaks if it changes)
- [ ] Move off the Wazuh `rc1` build to a stable release
- [ ] Change the Wazuh and PhishLab default/generated passwords before any wider use
- [ ] Automated backup of the Pi's SD card / Wazuh volumes
- [ ] Confirm `lab-ssh-activity`, `lab-persistence`, `lab-fim`, `lab-tmp-exec` each fire with a fresh screenshot (rules are live, not all individually re-verified after the Wazuh rebuild)

See `11 Testing and SOC/Testing all rules.md` in the Obsidian vault for the exact
command to run and what to check for each rule above, and
`11 Testing and SOC/Incident report template.md` for the write-up format used for the
reverse-shell test (`IR-001`).
