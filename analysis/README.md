# cowrie-analyze

A command-line tool to analyse the JSON logs of a [Cowrie](https://github.com/cowrie/cowrie) SSH/Telnet honeypot: who attacks, with which credentials, what they run, which malware they drop, and how it maps to MITRE ATT&CK.

- **Zero dependencies**: Python 3.11+ standard library only.
- **Read-only and safe**: never executes or unpacks captured files. It reads only the first 64 bytes of each file to identify its type. All attacker-controlled text is HTML-escaped in reports, and the report carries a Content-Security-Policy that blocks scripts.
- **Light**: streams the logs line by line. About 360,000 events take ~4 s and under 100 MB of RAM.

## Features

| Subcommand | What it does |
|---|---|
| `summary` (default) | Overview: events, timeline, protocols, top IPs and /24 subnets, usernames, passwords, credential pairs, commands, ATT&CK techniques, bot-vs-human behaviour, campaigns, captured files, proxy attempts, SSH client fingerprints |
| `ip <address>` | Everything one source IP did: sessions, credentials, commands, techniques, files, proxy attempts |
| `session <id>` | Rebuilds one session as a readable timeline (a unique prefix of the id is enough) |
| `campaigns` | Groups sessions that ran exactly the same command sequence, often the same bot across many IPs |
| `iocs` | Exports indicators (IPs, URLs, SHA-256 hashes, proxy destinations) as txt, CSV or JSON |
| `report` | Writes a self-contained HTML report with charts (light and dark mode, no JavaScript) |

Filters available on every subcommand: `--since`, `--until` (e.g. `24h`, `7d`, `2026-12-20`), `--protocol ssh|telnet`, `--exclude-ip IP/NET` (repeatable), `--top N`, `--anonymize`, `--enrich`.

## Install on the honeypot VM

The tool runs as your admin user, which only needs **read** access to Cowrie's files:

```bash
sudo usermod -aG cowrie azureuser   # then log out and back in; check with: id
```

Copy the folder from your PC (PowerShell):

```powershell
scp -r analysis honeypot:~/
```

Run it on the VM:

```bash
python3 ~/analysis/analyze.py --help
python3 ~/analysis/analyze.py
```

Optional shortcut, so you can just type `cowrie-analyze`:

```bash
echo "alias cowrie-analyze='python3 ~/analysis/analyze.py'" >> ~/.bashrc && source ~/.bashrc
```

Optional config file: `cp ~/analysis/config.example.toml ~/.config/cowrie-analyze.toml` and add your own test IPs to `exclude_ips`.

## Examples

```bash
analyze.py                                   # full summary
analyze.py --since 24h --sections ips,credentials
analyze.py --protocol telnet --sections commands,attack
analyze.py ip 198.51.100.10                  # investigate an attacker
analyze.py session 41cf6770                  # replay a session as a timeline
analyze.py campaigns --min-sessions 5
analyze.py iocs --format csv -o iocs.csv
analyze.py report -o report.html --anonymize # safe to publish
analyze.py summary --json > summary.json     # for other tools
```

Copy a report to your PC to open it in a browser:

```powershell
scp honeypot:~/report.html .
```

## Enrichment (optional)

`--enrich` adds context to the top IPs and captured files. Results are cached for 7 days.

| Source | What it adds | Needs |
|---|---|---|
| ip-api.com | Country, ASN, ISP | nothing (free, but plain HTTP and non-commercial use only) |
| AbuseIPDB | Abuse confidence score, number of reports | `ABUSEIPDB_API_KEY` |
| VirusTotal | Detections and suggested malware family | `VT_API_KEY` (the free API allows 4 requests/min, so the tool waits between calls) |

```bash
export VT_API_KEY="..."            # never put keys in code, config files or Git
export ABUSEIPDB_API_KEY="..."
analyze.py --enrich --sections ips,downloads
```

Lookups are by hash or IP only. Captured files are never uploaded anywhere.

## MITRE ATT&CK mapping

Techniques are assigned per session from command patterns and event types. This is automatic and approximate, so review it before quoting.

| Technique | Detected from |
|---|---|
| T1110.001 Brute Force: Password Guessing | any login attempt |
| T1082 System Information Discovery | `uname`, `/proc/cpuinfo`, `/proc/self/exe`, `lscpu`, `free`, … |
| T1033 System Owner/User Discovery | `whoami`, `id`, `w` |
| T1087.001 Account Discovery: Local Account | `/etc/passwd`, `/etc/shadow` |
| T1057 Process Discovery | `ps`, `top` |
| T1016 System Network Configuration Discovery | `ifconfig`, `ip addr`, `netstat`, `/proc/net/` |
| T1059.004 Unix Shell | escaping restricted shells: `enable`, `system`, `shell`, `sh` |
| T1497.001 Sandbox Evasion: System Checks | `busybox` probes (honeypot/device checks) |
| T1105 Ingress Tool Transfer | `wget`, `curl`, `tftp`, `ftpget`, `nc` |
| T1222.002 Permissions Modification | `chmod`, `chattr` |
| T1053.003 Cron | `crontab`, `/etc/cron` |
| T1098.004 SSH Authorized Keys | `authorized_keys` |
| T1098 Account Manipulation | `passwd`, `chpasswd`, `useradd` |
| T1070.003 Clear Command History | `history -c`, `HISTFILE` |
| T1070.004 File Deletion | `rm -f` |
| T1496 Resource Hijacking | miner names, `stratum+tcp` |
| T1090 Proxy | SSH `direct-tcpip` tunnel requests |

## Notes and limitations

- Cowrie accepts most passwords on purpose, so `login.success` does not mean a real compromise. Credential statistics count every attempt.
- The bot-vs-human verdict is a heuristic based on the median time between commands (under 1 s means automated, 3 s or more means likely human).
- Campaigns require an identical command sequence. Bots that insert random strings into commands are counted as separate campaigns.
- In `direct-tcpip` events Cowrie reports the requested destination in `dst_ip`/`dst_port`. The attacker is taken from the session's connect event.
- `--anonymize` masks the host part of source IPs (`203.0.113.x`). Use it before publishing anything: IP addresses are personal data under the GDPR.

## Tests

The tests use a small synthetic log in `tests/data/` that contains documentation IP ranges only and harmless fake files.

```bash
pip install pytest
python3 -m pytest -q
```
