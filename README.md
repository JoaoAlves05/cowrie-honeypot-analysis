# Cowrie Honeypot Analysis

Deployment, hardening and analysis of an internet-facing SSH/Telnet honeypot, built to study real-world automated attacks and to practise threat analysis and incident response workflows.

**Status:** data collection in progress (since December 2026). Findings will be published in this repository once the collection period ends.

## Overview

- A medium-interaction honeypot ([Cowrie](https://github.com/cowrie/cowrie)) exposes SSH and Telnet on a cloud virtual machine.
- It records authentication attempts, commands, file transfers and tunnelling requests, without giving attackers access to the real system.
- A purpose-built analysis tool, [**cowrie-analyze**](analysis/), turns the raw logs into summaries, per-source and per-session investigations, campaign groupings, MITRE ATT&CK mappings, IOC exports and HTML reports.

## Architecture

| Component | Choice | Rationale |
|---|---|---|
| Hosting | Microsoft Azure (Azure for Students), EU region | No cost; collected data stays within the EU (GDPR) |
| Operating system | Ubuntu 24.04 LTS, 2 vCPU, 1 GB RAM + 2 GB swap | Long-term support; automatic security updates enabled |
| Honeypot | Cowrie on ports 22 and 23, unprivileged user, `authbind` | The service never runs as root, which limits the impact of an emulation escape |
| Administration | SSH on a non-standard port, key-only, root login disabled, `MaxAuthTries 3` | Separates management traffic from attacker traffic |
| Network | Azure Network Security Group: honeypot ports and the admin port only | One minimal, centrally managed firewall |
| Cloud identity | No managed identity, no Entra ID login | A compromised VM has no access to the cloud account |
| Analysis | Separate admin user with read-only access to the logs (group membership) | Least privilege; captured files are never executed |

## Methodology

1. **Collection:** two to three months of continuous logging.
2. **Analysis:** credentials, command sequences, session behaviour, campaigns and attacker infrastructure, using `cowrie-analyze`.
3. **Enrichment:** GeoIP/ASN, AbuseIPDB reputation and VirusTotal lookups of captured file hashes.
4. **Malware triage:** static identification only (file type, architecture, strings). Samples are never executed.
5. **Mapping:** observed behaviour mapped to MITRE ATT&CK techniques.
6. **Reporting:** an anonymised write-up and HTML report.

## Repository structure

| Path | Contents |
|---|---|
| [`analysis/`](analysis/) | `cowrie-analyze`: the log analysis CLI, with tests and documentation |
| [`docs/`](docs/) | Setup notes and the project journal |
| `report/` | Findings and final write-up (after the collection period) |

## Safety and ethics

- The honeypot is passive: it never attacks, scans or relays traffic to other systems.
- Captured malware is never stored in this repository. Only hashes are published.
- Source IP addresses are aggregated or anonymised in any published result.
- No infrastructure identifiers (IP addresses, keys, hostnames) are published.
- The honeypot VM holds no credentials for any other system, including this repository.

## Roadmap

- [x] Infrastructure provisioning and hardening
- [x] Cowrie deployment (SSH and Telnet) with automatic start
- [x] `cowrie-analyze` v1.0: summary, investigation, campaigns, IOC export, HTML report
- [ ] `cowrie-analyze` v1.1: similarity-based campaign grouping and decoding of obfuscated commands
- [ ] Enrichment and static malware triage
- [ ] Detection rules (YARA and Sigma)
- [ ] Final report and write-up
