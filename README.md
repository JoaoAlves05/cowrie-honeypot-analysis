# Cowrie Honeypot Analysis

A medium-interaction SSH honeypot deployed on Oracle Cloud to collect and analyse real-world attack data (credentials, commands, malware) from automated attackers.

> 🚧 Work in progress: data collection started in December 2026.

## Goals
- Deploy and harden an internet-facing honeypot safely
- Collect attack data for 2–3 months
- Analyse attacker behaviour: credentials tried, commands run, malware downloaded, origin of attacks
- Map observed techniques to MITRE ATT&CK

## Architecture
- **Cloud:** Oracle Cloud Infrastructure (Always Free), EU region
- **OS:** Ubuntu 24.04 LTS
- **Honeypot:** [Cowrie](https://github.com/cowrie/cowrie), listening on port 22, running as an unprivileged user (authbind)
- **Admin access:** real SSH moved to a non-standard port, key-only authentication, root login disabled

## Repository structure
- `docs/` – setup notes and project journal
- `analysis/` – scripts and notebooks for log analysis (coming soon)
- `report/` – findings and write-up (coming soon)

## Ethics & privacy
- The honeypot never attacks or scans other systems
- Attacker IPs are aggregated or anonymised in any published results
- No infrastructure details (IPs, keys) are published
