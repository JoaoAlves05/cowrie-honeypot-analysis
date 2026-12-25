# Project Journal

Chronological log of decisions, problems and fixes. Findings are published separately in `report/` after the data collection period.

## 2026-12-17/18 – Infrastructure and hardening

### Cloud and VM
- Oracle Cloud Always Free had no capacity in my region, so I moved to Azure for Students (no cost, no credit card).
- The student subscription restricts deployments to a few regions. I chose Denmark East after checking with `az vm list-skus` which free-tier VM sizes were actually available to my subscription.
- VM: `Standard_B2ats_v2`, Ubuntu 24.04 LTS, created with `az vm create` so the setup is reproducible.
- No managed identity and no Entra ID login: a compromised VM has no permissions in the Azure account.
- Boot diagnostics enabled, so the Serial Console is available for emergency access.

### Hardening
- Admin SSH moved off port 22 (reserved for the honeypot) to a non-standard port.
- Key-only authentication, `PermitRootLogin no`, `MaxAuthTries 3`.
- The Azure Network Security Group is the only firewall: only the honeypot ports and the admin port are open.
- Tested the new admin port in a second session before closing the first one, to avoid a lockout.
- Confirmed that automatic security updates (`unattended-upgrades`) are enabled.

### Issues
- The admin port timed out from one network but was reachable from Azure Cloud Shell, which isolated the cause to outbound port filtering on the client side rather than the VM or its firewall.
- **Decision:** keep the non-standard admin port. Moving admin SSH to 443 would add exposure and log noise for convenience only.

## 2026-12-18 – Cowrie deployment

- Installed Cowrie with `pip` in a Python virtual environment, under a dedicated `cowrie` user with no password and no `sudo` rights.
- Exposed SSH (22) and Telnet (23) through `authbind`, so the service never needs root privileges.
- Set a fake hostname. Note: Cowrie's emulated filesystem identifies as Debian, while the host runs Ubuntu.
- Configured automatic start after reboot with a `@reboot` cron entry, verified with a real reboot.
- Validated the deployment by connecting to it myself. The test source IP is excluded from all analysis.
- Observation: my SSH client automatically offered a public key to the honeypot before password authentication, and Cowrie logged it. Connecting to an unknown server can disclose client identity.

## 2026-12-18/19 – Analysis environment and tooling

- **Resource issue:** VS Code Remote-SSH used over 50% of the VM's 1 GB of RAM and made it unresponsive (diagnosed with `free` and `ps`). Remediation: added 2 GB of swap, and moved development to my workstation, copying files with `scp`.
- **Least privilege:** my admin user reads the Cowrie logs through membership of the `cowrie` group. The analysis code lives outside the honeypot user's home directory.
- **Credential hygiene:** the repository exists only on my workstation. The VM holds no GitHub credentials.
- **Line endings:** added `.gitattributes` to enforce LF, since the code is developed on Windows and runs on Linux.
- Built `cowrie-analyze` v1.0 (`analysis/`): summary statistics, per-IP and per-session investigation, campaign grouping, IOC export, HTML report and an initial MITRE ATT&CK mapping.

## Open questions (to investigate with more data)

- How concentrated is the traffic over time? Do a few networks generate most connections?
- Which malware families do the captured binaries belong to? (Verify hashes with VirusTotal before drawing conclusions.)
- Are sessions with identical timing from the same sources a single bot using parallel connections?
- How should campaigns be grouped when bots vary their command sequences? (Exact matching splits them.)
