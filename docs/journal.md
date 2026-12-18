# Project Journal

## 2026-12-17/18 – Infrastructure & hardening

### Cloud and VM
- Oracle Always Free had no capacity in my region, so I switched to Azure for Students (free, no credit card).
- The student subscription only allows a few regions; picked Denmark East after checking with `az vm list-skus` which free-tier sizes were actually available.
- VM: Standard_B2ats_v2, Ubuntu 24.04 LTS. Created with `az vm create` so the setup is reproducible.
- No managed identity and no Entra ID login: if the VM is ever compromised, it has no permissions in my Azure account.
- Boot diagnostics enabled, so the Serial Console is available as an emergency way in.

### Hardening
- Admin SSH moved off port 22 (which will be used by Cowrie) to a non-standard port.
- Key-only authentication, `PermitRootLogin no`, `MaxAuthTries 3`.
- The Azure NSG is the only firewall: only the honeypot port and the admin port are open.
- Tested the new admin port in a second session before closing the first one.
- Automatic security updates (unattended-upgrades) confirmed enabled.

### Issues
- The admin port timed out from eduroam but was open when tested from Azure Cloud Shell, so the university network blocks uncommon outbound ports. Works from mobile data. Plan: move admin SSH to 443.

### Next
- Install Cowrie on port 22 with authbind, running as an unprivileged user.
