# Project Journal

## 2026-12-16
- Chose Oracle Cloud Always Free: no cost, legitimate provider. Rejected an anonymous "free VPS" site (no operator info, suspicious redirects).
- Region: Spain Central (Madrid). Closest to me, EU (simpler GDPR handling of attacker IPs), less capacity contention than Frankfurt.
- Generated a dedicated ed25519 SSH key for this project only.
- Plan: real SSH on a non-standard port; Cowrie on port 22 via authbind (avoids extra iptables NAT rules on OCI).
