# SSH Brute Force & Privilege Escalation Runbook
mitre_tactic: Privilege Escalation

## Detection Signals
Look for multiple failed SSH authentication attempts followed by a successful login and unexpected `sudo` or root shell execution (`sudo su`, `sudo /bin/bash`) on production hosts.

## Containment Steps
1. Isolate or restrict network access on the affected host (`web-prod-02`) if active root shell or lateral movement is observed.
2. Block or rate-limit suspicious external source IPs at the edge firewall/security group.
3. Rotate credentials and revoke active sessions or SSH keys for the compromised account.

## Evidence & Escalation
Collect authentication logs, `sudo` command history, and recent outbound network connections. Escalate to Incident Response immediately if privilege escalation occurs on a production server.
