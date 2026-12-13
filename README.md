# SIEM-Brute-Force-Detection-and-File-Monitoring
Home-lab SIEM project using Wazuh to detect SSH brute-force attacks and file tampering, with custom correlation rules and a full incident report.
# SIEM Brute-Force Detection & File Integrity Monitoring

A home-lab SIEM project built with **Wazuh** to detect SSH brute-force attacks
and unauthorized file changes, with custom correlation rules and a full
incident report.

## Lab Architecture
- **Wazuh Manager**: CentOS-based Wazuh OVA (v4.14.10)
- **Target**: Windows 10/11 VM running OpenSSH Server + Wazuh agent
- **Attacker**: Kali Linux VM running Hydra
- Network: Bridged adapter, isolated lab subnet (172.20.10.0/28)

![Architecture Diagram](architecture/network-diagram.png)

## What This Project Demonstrates
- Deploying and configuring Wazuh manager + Windows agent
- Enabling File Integrity Monitoring (FIM) on critical paths
- Simulating a real SSH brute-force attack using Hydra
- Writing a custom Wazuh correlation rule to detect brute-force patterns
- Analyzing Windows Security Event Logs (4625/4624) for authentication activity
- Documenting a full incident timeline and triage decisions

## Detection Rule

See [`detection-rules/local_rules.xml`](detection-rules/local_rules.xml)

```xml
<rule id="100100" level="10" frequency="3" timeframe="60">
  <if_matched_sid>60122</if_matched_sid>
  <description>Multiple authentication failures from same source - possible brute force attack</description>
  <mitre>
    <id>T1110.001</id>
  </mitre>
  <group>authentication_failures,brute_force,</group>
</rule>
```

## Attack Simulation

```bash
hydra -l uday -P ~/test.txt -t 4 -W 5 ssh://172.20.10.3
```

## Results
- 53 correlated brute-force alerts (Rule 100100, Level 10) over ~14 minutes
- Successful login detected immediately after (Rule 60200)
- File Integrity Monitoring confirmed file add/delete/registry changes in real time

## Incident Report

Full write-up: [`incident-report/brute-force-incident-report.md`](incident-report/brute-force-incident-report.md)

## Key Learning / Limitation Found
Windows Security auditing (Event ID 4625/4624) does not capture source IP
for OpenSSH-based network logons — a documented OpenSSH-on-Windows logging
gap. Noted as an analyst caveat in the incident report, with a recommendation
to enable OpenSSH's own operational log ingestion for full IP attribution.

## Tools Used
Wazuh 4.14, Kali Linux, Hydra, Windows 10/11, VMware Workstation
