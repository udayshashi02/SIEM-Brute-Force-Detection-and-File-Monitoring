# SIEM Brute-Force Detection & File Integrity Monitoring

A home-lab SIEM project built with **Wazuh** to detect SSH brute-force
attacks and unauthorized file changes, including a custom correlation
rule and a full incident report.

## Lab Architecture

- **Wazuh Manager**: Wazuh OVA, v4.14.10 (VM) — 172.20.10.4
- **Attacker**: Kali Linux (VM) running Hydra — 172.20.10.2
- **Target**: physical Windows host laptop running OpenSSH Server + Wazuh agent — 172.20.10.3 (not a VM — the host laptop was also used to browse the Wazuh dashboard)
- Network: VMware host-only network, lab subnet 172.20.10.0/28

![Architecture Diagram](architecture/network-diagram.png)

## What This Project Demonstrates

- Deploying and configuring a Wazuh manager + Windows agent
- Enabling File Integrity Monitoring (FIM) on critical files and
  registry keys, including live add/delete detection
- Simulating a real SSH brute-force attack using Hydra
- Writing a custom Wazuh correlation rule to detect the brute-force
  pattern (3+ failures from one source within 60 seconds)
- Analyzing Windows Security Event Logs (4625/4624) for authentication
  activity
- Identifying and documenting a real logging limitation (missing
  source IP on OpenSSH-on-Windows auth events) rather than glossing
  over it
- Writing a full incident timeline, triage reasoning, and recommended
  analyst response

## Detection Rule

Full file: [`detection-rules/local_rules.xml`](detection-rules/local_rules.xml)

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

- 53 correlated brute-force alerts (Rule 100100, Level 10) over a
  ~14-minute window
- Successful login detected immediately after (Rule 60200)
- File Integrity Monitoring confirmed real-time file add/delete and
  registry key changes

## Incident Report

Full write-up: [`incident-report/brute-force-incident-report.md`](incident-report/brute-force-incident-report.md)

## Key Finding / Limitation Documented

Windows Security auditing (Event IDs 4625/4624) does not capture the
source IP for OpenSSH-based network logons on Windows — a known gap in
how OpenSSH-on-Windows populates native Windows audit fields. This is
documented as an analyst caveat in the incident report, along with a
recommendation to ingest OpenSSH's own operational log for full IP
attribution in future detections.

## Tools Used

Wazuh 4.14, Kali Linux, Hydra, Windows 10/11, VMware Workstation

## Repo Structure

```
.
├── README.md
├── architecture/
│   └── network-diagram.png
├── detection-rules/
│   └── local_rules.xml
├── screenshots/
│   └── (dashboard and alert screenshots)
└── incident-report/
    └── brute-force-incident-report.md
```
