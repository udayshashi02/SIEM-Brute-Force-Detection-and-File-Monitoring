# Incident Report: SSH Brute-Force Attack Against Lab Host "UDAY"

**Analyst:** Uday Shirke
**Date of Incident:** 13 December 2026
**SIEM Platform:** Wazuh 4.14.10
**Severity (final assessment):** High

---

## 1. Summary

A simulated SSH brute-force attack was launched from a Kali Linux VM
(172.20.10.2) against a Windows target VM "UDAY" (172.20.10.3) running
OpenSSH Server. A custom Wazuh correlation rule detected the sustained
authentication failures in real time, and a successful login to the
targeted account occurred shortly after the attack began.

## 2. Environment

| Component | Detail |
|---|---|
| Wazuh Manager | 172.20.10.4, Wazuh 4.14.10 OVA (VM) |
| Target host | Physical Windows host laptop "UDAY", 172.20.10.3, OpenSSH Server + Wazuh agent (not a VM — same machine also used to access the Wazuh dashboard) |
| Attacker host | Kali Linux (VM), 172.20.10.2, Hydra v9.5 |
| Target account | `uday` (local Windows account) |
| Attack tool | THC-Hydra, SSH module |
| Network | Lab subnet, VMware host-only network |

## 3. Timeline

| Time (UTC+05:30) | Event | Source |
|---|---|---|
| 14:57:09 | First brute-force correlation alert fires | Wazuh Rule 100100 (Level 10) |
| 14:57:09 – 15:11:28 | 53 correlated brute-force alerts, continuous failed SSH logins against account `uday` | Wazuh Rule 100100 |
| 15:11:28.985 | Successful logon to account `uday`, logon type 8 (NetworkCleartext), via `sshd.exe` | Wazuh Rule 60200 / Windows Event ID 4624 |
| 15:11:28 | Hydra reports: `1 of 1 target completed, 1 valid password found` | Attacker-side tool output |

Total attack duration: approximately **14 minutes** from first detected
failure to successful authentication.

## 4. Detection Logic

A custom correlation rule was written and deployed to
`/var/ossec/etc/rules/local_rules.xml`:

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

This rule fires when the underlying single-event rule `60122` ("Logon
Failure - Unknown user or bad password") occurs 3 or more times within a
60-second sliding window. During the attack window, this condition was
met repeatedly, producing 53 separate Level 10 alerts as the attack
continued.

## 5. Evidence

### 5.1 Failed authentication event (Windows Event ID 4625)

```
Account For Which Logon Failed: uday
Failure Reason: Unknown user name or bad password.
Status: 0xC000006D   Sub Status: 0xC000006A
Logon Type: 8
Caller Process Name: C:\Windows\System32\OpenSSH\sshd.exe
Source Network Address: -
```

### 5.2 Successful authentication event (Windows Event ID 4624)

```
New Logon - Account Name: uday
Logon Type: 8
Process Name: C:\Windows\System32\OpenSSH\sshd.exe
Source Network Address: -
Rule: 60200 - IIS NetworkCleartext Logon Success (Level 3)
```

### 5.3 Attacker-side confirmation (Hydra output)

```
[22][ssh] host: 172.20.10.3   login: uday   password: <redacted>
1 of 1 target successfully completed, 1 valid password found
```

## 6. Triage Decisions

- **Why this was classified as malicious and not a benign user error:**
  53 failed logins against a single account within a 14-minute window,
  arriving at machine speed (multiple failures per second), is not
  consistent with normal human login behavior (occasional typos,
  seconds-to-minutes apart). The volume and cadence match an automated
  credential-guessing tool.
- **Why severity was raised to High despite individual events being
  Level 5 (single failure) or Level 3 (successful login):** Neither
  event is notable in isolation. The correlation rule (Level 10) is
  what elevates this from routine noise to an actionable alert, and
  the close timing between the last correlated failure and the
  successful login is the basis for treating the subsequent login as
  suspicious.

## 7. Known Limitation / Analyst Caveat

Windows Security auditing (Event IDs 4625 and 4624) did **not** capture
the source IP address for these OpenSSH-based network logons — the
`Source Network Address` field was blank (`-`) on every event, a
documented gap in how OpenSSH-on-Windows populates native Windows audit
fields. As a result:

- Source IP attribution for the successful login event could not be
  confirmed through Windows Security logs alone.
- The link between the brute-force alerts and the successful login is
  based on **timing and account-name correlation**, not a verified
  IP match, and should be treated as a strong indicator rather than
  definitive proof in a real investigation.

**Recommendation:** Configure Wazuh to additionally ingest OpenSSH's own
operational log (or the `sshd` text log, where available), which does
record source IP per attempt (e.g. `Failed password for uday from
172.20.10.2 port 54321 ssh2`). This closes the attribution gap and
would allow a future correlation rule to confirm IP continuity between
the failed and successful attempts.

## 8. Recommended Analyst Response

1. Force an immediate password reset on the `uday` account.
2. Block the source IP at the host firewall or network boundary.
3. Review the account's recent activity for signs of post-compromise
   action (new sessions, file access, privilege use).
4. Enable account lockout policy or fail2ban-equivalent control for
   repeated SSH failures to reduce exposure to the same attack pattern.
5. Deploy the OpenSSH operational log ingestion described above to
   close the source-IP attribution gap for future incidents.
6. Consider enabling MFA for SSH access where supported, since
   password-only authentication was the single control that failed here.

## 9. MITRE ATT&CK Mapping

| Technique | ID |
|---|---|
| Brute Force: Password Guessing | T1110.001 |
