# SIEM Home Lab: Splunk Alert Detection & Incident Investigation

> **Lab project.** Everything here was done on my own devices on my own home network. All "attacks" were harmless simulations I ran myself. Real IP addresses, hostnames, usernames and passwords have been removed or replaced with placeholders.

**Tools:** Splunk Enterprise 10.6 (60-day trial) · Splunk Universal Forwarder · Sysmon · Windows Event Logs · Microsoft Defender · Kali Linux · Windows 11
**Skills:** SIEM log ingestion · SPL detection writing · alert tuning · alert triage · MITRE ATT&CK mapping · incident reporting · dashboards · troubleshooting

---

## Goal

Build a working SIEM from scratch, send real endpoint telemetry to it, write detections for four common attack techniques, trigger them safely, then investigate each alert and write an incident report with evidence, severity, MITRE ATT&CK mapping and recommended next steps, the same workflow a SOC analyst follows.

---

## Lab setup

### Architecture

```mermaid
flowchart LR
    subgraph EP["Windows 11 endpoint (win-lab-01)"]
        A[Windows Security / System logs]
        B[PowerShell Operational log]
        C[Defender Operational log]
        D[Sysmon]
        UF[Splunk Universal Forwarder]
        A --> UF
        B --> UF
        C --> UF
        D --> UF
    end
    subgraph SV["Kali Linux (SPLUNK_SERVER)"]
        S[Splunk Enterprise<br/>indexes: wineventlog, sysmon]
    end
    UF -- "TCP 9997" --> S
    S -- "Web UI :8000" --> AN[Analyst browser]
```

| Component | Role | Details |
|---|---|---|
| Kali Linux | SIEM server | Splunk Enterprise 10.6.2.5, runs as a dedicated non-root `splunk` user, managed by systemd |
| Windows 11 Home laptop | Monitored endpoint | Host name in Splunk set to `win-lab-01` |
| Splunk Universal Forwarder 10.6.2.5 | Log shipping | Sends Windows logs to `<SPLUNK_SERVER>:9997` |
| Sysmon v15.22 | Endpoint telemetry | Process, network, DNS and registry events. Config: [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) |
| Splunk Add-on for Microsoft Windows 12.0.0 | Parsing | Field extraction for Windows Event Logs |
| Splunk Add-on for Sysmon 5.0.1 | Parsing | Field extraction for Sysmon XML events |

### Indexes

| Index | Data | Max size |
|---|---|---|
| `wineventlog` | Security, System, PowerShell/Operational, Windows Defender/Operational | 5 GB |
| `sysmon` | Microsoft-Windows-Sysmon/Operational (XML) | 5 GB |

### Logging enabled on the endpoint

Windows 11 Home has no Group Policy editor, so logging was configured with `auditpol` and the registry. The original audit policy was backed up first (`auditpol /backup`).

| Setting | Value | Why |
|---|---|---|
| Audit Logon | Success and Failure | 4624 / 4625 logon events |
| Audit User Account Management | Success and Failure | 4720 user created, 4726 deleted, etc. |
| Audit Security Group Management | Success | 4732 member added to a local group |
| PowerShell Script Block Logging | Enabled (registry) | 4104 events, which log the **decoded** PowerShell that actually runs |

Forwarder inputs: [`configs/inputs.conf`](configs/inputs.conf) · Forwarder output: [`configs/outputs.conf`](configs/outputs.conf)

### Security habits during setup

- Verified the **SHA-512 hashes** of both Splunk downloads against the vendor's published values.
- Verified Sysmon's **Authenticode signature** (`Status: Valid`, signed by Microsoft Corporation) before installing.
- Ran Splunk as a dedicated **non-root** service account.
- Set the forwarder's host name to a neutral lab name so the real computer name never reached the SIEM.

![Splunk home page after first login](images/siem01-splunk-home.png)

![Custom indexes created for Windows and Sysmon data](images/siem02-indexes.png)

![Data arriving from the endpoint: all five log sources, host win-lab-01](images/siem03-data-arriving.png)

---

## Detections built

Each detection was written in SPL, checked against a baseline first (to avoid false positives on day one), then saved as a **scheduled alert running every 5 minutes**.

| # | Alert | Data source | Event IDs | MITRE ATT&CK | Alert severity |
|---|---|---|---|---|---|
| 1 | Brute Force Failed Logons | Security log | 4625 | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | Medium |
| 2 | User Added to Local Administrators | Security log | 4732 (+4720) | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Create Local Account, [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Additional Local or Domain Groups | High |
| 3 | Encoded PowerShell Command | Sysmon | 1 (+4104) | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell, [T1027.010](https://attack.mitre.org/techniques/T1027/010/) Command Obfuscation | Medium |
| 4 | Malware Detected by Defender | Defender log | 1116, 1117 | Depends on delivery method (see Incident 4) | High |

Full SPL for each detection is in the [`detections/`](detections/) folder.

### Detection 1: Brute Force Failed Logons

```spl
index=wineventlog source="WinEventLog:Security" EventCode=4625 earliest=-15m
| stats count AS failed_attempts, min(_time) AS first_seen, max(_time) AS last_seen, values(Logon_Type) AS logon_type, values(Failure_Reason) AS failure_reason BY user, host
| where failed_attempts >= 5
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
```

- Fires on **5 or more failed logons for one account in 15 minutes**. One or two typos is normal; five in 15 minutes is not.
- **Throttled for 15 minutes per `user`**, so one attack raises one alert instead of three (every 5-minute run would otherwise see the same events again).

### Detection 2: User Added to Local Administrators

```spl
index=wineventlog source="WinEventLog:Security" EventCode=4732 Group_Name="Administrators" earliest=-6m@m latest=-1m@m
| table _time, host, src_user, Group_Name, Security_ID
```

- Every admin-group change should alert **every time**, so throttling doesn't fit here. Instead, each run checks its **own 5-minute slice** (`-6m@m` to `-1m@m`). The slices touch but never overlap, so each event is checked exactly once, with no duplicates and no gaps. The 1-minute offset gives the forwarder time to deliver events before the search runs.

### Detection 3: Encoded PowerShell Command

```spl
index=sysmon EventCode=1 (process_name="powershell.exe" OR process_name="pwsh.exe") earliest=-6m@m latest=-1m@m
| regex CommandLine="(?i)\s[-/](e|ec|en\w*)\s+[A-Za-z0-9+/=]{20,}"
| search NOT parent_process_name IN ("splunkd.exe")
| table _time, host, parent_process_name, process_name, CommandLine
```

- The regex catches `-e`, `-ec`, `-enc`, `-EncodedCommand` and any other shortened form PowerShell accepts (attackers use short forms to dodge simple searches), followed by a long Base64 string, case-insensitive.
- `NOT parent_process_name IN (...)` is the **tuning list** for known-good software. A 24-hour baseline before saving the alert returned **zero** matches, so no legitimate software was excluded beyond the example entry.

### Detection 4: Malware Detected by Defender

```spl
index=wineventlog source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" (EventCode=1116 OR EventCode=1117) earliest=-6m@m latest=-1m@m
| rex "(?m)^\s*Name:\s+(?<threat_name>\S+)"
| rex "(?m)^\s*Path:\s+(?<file_path>[^\r\n]+)"
| rex "(?m)^\s*Action:\s+(?<action_taken>[^\r\n]+)"
| rex "(?m)^\s*Detection Source:\s+(?<detection_source>[^\r\n]+)"
| stats values(EventCode) AS event_codes, values(threat_name) AS threat_name, values(file_path) AS file_path, values(detection_source) AS detection_source, values(action_taken) AS action_taken, min(_time) AS first_seen BY host
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S")
```

- Defender stores its details as text lines, so I wrote my own field extractions with `rex`.

![All triggered alerts](images/siem08-triggered-alerts.png)

---

## Simulations (how each alert was triggered safely)

| # | Simulation | How |
|---|---|---|
| 1 | Password guessing | Created a standard test account (`labuser`), ran 8 wrong passwords 3 seconds apart with PowerShell `Start-Process -Credential`, then one correct password (the "attacker gets in"). Kept below the lockout threshold of 10. |
| 2 | Backdoor admin account | Created `svc-update` (a name chosen to look like a normal service account, as attackers do) and added it to Administrators |
| 3 | Obfuscated PowerShell | Ran `powershell.exe -NoProfile -EncodedCommand <Base64>` from a non-admin shell. The command decodes to a harmless `Write-Output "SIEM lab encoded command test"; Get-Date`. |
| 4 | Malware on disk | Saved the industry-standard **EICAR test file** (harmless; every antivirus is designed to flag it) to `C:\SIEM-Lab-Test\` |

---

## Incident reports

### Severity method

Alert severity is a guess made *before* anyone looks. The final severity is decided *after* investigating, using five questions:

1. **Is it real?** (true positive, false positive, or real-but-harmless: a *benign true positive*)
2. **Did it succeed?**
3. **What privileges were involved?**
4. **Is it contained?**
5. **How far did it spread?**

| Severity | Typical pattern |
|---|---|
| Low | Harmless, or failed with no impact. Document and close. |
| Medium | Suspicious or blocked, but needs follow-up |
| High | Confirmed compromise or privileged change, one host |
| Critical | Confirmed compromise with admin or data access, spreading or still active |

### Summary

| # | Incident | Alert severity | Final severity | Main reason |
|---|---|---|---|---|
| IR-1 | Brute force on `labuser` | Medium | **High** ⬆ | The attacker succeeded |
| IR-2 | New local admin `svc-update` | High | **High** | Admin rights, but never used and contained |
| IR-3 | Encoded PowerShell | Medium | **Low** ⬇ | Harmless content, no follow-on activity |
| IR-4 | EICAR test file | High | **Medium** ⬇ | Contained, but two security control gaps |

---

### IR-1: Brute-force password guessing with successful logon

| Field | Value |
|---|---|
| Alert | SIEM-LAB - Brute Force Failed Logons |
| Host | win-lab-01 |
| Account | labuser (standard user) |
| MITRE ATT&CK | T1110.001 (Brute Force: Password Guessing) |
| Final severity | **High** (raised from Medium) |
| Status | Closed. Account deleted. |

**Summary:** Repeated failed logons against `labuser` triggered the brute-force alert three times on 2026-11-30. In the 18:00 burst, the account was **successfully logged on 44 seconds after the 8th failure**, so this is a confirmed account compromise, not just an attempt.

**Timeline (2026-11-30, EST)**

| Time | Event | Detail |
|---|---|---|
| ~15:15–15:30 | 4625 burst | First test run; alert fired at 15:30 |
| 18:20:44 → 18:21:05 | 8 × 4625 | 8 wrong passwords in **21 seconds** (automated speed). Logon Type 2. "Unknown user name or bad password." |
| **18:21:49** | **4624** | **Successful logon**, Logon Type 2 |
| 18:25 | 🔔 Alert | Medium |
| 18:30, 18:35 | Throttled | Attack still in the window; no duplicate alerts |
| ~18:43 | 8 × 4625 | Second burst (last failure 18:43:30) |
| 18:45 | 🔔 Alert | Medium (throttle had expired, so a new burst raised a new alert) |

**Evidence**
- 16 failed logons (4625) between 18:20:44 and 18:43:30, all Logon Type 2
- 1 successful logon (4624) at 18:21:49
- **No 4740 (account lockout)**: each burst stayed under the policy (10 failures within 10 minutes)

![Brute-force detection results](images/siem04-alert1-bruteforce.png)

**Severity reasoning:** Real attack, and it **succeeded**. Standard privileges and one host keep it from Critical.

**Recommended next steps**
1. Disable the account and reset its password (done: the account was disabled, then deleted).
2. Review everything `labuser` did after 18:21:49 (processes, network connections, file changes).
3. Identify the source of the attempts.
4. **Tuning:** the lockout policy never triggered because the attacker paused between bursts. Consider a lower lockout threshold, and add a second detection that counts failures over a longer window (e.g. 1 hour) to catch slow, spaced-out attacks.
5. Add a correlation detection: "failures followed by a success for the same account."

---

### IR-2: Unauthorized local administrator account created

| Field | Value |
|---|---|
| Alert | SIEM-LAB - User Added to Local Administrators |
| Host | win-lab-01 |
| Account | svc-update |
| Performed by | Primary local admin account (redacted) |
| MITRE ATT&CK | T1136.001 (Create Account: Local Account), T1098.007 (Account Manipulation: Additional Local or Domain Groups) |
| Final severity | **High** (unchanged) |
| Status | Closed. Account disabled, then deleted. |

**Summary:** A new local account named `svc-update` was created and added to **Administrators** 10 seconds later, a classic persistence pattern. The name was chosen to blend in as a service account. The account was **never used** and was disabled about 50 minutes later.

**Timeline (2026-11-30, EST)**

| Time | Event | Detail |
|---|---|---|
| 19:00:43 | 4720, 4722, 4724, 4738 | Account created, enabled, password set, properties changed |
| **19:00:53** | **4732** | **Added to Administrators** |
| 19:05 | 🔔 Alert | High. Fired **once** (no repeat at 19:10 or 19:15, which confirms the non-overlapping window design). |
| 19:20 onward | 4798 (×5) | The account's group memberships were enumerated (verification checks) |
| **19:50:20** | **4725** | **Account disabled** (containment) |
| — | No 4624 | **The account never logged on** |

![New admin account: creation and Administrators group change](images/siem05-alert2-new-admin.png)
*The `src_user` values (the admin account that made the change) are blurred.*

**Severity reasoning:** An unauthorized admin account gives full control of the host, so it stays High. It's not Critical because the account was never used and was contained within an hour.

**Recommended next steps**
1. Disable and remove the account (done).
2. Determine who created it and why. Here, it was the primary admin account, so that account should be investigated for compromise.
3. Check for other persistence: new services, scheduled tasks, Run keys.
4. In production, use an approval process for admin-group changes so legitimate changes can be matched against tickets.

**Investigation note:** a text search for `"svc-update"` found the 4720 but **not the 4732**, because the 4732 event identifies the new member by its **SID**, not its name. In a real investigation, take the SID from the 4720 event and search by SID.

---

### IR-3: Obfuscated (Base64-encoded) PowerShell execution

| Field | Value |
|---|---|
| Alert | SIEM-LAB - Encoded PowerShell Command |
| Host | win-lab-01 |
| Process chain | WindowsTerminal.exe → powershell.exe → powershell.exe (encoded) |
| MITRE ATT&CK | T1059.001 (PowerShell), T1027.010 (Command Obfuscation) |
| Final severity | **Low**, benign true positive (lowered from Medium) |
| Status | Closed |

**Summary:** PowerShell was launched with `-EncodedCommand` and a Base64 string, so its purpose couldn't be read from the command line. **Script Block Logging (4104) recorded the decoded command 250 ms later**: it only printed a line of text and the date. There were no child processes and no network connections afterward.

**Timeline (2026-11-30, EST)**

| Time | Source | Detail |
|---|---|---|
| 19:33:18 | Sysmon 1 | `WindowsTerminal.exe` → `powershell.exe` (interactive shell opened) |
| 19:34:16.384 | Sysmon 1 | `powershell.exe -NoProfile -EncodedCommand VwByAGkA...` (**unreadable**) |
| 19:34:16.634 | PowerShell 4104 | `Write-Output "SIEM lab encoded command test"; Get-Date` (**decoded**) |
| 19:40 | 🔔 Alert | Medium |
| — | Sysmon 3 | **None**: no network connections from PowerShell |

![Encoded command (Sysmon) next to the decoded script block (4104)](images/siem06-alert3-encoded-powershell.png)

**Severity reasoning:** The detection worked correctly, but the decoded content was harmless, ran as a standard user, and caused no follow-on activity. Documented and closed.

**Recommended next steps**
1. Confirm with the user who ran it and why.
2. Keep Script Block Logging enabled on all endpoints. **It defeated the obfuscation in this case.**
3. Watch for suspicious parent processes. `winword.exe`, `excel.exe` or `outlook.exe` → `powershell.exe -enc` would suggest a malicious document or email and would be High.

---

### IR-4: Malware test file detected and quarantined (EICAR)

| Field | Value |
|---|---|
| Alert | SIEM-LAB - Malware Detected by Defender |
| Host | win-lab-01 |
| Threat | Virus:DOS/EICAR_Test_File |
| File | `C:\SIEM-Lab-Test\eicar-test.txt` (68 bytes, SHA-256 `275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F`) |
| MITRE ATT&CK | EICAR is a detection test, not a technique. In a real case, the mapping depends on how the file arrived, e.g. T1105 (Ingress Tool Transfer) or T1204.002 (User Execution: Malicious File). |
| Final severity | **Medium** (lowered from High) |
| Status | Closed. File quarantined, folder removed. |

**Summary:** Microsoft Defender detected the EICAR test file and quarantined it 30 seconds later. However, **real-time protection did not detect the file when it was written**. It was found only by an on-demand scan (Detection Source: *System*, not *Real-Time Protection*). Sysmon also had **no record of which program created the file**.

**Timeline (2026-12-01, EST)**

| Time | Event | Detail |
|---|---|---|
| ~16:45 | File written | `eicar-test.txt` saved with Notepad. **No detection.** |
| ~16:59 | On-demand scan | `Start-MpScan -ScanType CustomScan` on the folder |
| 16:59:31.670 | **1116** | Malware detected: `Virus:DOS/EICAR_Test_File` |
| 17:00:01.793 | **1117** | Action: **Quarantine**. Action Status: No additional actions required |
| 17:05:01 | 🔔 Alert | High |
| — | Sysmon 11 | **None**: file creation not captured |

![Defender detection and quarantine](images/siem07-alert4-eicar.png)

**Severity reasoning:** The file was contained and never executed, so it's not High. But two **control gaps** need follow-up, so it's not Low.

**Recommended next steps**
1. Confirm the quarantine and that the file is gone (done).
2. **Investigate the real-time protection gap:** check Defender's real-time settings, exclusions and policy.
3. **Close the visibility gap:** the Sysmon config only logs file creation for selected paths and file types. Add rules for user-writable folders so the creating process is recorded.
4. In a real case, find the delivery path (download, email, USB) and scan other hosts for the same file hash.

---

## Dashboard

A four-panel SOC overview built in Splunk Dashboard Studio:

| Panel | Type | Purpose |
|---|---|---|
| Alerts fired (7 days) | Single value | Alert volume KPI |
| Alerts by detection | Bar chart | Which detections fire most |
| Failed logons (4625) over time | Column chart | Spot brute-force spikes |
| Log volume by source | Table | **Ingestion health**: a source dropping to zero means a blind spot |

![SIEM-LAB SOC Overview dashboard](images/siem09-soc-dashboard.png)

<details>
<summary>Dashboard searches</summary>

```spl
index=_audit action="alert_fired" ss_name="SIEM-LAB*" earliest=-7d
| stats count AS "Alerts fired (7 days)"
```

```spl
index=_audit action="alert_fired" ss_name="SIEM-LAB*" earliest=-7d
| stats count AS alerts_fired BY ss_name
| sort - alerts_fired
```

```spl
index=wineventlog source="WinEventLog:Security" EventCode=4625 earliest=-7d
| timechart span=30m count AS failed_logons
```

```spl
(index=wineventlog OR index=sysmon) earliest=-7d
| stats count AS events BY index, sourcetype
| sort - events
```

</details>

---

## Troubleshooting

### 1. Sysmon logs not reaching Splunk (`errorCode=5`)

- **Symptom:** All Windows logs arrived except Sysmon.
- **Evidence:** The forwarder's `splunkd.log` showed `unable to subscribe to Windows Event Log channel 'Microsoft-Windows-Sysmon/Operational': errorCode=5`. Windows error 5 = **ACCESS_DENIED**. The forwarder service runs as the low-privilege virtual account `NT SERVICE\SplunkForwarder`.
- **Fix (least privilege):** added that account to the built-in **Event Log Readers** group instead of running the forwarder as SYSTEM.
- **Verified:** the `sysmon` index started receiving events.

### 2. Encoded PowerShell alert "didn't fire"

- Worked through the chain one link at a time: **data → detection logic → scheduling**. A raw search confirmed Sysmon had the event, the detection logic matched it, and the scheduler log confirmed the alert ran. The alert had fired; the **Triggered Alerts page doesn't refresh by itself**.

### 3. Defender `action_taken` field was empty

- Assumed the line said `Action Name:`. Pulled the real lines from the raw event with `rex max_match=10` and found Defender writes **`Action: Quarantine`**. Fixed the `rex`, and also extracted `Detection Source`, which revealed the real-time protection gap in IR-4.

### 4. EICAR file not detected

- Worked from the endpoint outward: the file was still on disk and the Defender log had no new 1116. The file's **SHA-256 matched the official EICAR hash**, so the content was correct. An on-demand scan detected it, which confirmed the gap was in real-time protection, not in the SIEM.

### 5. Triggered Alerts showed 5 alerts, the audit log showed 6

- `index=_audit action="alert_fired"` listed an extra brute-force alert from the first test run. **Splunk removes Triggered Alerts entries after 24 hours by default**, while `_audit` keeps the permanent record. For metrics and reporting, use `_audit`.

### 6. A password was typed into a command and logged

- During testing, a password was mistakenly typed into a command argument (`Get-Credential -Message`). Because Script Block Logging was on, **it was recorded in a 4104 event and sent to the SIEM**, and it was also saved in the local PowerShell history.
- **Response:** rotated the password immediately (making the logged value worthless), removed the line from PowerShell history, and rebuilt the test so passwords are typed once into a secure prompt and reused from memory.
- **Lesson:** command-line and script logging captures any secret typed into a command. Never put credentials in command arguments, and treat logs as sensitive data.

---

## Lessons learned

- **Build the detection before the attack, then watch it fire.** That's the only way to know it works.
- **Baseline before alerting.** A 24-hour check before saving each alert prevents false positives on day one.
- **Detection design choices matter:** throttling suits repeated noisy events (brute force); non-overlapping time windows suit rare events that must alert every time (admin changes).
- **Script Block Logging defeats PowerShell obfuscation.** The encoded command was unreadable in the process log but fully visible in 4104.
- **Alert severity is a starting guess; the analyst's severity is a decision.** Two of four incidents were downgraded and one was upgraded after investigation.
- **Know what your logs can't see.** The Sysmon config didn't record the EICAR file's creator. Naming that gap is part of the finding.
- **Use `source`, not `sourcetype`, for stable searches.** The Windows add-on renamed the sourcetype of new data, but `source` never changed.

### Hardening I would do next

| Item | Why |
|---|---|
| Enable HTTPS on the Splunk web interface | It currently uses plain HTTP, which is acceptable only on an isolated lab network |
| Restrict ports 8000 / 8089 / 9997 with firewall rules | They currently listen on all interfaces |
| Give the SIEM server a static IP or DHCP reservation | The forwarder points at an IP address that could change |
| Tune the Sysmon config for file creation in user-writable folders | Closes the IR-4 visibility gap |
| Add a long-window brute-force detection | Catches slow attacks that stay under the lockout policy |

---

## Cleanup and rollback

**Done after the lab:**
- [x] Deleted `labuser` and `svc-update` (two 4726 events confirmed in Splunk)
- [x] Deleted the `labuser` profile folder
- [x] Deleted `C:\SIEM-Lab-Test` (EICAR file already quarantined)

**Full teardown (rollback plan for every change made):**

| Change | Rollback (Admin PowerShell unless noted) |
|---|---|
| Audit policy | `auditpol /restore /file:"<backup>.csv"` |
| Script Block Logging | `Remove-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Recurse` |
| Event Log Readers membership | `Remove-LocalGroupMember -Group "Event Log Readers" -Member "NT SERVICE\SplunkForwarder"` |
| Sysmon | `Sysmon64.exe -u` |
| Universal Forwarder | Settings → Apps → Installed apps → UniversalForwarder → Uninstall |
| Splunk on Kali | `sudo systemctl stop Splunkd && sudo systemctl disable Splunkd` |

---

## Repository layout

```
SIEM-HOME-LAB/
├── README.md                ← this note
├── images/                  ← siem01 to siem09 screenshots
├── configs/
│   ├── inputs.conf          ← forwarder inputs (sanitized)
│   └── outputs.conf         ← forwarder output (server IP replaced)
└── detections/
    ├── 01-brute-force-failed-logons.spl
    ├── 02-user-added-to-local-admins.spl
    ├── 03-encoded-powershell.spl
    ├── 04-malware-detected-defender.spl
    └── investigation-searches.spl
```

---

## Publishing checklist

- [x] Removed passwords, tokens and secrets
- [x] Replaced the real server IP with `<SPLUNK_SERVER>`
- [x] Endpoint shown only as `win-lab-01` (real computer name never sent to the SIEM)
- [x] Real Windows usernames blurred in screenshots and written as "primary local admin account (redacted)"
- [x] File paths in evidence avoid the user profile folder
- [x] Address bars blurred or cropped in every screenshot
- [x] Clearly labeled as a lab project on my own devices
- [x] Added setup files (sanitized configs and SPL) so others can reproduce it
