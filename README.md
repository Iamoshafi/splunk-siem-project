# SIEM Detection Lab with Splunk

A hands-on Splunk project demonstrating log ingestion, SPL-based detection queries, and automated alert creation using a Linux authentication log dataset.

## Background
This project extends my SOC Log Analyzer (Python-based detection engine) into an industry-standard SIEM environment. The same detection logic I built from scratch in Python — brute-force detection, compromise identification, off-hours login flagging — is reimplemented here in SPL (Search Processing Language), demonstrating how detection rules translate from code to real-world enterprise tooling.

## Environment
- Splunk Enterprise (free license, 500MB/day)
- Dataset: Synthetic Linux auth.log containing simulated attack scenarios (brute-force, account compromise, off-hours access, sensitive file access)

## Detection Queries

### 1. Failed Login Count by IP
Identifies IPs with multiple failed SSH login attempts.

source="auth.log" "Failed password"
| rex field=_raw "from (?P<src_ip>\d+.\d+.\d+.\d+)"
| stats count by src_ip
| sort -count

![Failed Logins](screenshots/failed_logins.png)


### 2. Brute Force Detection (5+ failures)
Filters to IPs exceeding the brute-force threshold.

source="auth.log" "Failed password"
| rex field=_raw "from (?P<src_ip>\d+.\d+.\d+.\d+)"
| stats count by src_ip
| sort -count
| where count >= 5

### 3. Compromise Detection
Identifies IPs that had both failed AND successful logins — a strong indicator of account compromise following brute-force.

source="auth.log" ("Failed password" OR "Accepted password")
| rex field=_raw "from (?P<src_ip>\d+.\d+.\d+.\d+)"
| rex field=_raw "(?P<status>Failed|Accepted) password"
| stats values(status) as activities by src_ip
| where mvcount(activities) > 1

![Compromise Detection](screenshots/compromise_detection.png)

### 4. Off-Hours Login Detection
Flags successful logins occurring between 10PM and 6AM.
source="auth.log" "Accepted password"

| rex field=_raw "from (?P<src_ip>\d+.\d+.\d+.\d+)"
| rex field=_raw "for (?P<username>\w+) from"
| eval hour=tonumber(strftime(_time, "%H"))
| where hour < 6 OR hour >= 22
| table _time, username, src_ip

![Off Hours Login](screenshots/offhours_login.png)
![Affected IP](screenshots/affected_IP.png)

## Saved Alert: Brute Force SSH Login Attempt
A scheduled detection rule created in Splunk to automatically fire when brute-force activity is detected.

- **Trigger condition:** Number of results > 0
- **Schedule:** Every 15 minutes (cron: */15 * * * *)
- **Action:** Add to Triggered Alerts
- **MITRE ATT&CK:** T1110 - Brute Force

![Detection Rule](screenshots/detection_rule.png)
![Saved Alert](screenshots/saved_alerts.png)

## Key Findings
| Detection | Finding | MITRE ATT&CK |
|-----------|---------|--------------|
| Brute Force | 203.0.113.55 made 6 failed attempts in 13 seconds | T1110 |
| Compromise | 203.0.113.55 succeeded after brute-force | T1078 |
| Off-Hours Login | User 'john' logged in at 3:14 AM | T1078 |
| Sensitive Access | john read /etc/shadow via sudo | T1003 |

## Limitations & Future Improvements
- Dataset is synthetic and small (18 events) — next step is investigating a realistic multi-source dataset like BSOC
- Fixed brute-force threshold (5 attempts) — production environments use dynamic behavioral baselining
- No dashboard built yet — next step is visualizing findings on a Splunk dashboard
- Only SSH/sudo logs ingested — real SOC environments correlate across firewall, endpoint, and application logs simultaneously

## Connection to Python SOC Log Analyzer
This project deliberately mirrors my Python-based SOC Log Analyzer:

| Python (Project 1) | Splunk (This Project) |
|--------------------|-----------------------|
| regex parsing | rex command |
| pandas groupby | stats count by |
| df[df['count']>=5] | where count >= 5 |
| print alerts | Saved Alert + Triggered Alerts |

Understanding both levels — the code underneath and the enterprise tool on top — gives me a complete picture of how SIEM detection actually works.