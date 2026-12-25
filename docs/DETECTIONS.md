# Detections

The detector evaluates every rule once a minute (`DETECTION_INTERVAL_SECONDS`). It reads what is new,
plus the time window of the rule, so a burst that crosses a minute is still found.

**Late logs.** Cloud logs arrive minutes late, and a collector sends hours of logs after an outage. The
detector notices events that were stored since its last run, and looks at their time again, up to
`DETECTION_BACKFILL_HOURS` (24) back. Alerts are not raised twice.

## Rules that are included

| Rule | Severity | Raised when | MITRE |
|---|---|---|---|
| Brute force from one address | medium | 10 failed logons from one address in 5 minutes | T1110.001 |
| Password spray | high | Failed logons of 8 users from one address in 10 minutes | T1110.003 |
| Successful logon after brute force | critical | 5 failed logons, then a successful one, from one address in 30 minutes | T1110, T1078 |
| Many account lockouts | medium | 5 accounts locked in 10 minutes | T1110 |
| Privileged command soon after remote logon failures | high | 3 failed logons of a user, a successful one, then sudo or su, in 30 minutes | T1078, T1548 |
| Sign-in from a new country | medium | A user signs in from a country not seen for this user in 14 days | T1078 |
| Cloud root account used | high | Any sign-in with the AWS root user | T1078.004 |
| New account added to a group | high | An account is created and joins a privileged group within an hour | T1136, T1098 |
| Traffic to or from a known-bad address | high | An event matches an indicator and was not blocked | T1071 |
| Port scan | medium | 25 different ports denied for one address in 5 minutes | T1046 |
| Large upload to the internet | medium | More than 1 GB from one internal to one external address in an hour | T1048, T1567 |
| Log deleted or logging turned off | critical | A Windows log is cleared, or a cloud audit log is stopped | T1070.001, T1562.008 |
| Suspicious PowerShell command line | high | Encoded command, hidden window or download | T1059.001, T1027 |
| New Windows service | low | Any new service | T1543.003 |
| Web attack patterns | medium | 5 requests with injection, traversal or scanner signs in 10 minutes | T1190 |
| Threat reported by a security product | high | A firewall, IDS or endpoint product reports a threat of high severity | T1204 |

They are a start, not full coverage. Change their numbers to fit your network: a monitoring server that
scans ports, or a backup to the cloud, will raise alerts until you exclude it. A changed or deleted rule
stays as you left it after an upgrade.

A log source that stops raises "Log source stopped", if you set a time for it under Log sources.

## Write a rule

Under Detections, New rule. **Test on the last 24 hours** shows what it would have found, without
raising alerts.

| Kind | Finds | Example |
|---|---|---|
| Number of events | A count, a number of different values, or a sum, for each group within a time | `action:logon outcome:failure`, 10 events for each `src_ip` in 5 minutes |
| Steps in order | Two to five steps, for the same value, from any source | `action:account_created` by `target_user`, then `action:logon` by `user` |
| Seen for the first time | A value that is new compared with the days before | `src_country` for each `user`, compared with 14 days |

The searches use the [language of the log search](ANALYST_GUIDE.md#search). Exclude known activity with a
minus:

```
action:connection_denied -src_ip:10.0.0.7 -host:scanner*
```

- **New alert after quiet minutes.** More events of the same group are added to the open alert, until it
  has been quiet for this long. Then the next event starts a new alert.
- **Closed alerts stay closed.** If the activity goes on, a new alert is raised for the new events.
- A rule can create at most 50 alerts in one run. If more groups match, the newest 50 are used, and the
  rule shows "Problem" in the list.

## Limits

- Rules look at stored events once a minute. This is not real-time blocking.
- A rule cannot call another rule, and there is no Sigma import.
- "Seen for the first time" compares with at most 90 days and with events that are still stored. In the
  first days after the installation, everything is new.
