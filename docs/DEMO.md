# Demonstration: one attack, from the log line to the audit record

Fourteen steps, each with its command and what to look for. Everything goes through the same doors as real
devices and real analysts. The logs are synthetic, and their addresses are reserved for documentation.

**All at once**, against a running demo:

```sh
./scripts/init-env.sh && docker compose up -d --build --wait
python3 scripts/demo_incident.py
```

It prints every step, and ends with "All checks passed". The rest of this page does the same by hand. You
need `curl` and `jq`.

## Before you start

```sh
SIEM=http://127.0.0.1:8080
token() { curl -s "$SIEM/api/v1/auth/token" -H 'Content-Type: application/json' \
  -d "{\"email\": \"$1@example.com\", \"password\": \"orisoc-demo-password\"}" | jq -r .access_token; }
ANALYST=$(token analyst); ADMIN=$(token admin)
api() { curl -s -H "Authorization: Bearer $ANALYST" -H 'Content-Type: application/json' "$@"; }
ATTACKER=203.0.113.$((RANDOM % 200 + 50)); HOST=demo-$RANDOM
RANGE="{\"start\": \"$(date -u -d '-1 hour' +%FT%TZ)\", \"end\": \"$(date -u -d '+10 minutes' +%FT%TZ)\"}"
```

## 1. Generate synthetic events

Ten wrong passwords, a correct one, and a new account:

```sh
line() { echo "<38>1 $(date -u +%FT%T.%3NZ) $HOST $1 100 - - $2"; }
{ for i in $(seq 10); do line sshd "Failed password for deploy from $ATTACKER port $((40000 + i)) ssh2"; done
  line sshd "Accepted password for deploy from $ATTACKER port 40010 ssh2"
  line useradd "new user: name=support7, UID=1009, GID=1009, home=/home/support7, shell=/bin/bash"
} | tee /tmp/attack.log
```

## 2. Send them to the syslog collector

```sh
cat /tmp/attack.log > /dev/tcp/127.0.0.1/5514        # in bash
```

## 3. Parse and normalize

```sh
sleep 3
api "$SIEM/api/v1/logs/search" -d "{\"range\": $RANGE, \"query\": \"host:$HOST\"}" | tee /tmp/found.json |
  jq '.total, (.rows[0] | {timestamp, action, outcome, user, src_ip, host, source_type})'
```

Expect 12 events. The newest comes first: `"action": "account_created"` on your host.

## 4. Raw and normalized events in ClickHouse

```sh
docker compose exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "
  SELECT action, outcome, user, src_ip, raw FROM analytics.security_events
  WHERE host = '\'$HOST\'' ORDER BY timestamp FORMAT Vertical"' | head -14
```

`raw` is the line that you sent, unchanged.

## 5. A detection rule connects the events

```sh
api "$SIEM/api/v1/detections" | jq '.[] | select(.name == "Successful logon after brute force") | {code, logic}'
```

It is a sequence: five failed logons, then a successful one, from one address within 30 minutes.

## 6. An alert

The detector runs every minute.

```sh
sleep 70
api "$SIEM/api/v1/alerts?search=$ATTACKER" | jq '.alerts[] | {title, severity, event_count}'
ALERT=$(api "$SIEM/api/v1/alerts?search=$ATTACKER" |
  jq -r '.alerts[] | select(.rule_name == "Successful logon after brute force") | .id')
```

## 7. Severity and risk score

```sh
api "$SIEM/api/v1/alerts/$ALERT" | jq '.alert // . | {severity, confidence, risk_score, risk_reasons}'
```

## 8. MITRE ATT&CK

```sh
api "$SIEM/api/v1/alerts/$ALERT" | jq -c '.alert // . | .mitre'
api "$SIEM/api/v1/hunts/techniques/T1110" | jq '{name, tactics}'
```

## 9. In the dashboard

Open <http://127.0.0.1:8080/security> as `analyst@example.com`. The alert counts there, and the address is under
the attacking addresses. The alert itself is at `/alerts/` followed by its id.

## 10. Open a case

```sh
CASE=$(api "$SIEM/api/v1/cases" -d "{\"title\": \"Break-in on $HOST\", \"assignee\": \"analyst@example.com\",
  \"alert_ids\": [\"$ALERT\"]}" | jq -r .id)
api "$SIEM/api/v1/cases/$CASE/evidence" -d "$(jq '.rows[0] | {kind: "event", event_id, timestamp}' /tmp/found.json)" | jq '{title, sha256}'
```

## 11. Related events and the timeline

```sh
api "$SIEM/api/v1/cases/$CASE" | jq -r '.timeline[] | "\(.at)  \(.title)"'
api "$SIEM/api/v1/hunts/correlate" -d "{\"range\": $RANGE, \"query\": \"host:$HOST\"}" | jq -c '.edges[:3]'
```

## 12. A summary by the assistant

```sh
api "$SIEM/api/v1/cases/$CASE/analysis" -X POST -d '{}' |
  jq '{written_by, observations: [.observations[:3][] | {text, events}], hypotheses, recommendations}'
```

Every observation names events. Without a language model, `written_by` is `local`.

## 13. A simulated response

```sh
api "$SIEM/api/v1/response/actions" -d "{\"kind\": \"block_ip\", \"target\": \"$ATTACKER\", \"case_id\": \"$CASE\",
  \"reason\": \"The address guessed a password\"}" | jq '{mode, status, result}'
```

Expect `"mode": "simulation"` and "Nothing was changed."

## 14. The audit records

```sh
curl -s "$SIEM/api/v1/audit?page_size=20" -H "Authorization: Bearer $ADMIN" |
  jq -r '.entries[] | "\(.ts)  \(.actor_email)  \(.action)  \(.resource)"'
curl -s "$SIEM/api/v1/response/audit" -H "Authorization: Bearer $ADMIN" | jq
```

The second answer says whether the chain of response records is intact.

## More demonstrations

Each can run on the same demo, and can run again. All names, numbers and decisions in them are invented.

| Command | Shows |
|---|---|
| `python3 scripts/bank_example.py` | Payments, a missing number, one person who entered and approved |
| `python3 scripts/governance_example.py` | Obligations of a bank that does not exist, controls, an exception, an audit with a sample, a duty to an authority, boards, schedules and reports |
| `python3 scripts/release_gate.py --syslog 127.0.0.1:5514` | The whole way: a new source and its sample, two systems in one case, a board that is shared and taken back, a simulated playbook that nobody can approve alone, a signed report, and a changed file that is found |

## Clean up

```sh
docker compose down --volumes        # deletes the whole demo
```
