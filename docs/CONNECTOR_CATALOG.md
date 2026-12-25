# Connector catalog

- [Formats](#formats): what Vigitara understands
- [How logs arrive](#how-logs-arrive): syslog, HTTPS, flows, traps
- [Inputs](#inputs): sources that Vigitara reads itself, such as Kafka, SQL or VMware
- [Connect a source](#connect-a-source): Linux, Windows, firewalls, cloud, applications
- [Routing](#routing): drop, tag, combine or forward events
- [Add a format of your own](#add-a-format-of-your-own)
- [Fields](#fields)

**Status in numbers.** 19 built-in formats read about 60 kinds of product, and administrators can add
more in the web app. There are 11 inputs and 8 ways to deliver logs. The long-term target of the
project is 300 source types and 200 formats. That needs samples from real devices, so the framework is
finished and the catalog grows. The words mean:

| Status | Meaning |
|---|---|
| Tested | Real software of this kind sent logs, and they were stored correctly |
| Records | The format works with lines from the vendor's documentation. No real device was available. |
| Forwarder | The same, and another program has to fetch the logs first |

## Formats

| Source | Understands | Delivery | Status |
|---|---|---|---|
| Linux system and authentication logs | Logons, sudo, su, accounts, groups, UFW and iptables, auditd | rsyslog, Fluent Bit | Tested: rsyslog on Ubuntu 22.04 |
| Windows event log and Sysmon (JSON or XML) | Logons, Kerberos, accounts, groups, services, processes, PowerShell, Sysmon, Defender Antivirus | Fluent Bit, Winlogbeat, NXLog, or XML from Windows Event Collection | Records |
| Fortinet FortiGate | Traffic, admin and VPN logons, IPS, antivirus, web filter | Syslog | Records |
| Palo Alto Networks PAN-OS | Traffic, threat, system, config | Syslog | Records |
| Cisco ASA, Firepower and IOS | Access lists, connections, logons, VPN, configuration | Syslog | Records |
| Suricata EVE JSON | Alerts, DNS, HTTP, TLS, flows | Fluent Bit, or syslog with JSON | Records |
| NetFlow, IPFIX and sFlow | NetFlow 5 and 9, IPFIX, sFlow 5 | UDP 2055 and 6343 | Packets built by the tests |
| SNMP traps | Versions 1 and 2c. Not version 3. | UDP 162 | Packets built by the tests |
| nginx and Apache access logs, nginx error log | Combined format | Syslog, Fluent Bit | Tested: Fluent Bit 5.2.2 |
| PostgreSQL server log | Logons, errors | Syslog, Fluent Bit | Records |
| MySQL and MariaDB error log | Logon failures, errors | Syslog, Fluent Bit | Records |
| AWS CloudTrail | All events | HTTPS | Forwarder |
| Microsoft Entra ID, Azure, Microsoft 365 and Defender XDR | Sign-ins, directory changes, activity log, unified audit log, alerts | HTTPS | Forwarder |
| Google Cloud audit logs | All audit logs | HTTPS | Forwarder |
| Okta System Log | Logons, account changes | HTTPS | Forwarder |
| Common Event Format (Kaspersky, Trend Micro, Check Point and others) | Standard fields of CEF | Syslog | Records |
| Log Event Extended Format (IBM QRadar) | Standard fields of LEEF | Syslog | Records |
| JSON with common field names (ECS, or this platform's own names) | Fields with known names, also in XML | HTTPS, syslog, inputs | Tested |
| Any other syslog message | Time, host, program and text. No user or address. | Syslog | Tested: rsyslog |

Firmware versions differ, so check a new source with the search
`source_name:"My source" parse_status:failed,partial`.

Every format has a sample line in its code, and `tests/unit/test_siem_parsers.py` holds the expected
result and the odd shapes that devices send.

### What needs integration work

| Source | How |
|---|---|
| Cloud services that need a sign-in flow of their own (Microsoft Graph, Okta, GitHub, Google Workspace) | A forwarder such as [Vector](#cloud), or the input "Web API with JSON" when a fixed token is enough |
| WMI and ETW | Only through an agent on Windows that writes them to the event log or sends JSON. Vigitara does not call Windows itself. |
| Kubernetes audit log | Arrives as JSON. Map its fields with a format of your own. |
| Oracle and SQL Server audit tables | An export job, or a forwarder. The SQL input reads PostgreSQL, MySQL and MariaDB. |
| Other firewalls, EDR and proxy products | CEF or LEEF if they offer it, otherwise a [format of your own](#add-a-format-of-your-own) |
| Vigitara's own agent | There is none. rsyslog, Fluent Bit, Winlogbeat and NXLog do this job. |

## How logs arrive

| Way | Address | Identified by |
|---|---|---|
| Syslog, UDP or TCP | port 514 (5514 in the local demo) | The sender's address |
| Syslog over TLS | port 6514 | The sender's address, optionally a client certificate |
| HTTPS | `POST /api/v1/logs` | A key for each source |
| NetFlow and IPFIX | port 2055, UDP | The sender's address |
| sFlow | port 6343, UDP | The sender's address |
| SNMP traps | port 162 (5162 in the local demo), UDP | The sender's address |
| [Inputs](#inputs) | Vigitara connects to the source | The input itself |

UDP loses messages when the network is busy, and nobody notices. Prefer TLS, then TCP.

Both syslog formats (RFC 3164 and 5424) work, with line breaks or a length in front of each message.
Syslog of unknown senders is stored under the source "Unassigned", and the senders are listed under Log
sources. Set `COLLECTOR_ACCEPT_UNKNOWN=false` to refuse them instead.

**Add the source in the web app** under Log sources, Add log source:

- **Sent from**: addresses or networks. The most exact network wins, so you can add 10.0.0.0/8 as
  "Office" and 10.0.0.1 as "Firewall".
- **Format**: leave "Recognize automatically", unless it picks the wrong one.
- **Time zone**: for devices that send local time without saying so. Cisco IOS and older syslog do.
- **Keep for**: the events are deleted after this many days.
- **Alert when silent**: raises an alert when nothing arrives for that long.

A flow says which addresses talked, how much and for how long, but not what they said. Flows fill the
[Network page](ANALYST_GUIDE.md#network), and rules find scans, large uploads and forbidden protocols in
them. Turn on sampling for sFlow on fast links.

**When too much arrives.** The collector batches events, writes them to its own disk while ClickHouse is
away, slows down TCP senders when its memory is 80% full, and counts what it has to drop. A
tenant with a limit of events per second gets 429 over HTTPS, so its agents try again. Its syslog messages
above the limit are dropped and counted.

## Inputs

An input is a source that Vigitara reads by itself. Add one under Log sources, Inputs. Passwords and
tokens are never typed there: put each into a file under `secrets/TENANT/` (`/etc/vigitara/secrets/` with
Ansible), and name the file in the input.

| Input | Delivers | Remembers | Tested with |
|---|---|---|---|
| Apache Kafka | Logs | Offsets of its consumer group | Kafka 4.1 |
| NATS JetStream | Logs | A durable consumer | NATS 2 |
| SQL database (PostgreSQL, MySQL, MariaDB) | New rows of a table | The highest value of one column | PostgreSQL 18. MySQL not. |
| Elasticsearch and OpenSearch | Documents of an index | Time and id of the last one | A simulated server |
| Web API with JSON | Entries of a list | Ids it has seen | A simulated server |
| Files in a folder, for example an NFS mount | New lines, also after rotation | Position in each file | Real files. Not on NFS. |
| FTP and FTPS | New lines of files | Position in each file | A real FTP server |
| VMware vCenter and ESXi events | Events | Time and key of the last one | VMware's simulator (vcsim) |
| STIX/TAXII 2.1 collection | Indicators | The time of the last one | A simulated server |
| Indicator list from a web address | Indicators | Nothing, reads all of it | A simulated server |
| Asset inventory (CMDB) with a JSON API | Assets | Nothing, reads all of it | A simulated server |

After a restart, an input goes on where it stopped. A batch that is read twice is stored once. When a
source does not answer, the input waits longer each time, up to five minutes, and the page shows the error.

**Example, Kafka:**

```sh
printf %s 'the password' | sudo tee /etc/vigitara/secrets/default/kafka-password > /dev/null
sudo chgrp 10001 /etc/vigitara/secrets/default/kafka-password
sudo chmod 0640 /etc/vigitara/secrets/default/kafka-password
```

Then in the web app: brokers `kafka1.company.example:9093`, topic `security-logs`, security `SASL_SSL`,
user `vigitara`, password file `kafka-password`. The form lists every setting of each input, and
so does `GET /api/v1/inputs/catalog`.

**Inputs in code.** An input is one class in `backend/app/siem/inputs.py` with a settings model and a
`fetch` method that returns records and a new position. The framework does the schedule, retries,
storage, tenants, secrets and the form in the web app.

Inputs and formats have a `version`, which the API shows. It goes up when the same data gives
other fields than before, because rules and saved searches may depend on them.

## Connect a source

### Linux

With Ansible, for many servers. The logs are encrypted and wait on disk while the platform is down.

```sh
# The server's certificate, or the CA that signed it
scp siem.company.example:/etc/vigitara/certs/server.crt files/siem-ca.crt

ansible-playbook forward-logs.yml -i inventory.ini \
  -e forwarder_server=siem.company.example -e forwarder_ca_cert=files/siem-ca.crt
```

By hand: copy `agents/rsyslog/60-vigitara.conf` to `/etc/rsyslog.d/`, install `rsyslog-gnutls`, change
the server name and restart rsyslog.

To see commands that people run, install auditd with rules for `execve`, and forward its log.

### Windows

1. Add a log source with the type HTTPS, and copy the key.
2. Install Fluent Bit, and use `agents/fluent-bit/windows.yaml` with the server's name and the key.
3. Turn on auditing. Without it, Windows does not write the events that the rules need:

   ```bat
   auditpol /set /subcategory:"Logon" /success:enable /failure:enable
   auditpol /set /subcategory:"User Account Management" /success:enable
   auditpol /set /subcategory:"Security Group Management" /success:enable
   auditpol /set /subcategory:"Process Creation" /success:enable
   ```

   Also turn on "Include command line in process creation events" and "Turn on PowerShell Script Block
   Logging" by group policy. In a domain, set all of this with group policy.
4. Sysmon adds network connections, DNS queries and file hashes.

Winlogbeat and NXLog work as well, when they post JSON to `/api/v1/logs` with the key.

**Windows Event Collection.** Let the computers forward their events to one collector server, and install
Fluent Bit only there, for the channel `ForwardedEvents`. Programs that send the XML of an event can post
it as it is.

### Firewalls and network devices

FortiGate, in the CLI:

```
config log syslogd setting
    set status enable
    set server "10.0.0.50"
    set port 514
    set format default
end
```

Cisco ASA, and IOS:

```
logging enable                          service timestamps log datetime msec show-timezone
logging timestamp                       logging host 10.0.0.50
logging trap informational              logging trap informational
logging host inside 10.0.0.50           login on-failure log
```

Palo Alto Networks: create a syslog server profile with the BSD format, and a log forwarding profile
for traffic and threat logs. Leave the custom log format empty.

### Kaspersky Security Center

Security Center exports its events to a SIEM: in the properties of the Administration Server, under
Event export, choose the CEF format and enter the address, port 514 and TCP. Mark the event types for
export in the policies. The menu differs between versions. Add the server as a syslog source with the
format CEF. This setup was not tested with a real Security Center.

### Cloud

[Vector](https://vector.dev) fetches the logs and posts them. The files in `agents/vector` hold the
setup steps for AWS CloudTrail, Azure (Entra ID, activity log) and Google Cloud. Give each its own log
source and key.

### Applications

Send JSON. These names are understood directly, and so are their ECS names, such as `source.ip`:

```sh
curl https://siem.company.example/api/v1/logs \
  -H "Authorization: Bearer esl_..." \
  -d '{"timestamp": "2026-12-25T10:15:00Z", "action": "logon", "outcome": "failure",
       "user": "alice", "src_ip": "203.0.113.45", "host": "crm01", "message": "Wrong password"}'
```

- One object, a list, or one object per line. Plain text lines work too.
- `Content-Encoding: gzip` is accepted. A request can hold 20 MB, also after unpacking.
- Repeat a request with the same `Idempotency-Key` header, and it is stored once.
- The answer tells how many records were parsed. Records that were not understood are stored as text.

## Routing

Rules under Log sources, Routing decide what happens to an event before it is stored. They run in order,
and use the [search language](ANALYST_GUIDE.md#search).

| Action | Effect | Example |
|---|---|---|
| Drop | The event is not stored | `action:connection_allowed dst_port:53 src_ip:10.0.0.0/8` |
| Keep for other days | Another retention than the source has | `category:dns`, 14 days |
| Tag | Adds a word, to search for as `fields.tag` | `host:pay*`, tag `pci` |
| Combine | Equal events of one batch are stored once, with `fields.repeat_count` | `action:connection_denied` |
| Forward | Also sends the original line to another syslog server | `severity>=high` |

Dropped events are gone, and rules cannot see them. The page counts what each rule did.

## Add a format of your own

Under Log sources, New format. No restart is needed; new logs use it within 15 seconds. For a line like

```
25.12.2026 10:15:00 LOGIN FAIL bob from 203.0.113.9
```

| Setting | Value |
|---|---|
| Kind | Text, with a pattern |
| Use it for lines that match | `LOGIN (OK|FAIL)` |
| Pattern | `^(?P<when>\S+ \S+) LOGIN (?P<result>\w+) (?P<user>\w+) from (?P<addr>\S+)$` |
| Fields | `src_ip = addr` and `outcome = result` |
| Fixed values | `action = logon` and `category = authentication` |
| Replace values | `outcome: OK = success` and `outcome: FAIL = failure` |
| Time field, time format | `when`, `%d.%m.%Y %H:%M:%S` |

Paste example lines, and select Test. A part with the name of a field, here `user`, needs no entry
under Fields. Everything else is kept under "Other fields" and can be searched as `fields.name`.

Patterns use [RE2](https://github.com/google/re2/wiki/Syntax), which has no look-ahead and no
back-references, and in return cannot hang on hostile input.

The other kinds are key=value pairs, JSON or XML, and CSV. For CSV, name the columns in their order, with
the separator of the log between them: `time;user;address;result`.

**In code**: add a class to `backend/app/siem/parsers/` with a `sample`, a `matches` and a `parse`
method, and the decorator `@register`. Nothing else has to change. The tests require an expected result
for its sample.

## Fields

Every event has the same fields, so one search covers all sources. `user` never holds the domain, and
`host` is in small letters, so that the same person and computer match across sources.

| Group | Fields |
|---|---|
| What happened | `category`, `action`, `outcome`, `severity`, `message`, `event_code`, `rule_name` |
| Who | `user`, `user_domain`, `target_user` |
| Where | `host`, `host_ip`, `src_ip`, `src_port`, `src_country`, `dst_ip`, `dst_port`, `dst_country`, `protocol`, `direction`, `bytes_in`, `bytes_out` |
| Process and file | `process`, `process_path`, `command_line`, `parent_process`, `file_path`, `file_hash` |
| Web and DNS | `domain`, `url`, `http_method`, `http_status`, `user_agent` |
| Threat intelligence | `threat_indicator`, `threat_source`, `threat_score` |
| Origin | `source_name`, `source_type`, `collector`, `vendor`, `product`, `parse_status` |

`action` is one of: `logon`, `logoff`, `privilege_use`, `account_created`, `account_changed`,
`account_deleted`, `account_locked`, `password_changed`, `group_member_added`, `group_member_removed`,
`connection_allowed`, `connection_denied`, `connection_closed`, `threat_detected`, `process_start`,
`process_accessed`, `process_injected`, `image_loaded`, `registry_changed`, `service_installed`, `task_created`,
`log_cleared`, `logging_disabled`, `file_changed`, `web_request`, `dns_query`, `database_query`, `config_changed`, `api_call`, `other`.

The original record is always kept next to these fields, up to 32 KB.
