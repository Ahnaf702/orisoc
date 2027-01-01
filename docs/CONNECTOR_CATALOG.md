# Connector catalog

- [Formats](#formats): what OriSOC understands
- [How logs arrive](#how-logs-arrive): syslog, HTTPS, flows, traps
- [Inputs](#inputs): sources that OriSOC reads itself, such as Kafka, SQL or VMware
- [Connect a source](#connect-a-source): Linux, Windows, firewalls, cloud, applications
- [Routing](#routing): drop, tag, combine or forward events
- [Add a format of your own](#add-a-format-of-your-own)
- [Fields](#fields)

This page is about the formats, protocols and inputs. The [vendor catalog](VENDOR_CATALOG.md) lists the products, and
the [integration guide](INTEGRATION_GUIDE.md) shows how to connect one, with credentials, tests and health.

**In numbers.** 20 built-in parsers and 103 profiles, 12 inputs, 39 presets for APIs, and 9 ways to deliver logs.
Administrators can add formats in the console, and [plugins](NORMALIZER_GUIDE.md#plugins) add parsers and inputs in
Python. The words mean:

| Status | Meaning |
|---|---|
| Tested | Real software of this kind sent logs, and they were stored correctly |
| Records | The format works with lines from the vendor's documentation. No real device was available. |
| Simulated server | The same, and the preset was tested against a server that answers like the product |
| Forwarder | The same, and another program has to fetch the logs first |

## Formats

| Source | Understands | Delivery | Status |
|---|---|---|---|
| Linux system and authentication logs | Logons, sudo, su, accounts, groups, UFW and iptables, auditd | rsyslog, Fluent Bit | Tested: rsyslog on Ubuntu 22.04 and 24.04 |
| Windows event log and Sysmon (JSON or XML) | Logons, Kerberos, accounts, groups, services, processes, PowerShell, Sysmon, Defender Antivirus | `agents/windows`, Fluent Bit, Winlogbeat, NXLog, or XML from Windows Event Collection | Records |
| Fortinet FortiGate | Traffic, admin and VPN logons, IPS, antivirus, web filter | Syslog | Records |
| Palo Alto Networks PAN-OS | Traffic, threat, system, config | Syslog | Records |
| Cisco ASA, Firepower and IOS | Access lists, connections, logons, VPN, configuration | Syslog | Records |
| Suricata EVE JSON | Alerts, DNS, HTTP, TLS, flows | Fluent Bit, or syslog with JSON | Records |
| NetFlow, IPFIX and sFlow | NetFlow 5 and 9, IPFIX, sFlow 5 | UDP 2055 and 6343 | Packets built by the tests |
| SNMP traps | Versions 1 and 2c. Version 3 has an [input](#snmp-version-3-traps) of its own. | UDP 162 | Packets built by the tests |
| SNMP values of a device | Interfaces that go down, restarts, load, values above a limit | The input for SNMP | Tested: net-snmp, versions 2c and 3 |
| nginx and Apache access logs, nginx error log | Combined format | Syslog, Fluent Bit | Tested: Fluent Bit 5.2.2 |
| PostgreSQL server log | Logons, errors | Syslog, Fluent Bit | Records |
| MySQL and MariaDB error log | Logon failures, errors | Syslog, Fluent Bit | Records |
| AWS CloudTrail | All events | HTTPS, files | Forwarder |
| Microsoft Entra ID, Azure, Microsoft 365 and Defender XDR | Sign-ins, directory changes, activity log, unified audit log, alerts | Presets for the Graph API, HTTPS | Simulated server |
| Google Cloud audit logs | All audit logs | HTTPS | Forwarder |
| Okta System Log | Logons, account changes | Preset for its API, webhook, HTTPS | Simulated server |
| Banking events (format of OriSOC) | Payments, beneficiaries, limits, customer records, batches, privileged sessions, databases and security modules of a bank. See the [banking guide](BANKING_GUIDE.md). | HTTPS, syslog, files, queues, SQL | Records |
| Card switch messages (ISO 8583 data elements as JSON) | Requests, answers and reversals of cards and ATM | HTTPS, syslog, files | Records |
| Payment messages (ISO 20022 XML) | Credit transfers, returns and status reports, with the number of payments in each | HTTPS, files, queues | Records |
| Common Event Format (CEF) | Standard fields of CEF | Syslog | Records |
| Log Event Extended Format (IBM QRadar) | Standard fields of LEEF | Syslog | Records |
| JSON with common field names (ECS, or this platform's own names) | Fields with known names, also in XML | HTTPS, syslog, inputs | Tested |
| Any other syslog message | Time, host, program and text. No user or address. | Syslog | Tested: rsyslog |

Firmware versions differ, so check a new source with the search
`source_name:"My source" parse_status:failed,partial`.

**Profiles** cover single products on top of these parsers, for example Check Point, Juniper, Sophos, SentinelOne,
CrowdStrike, GitHub, Kubernetes, Oracle or Zeek. The [vendor catalog](VENDOR_CATALOG.md#profiles) lists all of them with
the origin of their test lines.

Every format has a sample line in its code or profile, and the tests hold the expected result.

### What needs another program

| Source | How |
|---|---|
| WMI and ETW | Only through an agent on Windows that writes them to the event log or sends JSON. OriSOC does not call Windows itself. |
| Amazon Kinesis, Azure Event Hubs, Google Pub/Sub, RabbitMQ, MQTT | [Vector](#cloud) or another forwarder. Event Hubs also speaks the protocol of Kafka, which was not tested. |
| SMB and NFS shares | Mount the share on the server, and use the input "Files in a folder" |
| Serial and field protocols such as Modbus or OPC UA | A sensor such as Zeek or Suricata with its industrial protocols |
| OriSOC's own agent | For Windows there is a script, `agents/windows/orisoc-agent.ps1`. Elsewhere rsyslog, Fluent Bit, Winlogbeat and NXLog do this job. |

## How logs arrive

| Way | Address | Identified by |
|---|---|---|
| Syslog, UDP or TCP | port 514 (5514 in the local demo) | The sender's address |
| Syslog over TLS | port 6514 | The sender's address, optionally a client certificate |
| HTTPS | `POST /api/v1/logs` | A key for each source |
| [Webhook](INTEGRATION_GUIDE.md#webhooks) | `POST /api/v1/hooks/KEY` | The key in the address, optionally a signature |
| [HTTP event collector](INTEGRATION_GUIDE.md#http-event-collector) | `POST /services/collector` | A key for each source |
| NetFlow and IPFIX | port 2055, UDP | The sender's address |
| sFlow | port 6343, UDP | The sender's address |
| SNMP traps | port 162 (5162 in the local demo), UDP | The sender's address |
| [Inputs](#inputs) | OriSOC connects to the source | The input itself |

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

An input is a source that OriSOC reads by itself. Add one under Integrations, or under Log sources, Inputs. Passwords
and tokens are stored as [credentials](INTEGRATION_GUIDE.md#credentials), and the input names them.

| Input | Delivers | Remembers | Tested with |
|---|---|---|---|
| SQL database (PostgreSQL, MySQL, SQL Server, Oracle and others) | New rows of a table or view | The highest value of one column | PostgreSQL 18, MariaDB 11.4, CockroachDB 23.1, Firebird 5, ClickHouse 26.8, SQLite. **Not with SQL Server, Oracle and MySQL.** Other databases are not supported. |
| Elasticsearch and OpenSearch | Documents of an index | Time and id of the last one | A simulated server |
| Web API with JSON | Entries of a list, with [pages, sign-in and time windows](INTEGRATION_GUIDE.md#any-rest-api) | Time, page mark and ids | A simulated server |
| Files in a folder, for example an NFS mount | New lines, also after rotation | Position in each file | Real files. Not on NFS or SMB. |
| Object storage (S3 protocol) | New lines of objects, also compressed with gzip | The key and the time of each object, so a file that arrives late is not missed | SeaweedFS in a container |
| FTP and FTPS | New lines of files | Position in each file | A real FTP server |
| VMware vCenter and ESXi events | Events | Time and key of the last one | VMware's simulator (vcsim) |
| SNMP polling (versions 2c and 3) | Changes of interfaces, restarts, load, own values | The values of the last round | net-snmp |
| SNMP version 3 traps | Signed and encrypted traps, on a port of its own | What it has seen, against repeats | Packets built by the tests, and `snmptrap` of net-snmp |
| Apache Kafka | Logs | Offsets of its consumer group | Kafka 4.1 |
| NATS JetStream | Logs | A durable consumer | NATS 2 |
| STIX/TAXII 2.1 collection | Indicators | The time of the last one | A simulated server |
| Indicator list from a web address | Indicators | Nothing, reads all of it | A simulated server |
| Asset inventory (CMDB) with a JSON API | Assets | Nothing, reads all of it | A simulated server |

After a restart, an input goes on where it stopped. A batch that is read twice is stored once. When a
source does not answer, the input waits longer each time, up to five minutes, and the page shows the error.

**Example, Kafka.** Store the password as the credential `kafka-password`. Then add the input with the brokers
`kafka1.company.example:9093`, topic `security-logs`, security `SASL_SSL`, user `orisoc`, and that credential.
**Test the connection** reads a few records without moving the position. The form lists every setting of each input,
and so does `GET /api/v1/inputs/catalog`.

### SNMP version 3 traps

Store the two passwords of the device's SNMP user as credentials. Add the input with
the user name, the first password for the signature, the second for the encryption, and the networks of the senders. Let
the devices send to UDP port 5163, or the one in `SNMP_V3_TRAP_PORT`. A trap with a wrong user, a wrong signature, without
the encryption that the input asks for, or sent a second time is refused and counted. SHA-1 and longer, and AES are
supported. MD5 and DES are not, because they no longer protect.

### Examples for a database and for code

**SQL Server.** Make a view that shows what OriSOC may read, and an account that can read nothing else:

```sql
CREATE VIEW dbo.orisoc_audit AS
SELECT event_time, action_id, succeeded, server_principal_name, client_ip, object_name, statement
FROM sys.fn_get_audit_file('D:\audit\*.sqlaudit', DEFAULT, DEFAULT);
```

Then add the input: engine `mssql`, table `dbo.orisoc_audit`, cursor column `event_time`. The cursor column has to grow
with every new row; a number that counts up is better than a time. You cannot enter SQL, so nobody can change
anything in a database through an input.

**Inputs in code.** An input is one class with a settings model and a `fetch` method that returns records and a new
position. The framework does the schedule, retries, storage, tenants, credentials, the connection test and the form in
the web app. The [normalizer guide](NORMALIZER_GUIDE.md#plugins) has an example.

Inputs and formats have a `version`, which the API shows. It goes up when the same data gives
other fields than before, because rules and saved searches may depend on them.

## Connect a source

### Linux

With Ansible, for many servers. The logs are encrypted and wait on disk while the platform is down.

```sh
# The server's certificate, or the CA that signed it
scp siem.company.example:/etc/orisoc/certs/server.crt files/siem-ca.crt

ansible-playbook forward-logs.yml -i inventory.ini \
  -e forwarder_server=siem.company.example -e forwarder_ca_cert=files/siem-ca.crt
```

By hand: copy `agents/rsyslog/60-orisoc.conf` to `/etc/rsyslog.d/`, install `rsyslog-gnutls`, change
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

**Without another program**: `agents/windows/orisoc-agent.ps1` is a script that reads event logs and WMI and sends them
over HTTPS. Install it as a scheduled task with `-Install`. It was tested with PowerShell on Linux and invented events,
**not on Windows**.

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

[How to write a normalizer](NORMALIZER_GUIDE.md) shows profiles and Python code for products that others use as well.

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
