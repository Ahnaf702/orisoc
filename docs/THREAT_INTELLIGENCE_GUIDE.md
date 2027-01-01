# Threat intelligence guide

Everything here is optional. Without any service and without the internet, your own indicator lists work.

| Source | Gives | Tested with |
|---|---|---|
| [Your own lists](#your-own-lists) | Addresses, domains, URLs, hashes | Yes |
| [Indicator lists from a web address](#feeds) | The same, on a schedule | A simulated server |
| [STIX/TAXII 2.1](#feeds) | Indicators with score and validity | A simulated server |
| [OpenCTI](#opencti) | Indicators, and look-ups with labels and reports | The published schema of version 7.261224.0 and simulated answers. Not with a live server. |
| [VirusTotal](#virustotal) | Look-ups | The documented API v3 and simulated answers. Not with a live key. |
| [Vulnerability lists](INCIDENT_RESPONSE_GUIDE.md#assets-and-vulnerabilities) | Which asset has which CVE | Imported files |

## What happens with an indicator

```mermaid
flowchart LR
    lists["Lists, TAXII,<br/>OpenCTI"] --> store[("Indicators<br/>score, source, valid until")]
    store -->|"every new event"| match["Match on arrival"]
    store -->|"every new indicator"| retro["Search the last 30 days"]
    match --> rule["Rule: traffic to or from<br/>a known-bad address"]
    retro --> alert["Alert"]
    rule --> alert
    alert --> lookup["Look-up in VirusTotal<br/>and OpenCTI"]
```

- **New events** are compared with all lists when they arrive. A domain also matches its subdomains. The
  event keeps the indicator, its source and its score.
- **Old events** are searched once for each new indicator, 30 days back, because an indicator often
  becomes known days after the attack.
- **Expiry.** An indicator is ignored after its "valid until". Feeds set it by themselves, so
  what disappears from a web list is ignored here after some days.
- **Score**, 0 to 100, comes from the source, and adds up to 10 points to the risk of an alert.
- **Several sources** can name the same value. Each keeps its own entry, so you see who says what.

The page Threat intelligence shows the number of indicators per list, the state of each service, and what
is wrong with a feed. Every look-up is in the audit log.

Phishing, ransomware, command and control, or the name of a group are words in the description or the labels
of an indicator. OriSOC shows them and can search for them. It has no database of threat actors of its
own: that is what OpenCTI is for.

## Your own lists

Under Threat intelligence, add single values, or import a CSV file with the columns `value` and optionally
`score`, `description` and `valid_until`. Addresses, domains, URLs and file hashes (MD5, SHA-1, SHA-256) are
accepted. Networks such as 10.0.0.0/8 are not.

## Feeds

Add them under Log sources, Inputs:

| Kind | Settings |
|---|---|
| STIX/TAXII 2.1 collection | Address of the API root, id of the collection, and a file with the whole `Authorization` value if it needs one |
| Indicator list from a web address | The address of a text or CSV file, and the column of the values. Lines that start with `#` are skipped. |

Many free feeds are for private use only. **Read the license of a feed before you use it in a company.**

## OpenCTI

```sh
OPENCTI_URL=https://opencti.company.example
OPENCTI_TOKEN=...
```

Create a user for OriSOC in OpenCTI with read access to the knowledge base, and use its token.

- **Sync.** Every `OPENCTI_SYNC_MINUTES` (60), STIX indicators with a score of at least
  `OPENCTI_MIN_SCORE` (50) are copied into the indicator list, up to `OPENCTI_MAX_INDICATORS`. After the
  first time, only changes are read. Indicators that are revoked, or whose score drops, are removed.
- **Patterns.** An indicator is used when its pattern is a plain list of values, for example
  `[ipv4-addr:value = '198.51.100.1' OR domain-name:value = 'bad.example']`. Patterns that need several
  things at once are skipped, because their parts are not bad on their own.
- **Look-up.** Analysts see the score, labels, indicators and reports of an observable, with a link.

For a private CA, put its certificate into the certificate folder and set
`OPENCTI_CA_FILE=/certs/your-ca.crt`.

## VirusTotal

```sh
VIRUSTOTAL_API_KEY=...
VIRUSTOTAL_REQUESTS_PER_MINUTE=4
VIRUSTOTAL_REQUESTS_PER_DAY=500
```

> **License.** VirusTotal's free public API
> [must not be used in commercial products or services](https://docs.virustotal.com/reference/public-vs-premium-api),
> or in business workflows that do not contribute new files. For a company or its customers you need a
> premium key. The two limits above are those of the free key; raise them to match your contract.

Look-ups happen when an analyst asks, or for new high and critical alerts with
`INTEL_AUTO_ENRICH=true`. Answers are kept for `INTEL_CACHE_HOURS` (24). A value counts as malicious from
three engines on, and as suspicious below that.

**What leaves your network.** The value itself: an address, domain, URL or hash. Never files or logs.
Private addresses, names without a dot, and names under `INTEL_INTERNAL_DOMAINS` are never sent, not
even to OpenCTI. Add your own domains there. VirusTotal can see which values you ask for, and URLs can
hold secrets, so think before you look up a URL.

## Servers that speak MCP

A provider with a server for the Model Context Protocol can be added as one more source for lookups, after a second person approved its tool. See the [MCP guide](MCP_GUIDE.md).

## What is known about a value

![What is known about a value](images/intelligence.png)

The page asks nobody outside. It shows each source with its own state, because these are different answers:

| State | Means |
|---|---|
| Found | The source has it, with verdict, confidence, time, terms and markings |
| No record | The source was asked and has nothing |
| Too old | There is an answer, and its time is over |
| Denied | The key was refused |
| Limit reached | Ask again later |
| Not reachable | The source did not answer |
| Not sent | The value is internal, or nobody asked yet |

Contradictions are shown and not resolved. **Nothing here means "harmless".**

## Notifications

Mail, several receivers, routes and a history are on the page [Messages](ADMIN_GUIDE.md#messages). This older way still
works next to it, and needs only two settings:

```sh
ALERT_WEBHOOK_URL=https://chat.company.example/hooks/...
ALERT_WEBHOOK_MIN_SEVERITY=high
PUBLIC_URL=https://siem.company.example
```

Each new alert of that severity or higher is posted once, with up to three attempts:

```json
{
  "text": "[critical] Successful logon after brute force: 203.0.113.45 https://siem.company.example/alerts/...",
  "alert": {
    "id": "...", "title": "...", "severity": "critical", "rule": "Successful logon after brute force",
    "first_seen": "2026-12-25T10:00:00+00:00", "last_seen": "2026-12-25T10:05:00+00:00",
    "event_count": 69, "mitre": ["T1110", "T1078"], "link": "https://siem.company.example/alerts/..."
  }
}
```

Slack and Mattermost show the `text`. Titles hold user names and addresses, so choose a receiver that
may see them. For email or a ticket system, use a tool that receives webhooks, such as n8n.
