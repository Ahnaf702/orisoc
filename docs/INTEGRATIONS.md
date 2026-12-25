# Integrations

Everything here is off until you configure it. Change the settings in `.env`, or in
`eventscope_settings` for an Ansible installation, then run `docker compose up -d` or the playbook.

| Integration | Tested with |
|---|---|
| OpenCTI | The published GraphQL schema of version 7.261224.0 and simulated answers. Not with a live server. |
| VirusTotal | The documented API v3 and simulated answers. Not with a live key. |
| Language models | Simulated answers of both APIs. Not with a live model. |
| Webhook | Simulated receiver. Not with Slack or Mattermost themselves. |

## Indicator lists

Works without any service. Under Threat intelligence, add single values or import a CSV file with the
columns `value` and optionally `score`, `description` and `valid_until`. Addresses, domains, URLs and
file hashes (MD5, SHA-1, SHA-256) are accepted. Networks such as 10.0.0.0/8 are not.

Each new event is compared with all lists when it arrives. A domain also matches its subdomains. Events
that were stored earlier are not marked again; search for the value under Logs instead.

## OpenCTI

```sh
OPENCTI_URL=https://opencti.company.example
OPENCTI_TOKEN=...
```

Create a user for Eventscope in OpenCTI with read access to the knowledge base, and use its token.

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

## Language model

Ask and alert summaries work without one. A model understands more ways to ask.

| Provider | Settings |
|---|---|
| Any server with `/chat/completions`, hosted or local (Ollama, vLLM, OpenAI, Azure OpenAI) | `AI_PROVIDER=openai_compatible`, `AI_MODEL`, `AI_API_KEY`, `AI_BASE_URL` unless it is OpenAI |
| Anthropic | `AI_PROVIDER=anthropic`, `AI_MODEL`, `AI_API_KEY` |

| Setting | What the provider receives |
|---|---|
| Default | The question, and the definitions of the tables that may be read |
| `AI_SHARE_AGGREGATES=true` | Also up to 50 rows of an aggregated result, to word the answer |
| `AI_SHARE_ALERT_CONTEXT=true` | Also the evidence behind an alert, to write its summary. Users, hosts, internal addresses and internal domains are replaced by names such as user_1. Public addresses, rule names, actions and counts are not. |

Log lines are never sent. Details are in [Security](SECURITY.md#what-an-external-provider-receives). To
keep everything inside, run a model on your own server.

## Webhook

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

## API

The web app uses the same API that is open to your scripts. Outside production, its documentation is at
`/api/docs`. Sign in with `POST /api/v1/auth/token`, and send the token as `Authorization: Bearer`.

| Task | Request |
|---|---|
| Send logs | `POST /api/v1/logs`, with the key of a log source |
| Search logs | `POST /api/v1/logs/search` with `{"range": {"start", "end"}, "query"}` |
| List alerts | `GET /api/v1/alerts?status=new&severity=critical` |
| Change an alert | `PATCH /api/v1/alerts/{id}` with `status`, `assignee` or `note` |
| Add indicators | `POST /api/v1/intel/indicators` with a list of `{"value", "source", "score"}` |
| Get the report | `GET /api/v1/soc/report?start=...&end=...&format=csv` |

There are no keys for machines apart from log sources. A script needs a user account.
