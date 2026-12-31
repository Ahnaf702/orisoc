# Integration guide

How to connect a product, test the connection, and find out why one fails.

- [What the words mean](#what-the-words-mean)
- [Connect a product](#connect-a-product)
- [Credentials](#credentials)
- [Test a connection](#test-a-connection)
- [Any REST API](#any-rest-api)
- [Webhooks](#webhooks)
- [HTTP event collector](#http-event-collector)
- [Health and problems](#health-and-problems)
- [Where a data diode is in between](#where-a-data-diode-is-in-between)

![The health of all integrations](images/integrations.png)

## What the words mean

The [vendor catalog](VENDOR_CATALOG.md) lists every product that OriSOC knows, and says two different things
about each: how much OriSOC knows about it, and how far that was tested.

| State | Meaning |
|---|---|
| **Tested** | The software itself, or its free edition, was connected and its data arrived correctly. For an open standard: programs that follow it. |
| **Limited** | OriSOC has an own parser, profile or preset for the product. It was tested with sample records written after the documentation, or against a server that behaves like the product. **Nobody has connected the product itself yet.** |
| **Generic** | No knowledge of the product. It works through a shared format or protocol, such as CEF or syslog, or through another program that fetches the data. |
| **Planned** | It does not work yet |

Commercial products need an account or a device to test them, and none was available. Treat every "Limited"
entry as a good start that you check with your own data: look at the first events, and search for
`source_name:"My source" parse_status:failed,partial`.

## Connect a product

Under **Integrations**, Catalog: search for the vendor or the product, or filter by category, protocol and
state. The entry says how it connects, and offers one of three ways.

```mermaid
flowchart LR
    catalog["Catalog entry"] --> preset["Preset:<br/>two or three questions"]
    catalog --> input["Input:<br/>OriSOC asks the product"]
    catalog --> source["Log source:<br/>the product sends"]
    preset --> input
    input --> test["Test the connection"] --> save["Save"]
    source --> key["Address or key for the product"]
```

| Way | When | What you do |
|---|---|---|
| **Preset** | OriSOC knows the API of the product | Answer the questions, such as the name of your tenant, and give the secret. Everything else is filled in. |
| **Input** | OriSOC has to fetch the data | Fill in the settings of the input |
| **Log source** | The product sends syslog or HTTPS | Set the sender, or copy the key into the product |

Inputs and presets need an administrator of the platform, because they make this server connect to other
addresses. Log sources need the permission `sources:write`.

**Example: Microsoft Entra ID sign-ins**

1. In Azure, create an app registration with the application permission `AuditLog.Read.All`, grant it, and create
   a client secret.
2. In OriSOC: Integrations, Catalog, "Entra ID sign-ins".
3. Enter the directory ID and the client ID, a name for the credential such as `entra-secret`, and the secret.
4. **Continue to the settings**, **Test the connection**, **Save input**.

Turn an integration off with "Read from it", without losing its position. When it is on again, it goes on where
it stopped.

## Credentials

Passwords, keys and tokens are stored under Integrations, Credentials.

- They are encrypted with AES-256-GCM. The key is `CREDENTIALS_KEY` in `.env`, which is not in the database.
- Nobody can read a value again, neither in the console nor through the API. Only the service that connects
  opens it.
- A credential belongs to one tenant. A copy of the row in another tenant cannot be opened.
- The page shows what uses each one. One that is in use cannot be deleted.
- A new value takes effect at once; the inputs that use it connect again.

Files work as well, for example when another tool rotates them: put the file into `secrets/TENANT/`
(`/etc/orisoc/secrets/TENANT/` with Ansible), and write its name where the form asks for a credential. When both
exist, the credential counts.

## Test a connection

**Test the connection** in the form of an input connects once with the settings that you see, reads a few
records, and shows what OriSOC would make of them. Nothing is stored, and the position does not move.

The service `inputs` does the test, because only it can reach the networks and secrets of the real input. An
answer takes at most half a minute.

## Any REST API

The input **Web API with JSON** reads any API that returns JSON. No code is needed.

| Setting | What it is for |
|---|---|
| `url`, `method`, `params`, `headers`, `body` | The request. `{since}`, `{until}`, `{cursor}`, `{page}` and `{offset}` are filled in. `time_format` says how times are written: `iso`, `iso_ms`, `epoch` or `epoch_ms`. |
| `auth` | `none`, `header` (a fixed token), `basic`, `query` (key in the address), `oauth2` (client credentials) |
| `items` | Where the records are in the answer, such as `value` or `data.alerts` |
| `id_field` | The field that makes a record unique, so that none is stored twice |
| `pagination` | `none`, `next_url`, `cursor`, `page`, `offset` or `link_header`, with `next_path` for the place of the next one |
| `time_field`, `overlap_seconds`, `start_minutes` | From where to go on, how much to read again for late records, and how far back to begin |
| `requests_per_minute`, `retries` | Limits of the API. A `Retry-After` is respected. |
| `fields`, `constants`, `value_map`, `when` | Turns the records into the [fields](CONNECTOR_CATALOG.md#fields) of OriSOC, when no format fits |
| `required` | Fields that a record must have. Others are counted as refused. |

**Example**: an invented ticket API that returns `{"data": {"items": [...]}, "next": "abc"}`.

```json
{
  "url": "https://api.tickets.example/v2/events",
  "params": {"updated_after": "{since}", "limit": "200"},
  "auth": "header", "auth_header": "X-Api-Key", "auth_file": "tickets-key",
  "items": "data.items", "id_field": "id",
  "pagination": "cursor", "next_path": "next", "page_param": "cursor",
  "time_field": "updated_at", "overlap_seconds": 120,
  "source_type": "tickets",
  "fields": {"user": "author.email", "src_ip": "client.ip", "action": "type"},
  "value_map": {"action": {"login": "logon", "login_failed": "logon"}},
  "constants": {"category": "authentication"}
}
```

The presets in `integrations/presets.yml` are such settings for 39 APIs. They are good examples to copy from.

**Client certificates.** Some services ask for a certificate instead of a password, or next to one. Store the
certificate and its key, both as PEM and the key without a password, as two credentials, and name them in the input. When
the service has a private CA, store that too. OriSOC reads them again for every connection, so a new certificate needs no
restart, and warns 30 days before one ends.

## Webhooks

For products that send an HTTP request when something happens, such as GitHub, GitLab or a payment service.

1. Add a log source of the kind HTTPS. The dialog shows its webhook address once:
   `https://soc.company.example/api/v1/hooks/KEY`.
2. Enter it in the product. **The address contains the key**, so treat it like a password. OriSOC never writes it
   into a log.
3. If the product signs its requests, store the secret as a credential, and fill in "Check the signature of
   webhooks": the header, such as `X-Hub-Signature-256`, and the name of the credential. OriSOC checks the
   HMAC-SHA256 of the body, as hex or base64, and refuses everything else.

The check that Okta makes before it sends events to an address is answered.

## HTTP event collector

Programs that can send to the HTTP Event Collector of Splunk can send to OriSOC without a change:

| | |
|---|---|
| Address | `https://soc.company.example/services/collector`, also `/event` and `/raw` |
| Token | The key of a log source of the kind HTTPS |
| Health check | `/services/collector/health` |

`time`, `host`, `source`, `sourcetype` and `fields` of the envelope are used. Acknowledgements
(`/services/collector/ack`) are not supported.

## Health and problems

**Integrations, Health** shows all of them together: how many work, fail or are silent, events in 24 hours and per
second, records that were not understood or only partly, the delay between an event and its arrival, and the
last success.

**Problems** lists what went wrong, without a look into the logs of containers:

| Kind | Usual cause | What to do |
|---|---|---|
| Sign-in failed | Expired secret, missing permission | Store the credential again. Compare the permissions with the ones that the catalog entry names. |
| Connection failed | Wrong address, firewall, DNS, certificate | Try the address from the server. For an own CA, put the certificate into `certs/` and name it as `ca_file`. |
| API error | Limit reached, changed API, wrong parameter | The message has the HTTP status. Lower `requests_per_minute`. |
| Data not understood | Another format than expected | Look at `parse_status:failed`, choose another format or [write one](NORMALIZER_GUIDE.md) |
| Settings | A value does not fit | The message names the setting |

An input that fails waits longer each time, up to five minutes, and goes on by itself. The same problem within an
hour is one line with a count. Entries are kept for 30 days.

For monitoring from outside, `/metrics` has `orisoc_inputs_failing` and the delay of each tenant, and the
included Grafana dashboard shows them.

## Where a data diode is in between

A data diode lets data pass in one direction only. Nothing that needs an answer works through it: no TCP, no
HTTPS, and no input that asks. These ways do:

| Way | How |
|---|---|
| Syslog over UDP, NetFlow, sFlow, SNMP traps | Point the devices at the sending side of the diode, and let the receiving side forward to OriSOC |
| Files | Many diodes copy files. Write the logs to files on the sending side, let the diode copy them into the import folder of OriSOC, and read them with the input "Files in a folder". |
| A remote collector with a file export | Not available. The collector needs an answer from the central server. |

The sender's address changes at the diode. Give each group of devices its own port or folder, so that their logs
can be told apart. UDP through a diode loses messages without a trace; send important logs twice, and let
OriSOC [combine](CONNECTOR_CATALOG.md#routing) repeats. **This was not tested with a real diode.**
