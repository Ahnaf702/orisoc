# Normalizer guide

A normalizer turns a record of a product into an event with the [fields](CONNECTOR_CATALOG.md#fields) of OriSOC.
Rules, searches and dashboards then work for it without a change. There are four ways to add one:

| Way | For | Where | Needs |
|---|---|---|---|
| [In the console](#in-the-console) | One format in your organization | Log sources, New format | Nothing. Works within 15 seconds. |
| [A profile](#a-profile) | A product that others use too | A block in `normalizers/*.yml` | A new release. Tests come with it. |
| [A parser in Python](#a-parser-in-python) | Formats that a description cannot express | `backend/app/siem/parsers/` | A new release |
| [A plugin](#plugins) | Your own parser or input, without a change of the repository | The folder `plugins/` on the server | A restart |

- [How a record finds its normalizer](#how-a-record-finds-its-normalizer)
- [Rules for good events](#rules-for-good-events)
- [Versions](#versions)

## How a record finds its normalizer

```mermaid
flowchart TB
    record["Record"] --> fixed{"Does the source<br/>name a format?"}
    fixed -- yes --> parse
    fixed -- no --> custom["Formats from the console"] --> plugins["Plugins"] --> clear["Built-in parsers for formats<br/>with a clear mark"] --> profiles["Profiles"] --> general["General formats:<br/>Linux, CEF, LEEF, JSON, syslog"]
    custom & plugins & clear & profiles & general -- "the first that fits" --> parse["Parse"] --> normalize["Clean the values: lower case,<br/>addresses, times, severities"] --> event["Event with the original record"]
    parse -- fails --> kept["Kept as text,<br/>parse_status: failed"]
```

Nothing is thrown away. A record that no normalizer understands is stored with its text, can be searched, and is
counted as "not understood".

## Rules for good events

| Do | Because |
|---|---|
| Use the words of `action`, `category` and `outcome` from the [list of fields](CONNECTOR_CATALOG.md#fields) | Rules look for `action:logon outcome:failure`, not for "LOGIN_FAIL" |
| Put the acting person into `user`, and the changed account into `target_user` | Otherwise a rule blames the wrong one |
| Put the computer that the event is about into `host`, and not the log server | Assets and behavior are kept per host |
| Set `src_ip` to where it came from, seen from the event | Address rules group by it |
| Leave a field empty when the record does not say it | A guess is worse than a gap |
| Keep everything else under its own name | It is searchable as `fields.name` |

## In the console

[Add a format of your own](CONNECTOR_CATALOG.md#add-a-format-of-your-own) shows an example. The form has the same
settings as a profile. Paste real lines, select Test, and look at the result before you save.

## A profile

A profile is a block in a file of `normalizers/`. This one is included, and reads the HTTP log of HAProxy:

```yaml
- id: haproxy
  title: HAProxy HTTP log
  vendor: HAProxy
  product: HAProxy
  covers: Requests in the format "option httplog"
  verified: real                       # or samples: written after the documentation
  detect: '\bhaproxy\[\d+\]: \S+:\d+ \[\d\d/[A-Z][a-z]{2}/\d{4}:'
  normalize:
    format: regex
    pattern: '^(?P<src_ip>[0-9a-fA-F.:]+):(?P<src_port>\d+) \[(?P<at>[^\]]+)\] ...'
    extract:
      request: ['^(?P<http_method>[A-Z]+) (?P<url>\S+)']
    timestamp_field: at
    timestamp_format: '%d/%b/%Y:%H:%M:%S.%f'
    constants: {category: web, action: web_request, outcome: success}
    when:
      - {path: http_status, is: '^([45]|-1)', set: {outcome: failure}}
  samples:
    - line: '<134>Dec 25 10:15:00 lb1 haproxy[1234]: 203.0.113.45:51515 [25/Dec/2026:10:15:00.123] ...'
      expect: {action: web_request, outcome: failure, src_ip: 203.0.113.45, http_status: 403, host: lb1}
```

| Setting | Meaning |
|---|---|
| `detect` | An expression on the whole line, or on the compact JSON. Make it exact enough that no other product fits. |
| `format` | `regex`, `key_value`, `json` (also XML), `csv`, `cef` or `leef`. The last two only add what the vendor means. |
| `fields` | `ours: theirs`. A path such as `actor.ip` reaches into JSON. |
| `constants` | The same for every record |
| `value_map` | Their words to ours: `outcome: {DENIED: failure, OK: success}` |
| `extract` | Takes one value apart with named groups. The path `message` is everything. |
| `when` | A list of conditions. Each sets values when the value at `path` matches the expression `is`. When several fit, the last one wins. |
| `severity_scale` | The lowest numbers of low, medium, high and critical, when the vendor sends a number |
| `pair_separator`, `pair_assign` | For key and value: `,` and `:` read `a: 1, b: 2` |
| `timestamp_field`, `timestamp_format` | Where the time is. Common notations are recognized without a format. |
| `samples` | At least one line, and what has to come out of it. **This is the test.** |

Check it:

```sh
cd backend
python -m app.siem.profiles                    # all profiles with their samples
python -m app.siem.profiles --show haproxy     # what one profile makes of its samples
```

Then add the product to `integrations/catalog.csv`, and run `python -m app.siem.catalog` and
`python -m tools.generate_docs`. Write `verified: real` only when the lines came from the running product.

## A parser in Python

For binary formats, or when one product writes many different lines. Add a class to `backend/app/siem/parsers/`:

```python
from app.siem.parsers.base import Parser, base, register


@register
class Door(Parser):
    name, title = "acme_door", "Acme door controller"
    vendor, product = "Acme", "Door controller"
    sample = "ACME door=3 badge=1234 user=alice result=denied"

    def matches(self, message, record, env):
        # record is the dictionary when the line is JSON or XML, and None otherwise
        return record is None and message.startswith("ACME door=")

    def parse(self, message, record, env):
        values = dict(part.split("=", 1) for part in message.split()[1:])
        event = base(env, self, message)          # time, host and severity of the envelope
        event.update(
            category="authentication", action="logon", user=values.get("user", ""),
            outcome="failure" if values.get("result") == "denied" else "success",
            host=f"door-{values.get('door', '')}",
        )
        event["fields"] = {"badge": values.get("badge", "")}
        return event
```

Look at `backend/app/siem/parsers/base.py` for what an envelope (`env`) holds, and at a short parser such as `okta.py`. Add
the expected result of the sample to `backend/tests/unit/test_siem_parsers.py`; the tests ask for it.

## Plugins

Files in `plugins/` (`PLUGINS_DIR`) are loaded by the backend, the collector and the inputs when they start. They
can register parsers, as above, and inputs:

```python
from pydantic import Field

from app.siem.inputs import Fetched, Input, register
from app.siem.inputs.base import Common, InputError, Url


@register
class AcmeInput(Input):
    kind, title = "acme_doors", "Acme door controller API"

    class Settings(Common):                  # schedule, format, time zone and retention
        url: Url
        key_file: str = Field(max_length=100)    # the name of a credential

    def fetch(self, position):
        reply = self.setup.client.get(
            f"{self.s.url}/events", params={"after": position.get("last", 0)},
            headers={"X-Key": self.setup.secret(self.s.key_file)},
        )
        if reply.status_code == 401:
            raise InputError("The controller refused the key.", "auth")
        reply.raise_for_status()
        records = reply.json()
        last = max((r["id"] for r in records), default=position.get("last", 0))
        # The position is stored together with the records, so nothing is lost or read twice.
        return Fetched(records, {"last": last})
```

Restart the services: `orisoc restart backend collector inputs`. The input then appears in the console with a form that
is made from its settings, and with everything that the included ones have: schedule, retries, credentials,
connection test, health and problems.

- **A plugin runs with the rights of the service.** Put only code there that you have read. The folder is mounted
  read-only, and nothing in the console can write to it.
- A file with an error is skipped and reported in the log. The rest goes on.
- Interfaces can change with a new version. Test your plugins before an upgrade.

## Versions

Every normalizer and input has a `version`. It goes up when the same record gives other fields than before. The
API shows it (`GET /api/v1/integrations/normalizers`), and so does the page Integrations, Normalizers. Events that are
stored already do not change.
