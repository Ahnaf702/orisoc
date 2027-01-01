# Kit for parsers

How to teach OriSOC a format, test it before anybody depends on it, and keep it working.

**First look whether you need one.** CEF, LEEF, JSON, key-value and syslog are read without anything. The [compatibility matrix](COMPATIBILITY_MATRIX.md) shows what each of the 126 normalizers fills.

- [Choose the way](#choose-the-way)
- [What a good event needs](#what-a-good-event-needs)
- [Test it with a sample](#test-it-with-a-sample)
- [Four ways to have no value](#four-ways-to-have-no-value)
- [Before you share it](#before-you-share-it)
- [When the product changes](#when-the-product-changes)

## Choose the way

| Way | Code | Works after | Full description |
|---|---|---|---|
| A format in the console | None | 15 seconds | [In the console](NORMALIZER_GUIDE.md#in-the-console) |
| A profile in `normalizers/*.yml` | None | The next release of yours | [A profile](NORMALIZER_GUIDE.md#a-profile) |
| A plugin in `plugins/` | Python | A restart | [Plugins](NORMALIZER_GUIDE.md#plugins) |
| A parser in the repository | Python | The next release of yours | [A parser in Python](NORMALIZER_GUIDE.md#a-parser-in-python) |

Take the first that can do it. A profile can do everything that a format in the console can, and brings its own tests.

## What a good event needs

| Field | Holds | Without it |
|---|---|---|
| `timestamp` | When it happened, by the clock of the source. When it arrived stands apart, in `received_at`. | Sequences are wrong |
| `category`, `action`, `outcome` | The [words of OriSOC](CONNECTOR_CATALOG.md#fields), such as `authentication`, `logon`, `failure` | Rules do not see it |
| `user` | Who acted | The wrong person is blamed |
| `target_user` | Whom it was done to | A new administrator has no name |
| `host` | The computer that it is about, not the log server | Assets and behavior are mixed |
| `src_ip`, `dst_ip` | From where, and to where | Address rules are blind |
| `fields.…` | Everything else, under its own name | It is lost for searches |

The original record is always kept in `raw`, as it came.

## Test it with a sample

![A source that is not ready](images/onboarding-sample.png)

**New sources → Connect a source**, or for an existing one **Look at the sample**:

1. Paste up to 1 MB of real records. Remove passwords and customer data first. **Nothing of the sample is stored**, only its sum and what was counted.
2. Choose what should read it, the time zone for records without one, and the fields that every record should have.
3. The page shows how many records could be read, how many have no time or one in the future, and for each field how often it has a value.
4. It names the rules that can work with this source, and those that lack a field.

Then **Put it into use**. When something is missing, that needs a reason, and the reason is kept. **Take it back** turns the source off again, or gives it its old settings.

On the command line, for profiles:

```sh
cd backend
python -m app.siem.profiles                    # every profile with its samples
python -m app.siem.profiles --show haproxy     # what one makes of its samples
```

## Four ways to have no value

| | Means | Example |
|---|---|---|
| Missing | The record does not have the field | A DNS query has no user |
| Sent as unknown | The record says itself that it does not know | `user=-`, `"user": "N/A"` |
| Not valid | There is something, and it is not what it should be | `src=999.1.1.1` |
| Hidden | It was made unreadable on purpose | `user=****` |

They are counted apart, because the repair is different: another setting at the source, another release, a better parser, or nothing.

## Before you share it

- [ ] At least one sample of each kind of event that it should read: a success, a failure, and one that it should **not** read
- [ ] Addresses from `192.0.2.0/24`, `198.51.100.0/24` or `203.0.113.0/24`, and no real name
- [ ] `verified: real` only when the lines came from the running product. Otherwise `samples`.
- [ ] `detect` is so exact that no other product fits. The tests run every sample through all normalizers.
- [ ] No field is guessed
- [ ] The product stands in `integrations/catalog.csv`
- [ ] `python -m app.siem.profiles`, `python -m app.siem.catalog`, `python -m tools.generate_docs` and `pytest tests/unit/test_profiles.py` pass

## When the product changes

- Raise `version` when the same record gives other fields than before. Stored events do not change.
- OriSOC watches the share of records that fill each field of a source. When it falls while the volume stays, the owner gets one message, and the rules that need the field are named. See
  [Health of log sources](ADMIN_GUIDE.md#health-of-log-sources).
- The control LOG-02 [fails](COMPLIANCE_GUIDE.md#controls), and reports of this time name the gap.

There is no separate package to install for writing parsers. The classes are those of `backend/app/siem/parsers/base.py`, and they can change with a new version, so test a plugin before an upgrade.
