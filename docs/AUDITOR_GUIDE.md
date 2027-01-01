# Guide for auditors

What an auditor can do in OriSOC, how to check its files without trusting it, and what the checks do not prove.

- [Three ways to take part](#three-ways-to-take-part)
- [An audit from the plan to the end](#an-audit-from-the-plan-to-the-end)
- [Samples](#samples)
- [Check files on your own computer](#check-files-on-your-own-computer)
- [An independent copy of the audit log](#an-independent-copy-of-the-audit-log)
- [What this does not prove](#what-this-does-not-prove)

## Three ways to take part

| You are | You get | Who sets it up |
|---|---|---|
| On the team of the organization | The rights `audits:read` and `audits:write`, and you see the audits in which you take part | An administrator, with the role template `internal-auditor` |
| From outside, for a period | The role `auditor`, which works only while an audit names you. You see this audit, its evidence and nothing else. | **Access → Auditors**: who, which period, until when |
| Somebody who only gets files | A signed package and the public key | Whoever makes the package |

Everything you open is written down. The right ends at its date or at once when somebody takes it back.

## An audit from the plan to the end

![An audit](images/audits.png)

| Step | Where | What OriSOC insists on |
|---|---|---|
| 1. The plan of a year | **Audits → Plan of a year** | The largest risk comes first. Somebody else approves it. |
| 2. One audit | **New audit**: who ordered it, what is audited and what is not, the programs, the period, lead, team, reviewer, audited people | Whoever is audited is not on the team. The reviewer is neither. |
| 3. Independence | Each person on the team declares it | Without it, the field work cannot begin |
| 4. Begin | **Begin the field work** | The obligations of this day are kept with the audit. Later changes do not touch it. The steps of the [programs](AUDIT_AND_REPORT_COVERAGE.md) become working papers. |
| 5. Work | Papers, samples, and **Ask for evidence** | Who wrote a paper does not review it. Every version stays. |
| 6. Findings | What should be, what is, cause, what it can lead to, and the answer of the management | It closes only after a test by somebody who did not repair it |
| 7. Conclusion | **Write the conclusion** | **It is yours.** OriSOC writes none and proposes none. |
| 8. Close | **Close the audit** by the reviewer | No open paper |

There are programs for 13 areas with 75 steps. For 62 of them OriSOC has the list of what happened. For 13 it has none, such as a restore that somebody has to watch: the paper says what to ask for.

Audits can be internal, of a supplier or for a customer, independent, by an authority, for a contract, a readiness check, support for a certification, surveillance, a follow-up, a special investigation or continuous. They look at the design on one
day, or at the work over a period.

## Samples

1. **Draw a sample** and choose a list, such as "accounts created". OriSOC collects **everything** of the period first, and shows the number and a sum over all items.
2. Choose how: everything, by chance, every n-th, from each group, more from what is risky, or your own choice with a reason.
3. The start number of a draw by chance is kept. **Draw it again and compare** repeats it, and says whether something was added or is gone since then.
4. Judge each item. One that cannot be tested is replaced by the next of the same draw, with a reason.

A sample from an empty list proves nothing, and the page says so.

## Check files on your own computer

You need Python 3.9 or newer and the scripts of this repository. They use nothing else, and ask no server.

**First get the public key from somebody you trust**, such as by phone or on paper. Each file names a key too, but whoever makes a false file can name a false key.

```sh
# A report or an evidence package
python3 scripts/verify_evidence.py docs/examples/soc-daily.zip --key docs/examples/public-key.txt

# The audit log: Audits → Seal of the audit log → Take out 30 days with proof
python3 scripts/verify_audit_log.py docs/examples/audit-log.zip --key docs/examples/public-key.txt
```

```text
OK     7 files are as they were signed on … by tenant default with key …

12 checkpoints and 1542 records from … to …: everything fits.
Without --against, a history that was written again as a whole, with the key, would not show.
```

Try it with a damaged file, so that you know what a failure looks like:

```sh
cp docs/examples/soc-daily.zip /tmp/changed.zip
printf 'x' > /tmp/snapshot.json && (cd /tmp && zip -q changed.zip snapshot.json)
python3 scripts/verify_evidence.py /tmp/changed.zip --key docs/examples/public-key.txt; echo "ends with $?"
```

Both end with 0 when everything fits, 1 when something differs, and 2 when a file cannot be read.

## An independent copy of the audit log

![Seal of the audit log](images/audit-seal.png)

Every few minutes OriSOC counts a sum over all new records of its audit log, adds the sum of the checkpoint before, and signs it. So a record that was changed, removed or never arrived shows.

An administrator of the server could still write the whole history again. Only a copy that somebody else holds shows that. Run the receiver on a computer that the administrators of OriSOC cannot change:

```sh
AUDIT_RECEIVER_SECRET=… python3 scripts/audit_receiver.py --key public-key.txt --folder /srv/audit --listen 0.0.0.0:8787 --silence 20
```

Put HTTPS in front of it, and enter its address under **Audits → Seal of the audit log → Copy to another system**. The receiver checks each checkpoint, and reports by itself when one does not fit or when nothing came for 20 minutes, also when OriSOC was
told to be silent. Then compare:

```sh
python3 scripts/verify_audit_log.py export.zip --key public-key.txt --against /srv/audit/default.ndjson
```

## What this does not prove

| A check that passes says | It does not say |
|---|---|
| The file is as OriSOC signed it | That what the logs said was true. A source can lie, or send nothing. |
| No record of the audit log is missing or changed since its checkpoint | That an administrator of the server, with the database and the key, did not write a false one from some moment on. Only the independent copy tells. |
| OriSOC recorded what it was asked to do | What somebody did with root rights on the server, past OriSOC |
| The time is that of the server | That the clock of the server was right. There is no time stamp of a third party. |
| A control passed | That you comply. That is the conclusion of a person. |
