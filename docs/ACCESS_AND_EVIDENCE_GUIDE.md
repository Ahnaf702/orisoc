# Access and evidence

Who may do what for how long, what cannot be deleted, and how somebody else checks it.

- [Rights for a time](#rights-for-a-time)
- [Reviews](#reviews)
- [Limits on the logs](#limits-on-the-logs)
- [Compartments](#compartments)
- [Exports with a second person](#exports-with-a-second-person)
- [Holds](#holds)
- [Signed packages](#signed-packages)
- [Archives](#archives)
- [Settings that changed](#settings-that-changed)
- [What these parts cannot do](#what-these-parts-cannot-do)

"Another person" means another person. Enter accounts that belong to one person with `PUT /access/persons`, and they count as one in every
approval on this page.

## Rights for a time

Give people a small role, and more only when they need it.

1. **Account → Ask for rights**: which rights, why, the number of the ticket, and for how long. At most a day.
2. Another administrator decides under **Access**. Nobody can give rights that they do not have themselves.
3. The rights end by the clock, or earlier with **Give back**.
4. Another person then looks at what was done with them, and writes down what they found.

A request that nobody decided is void after a day.

## Reviews

**Access → Reviews → Start a review.** It notes every account and every token with its rights, its last use, its second factor and its
owner, as they are at that moment. Somebody decides for each: keep, with a reason, or remove. **Remove works at once**: the account is turned
off, or the token revoked. Nobody decides about the own account. A review can be closed only when nothing is open.

Tokens for other systems have an owner and a purpose. Look first at those that were not used for 60 days.

## Limits on the logs

**Access → What people see.** A limit names people or roles, the log sources that they see, and the fields that they do not see.

- It holds for searches, counts, suggestions, exports, expressions and the original record.
- A hidden field cannot be searched either, because an answer "3 events" would give it away.
- Alerts, dashboards, reports, behavior analysis and the assistant are made from all logs. **People with a limit cannot open them.** That is strict, and
  safe.
- Several limits for one person add up to less, not to more.

## Compartments

A case in a compartment exists only for its members. Everybody else gets "does not exist", in lists, search, statistics, reports and the
assistant, and the database itself enforces it. Administrators are no exception. They can change the members, and that is in the audit log and in the
[comparison of settings](#settings-that-changed).

Choose the compartment on the page of the case. Only members can do that.

**Version 0.5 knows no compartments.** After a way back to it, everybody who may read cases sees these too. See [Upgrades](UPGRADING.md#from-05).

## Exports with a second person

**Access → Exports → Change the rule**: from how many events on, and for which log sources always. The page Logs then offers to ask. After the
approval, the same person gets the same search, once, within a day. Each line of the file ends with who got it and when.

## Holds

An order says that certain events must be kept. **Evidence → Holds → New hold**: a name, the number of the order, a search and a period.

- OriSOC copies the matching events. The copies stay when the retention of the log is over.
- Events that arrive later and match are copied too.
- **Check** compares the copies with the sums in the chain of custody. A changed, added or missing copy is named.
- Two people release a hold: one asks with a reason, another agrees. Only then the copies go.

Holds are in the normal [backup](BACKUP_RESTORE.md). After a restore, check them once.

## Signed packages

Evidence packages of a case and of a [period](COMPLIANCE_GUIDE.md#a-file-for-the-auditor) are signed with Ed25519. Whoever receives one needs the
public key **on another way than the package**: read it out, or print it. It is under **Evidence → Archives and keys**.

```sh
python3 verify_evidence.py case-12.zip --key "b3JpLi4u..."
```

`scripts/verify_evidence.py` needs Python and nothing else, no OriSOC and no library. It ends with 1 when a file was changed, added, or is missing.

A new key signs from now on. Old keys stay listed, so older packages can still be checked. The private key is encrypted with
`CREDENTIALS_KEY`.

## Archives

A storage of its own keeps what even an administrator of OriSOC cannot delete. **Evidence → Archives and keys → Add storage**:

| Kind | Lock |
|---|---|
| Object storage over the S3 protocol | `COMPLIANCE`: nobody can shorten it. `GOVERNANCE`: people with a special right can. The bucket has to be made **with object lock**. |
| HDFS over WebHDFS | None that OriSOC sets |

OriSOC asks the storage afterwards whether the lock is there, and writes down what it answered. "No lock confirmed" means: the file is there, and the storage
does not protect it. On the page of a case, **Archive the signed package** sends it.

Start with a short time. A lock for ten years on a test file stays for ten years.

## Settings that changed

**Evidence → Changed settings.** Look at your settings once, then **Accept the settings as they are**. From then on OriSOC shows each difference: language
models and what they may see, sign-in, roles, rules, routing, retention, exports, limits, compartments, playbooks, desks and the release. It tells each new difference once, by
[message](ADMIN_GUIDE.md#messages). It stores sums and no values.

## What these parts cannot do

- Somebody with root on the server can change databases and programs. Forward the [audit log](SECURITY_HARDENING.md#audit) to another system, and use an archive with a lock.
- The mark in an export is a column. It shows an honest person whose file it is, and does not stop a dishonest one.
- There are no keys of the bank: no security module and no outside key service.
