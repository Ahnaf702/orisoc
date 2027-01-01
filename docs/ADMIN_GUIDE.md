# Guide for administrators

## First week

1. Create an account for each person under **Admin**. Shared accounts make the audit log useless.
2. Install [your own certificate](ANSIBLE_DEPLOYMENT.md#https), and copy the [backup passphrase](BACKUP_RESTORE.md#the-passphrase)
   into your password manager.
3. Connect the log sources in this order, because the first ones carry most of the detection: firewall,
   domain controllers, VPN and cloud sign-ins, Linux servers, endpoint protection, web servers.
4. Set **Alert when silent** for every source that normally sends all day.
5. After two days, open **Detections** and look at the number of alerts. Exclude harmless activity in the
   rules that are too loud.
6. Import your [assets](INCIDENT_RESPONSE_GUIDE.md#assets-and-vulnerabilities), at least the important ones.
7. Copy the backups to another system, and [restore one](BACKUP_RESTORE.md#try-a-restore) on a test machine.

## Users

Under Admin, New user. Roles are explained in the [guide for analysts](ANALYST_GUIDE.md#what-your-role-allows).
A new password, a new role or a disabled account ends that person's sessions within seconds. Accounts are
disabled, not deleted, so that the audit log keeps its names.

Locked out? Create another administrator on the server:

```sh
sudo orisoc run --rm -it backend python -m app.cli.create_admin you@company.example "Your Name"
```

Anybody who can reach the page can try passwords. Restrict that with `orisoc_web_networks`, and ask for a [second factor](#sign-in).

## Sign-in

**Admin → Sign-in** holds the rules for this tenant. As delivered, they are those of version 0.4: everybody uses a
password, and a second factor is everybody's own choice.

| Setting | What it does |
|---|---|
| Second factor | Optional, for administrators and approvers, or for everybody. Without one, a person sets it up at the next sign-in, before anything else opens. |
| End a session after minutes without use | 0: a session ends only at the time that `ACCESS_TOKEN_MINUTES` sets |
| Ask again for the password after minutes | Before changes to accounts and policies, and before approvals, when the last proof is older. 0 never asks. |
| Single sign-on | OpenID Connect: address of the provider, client id, the secret as a [credential](INTEGRATION_GUIDE.md#credentials), and which group gets which role |
| Who may use a password | Everybody, or only the emergency accounts that you name |

**Turn on single sign-on in this order.** Register OriSOC at your provider with the address
`https://siem.company.example/api/v1/auth/sso/callback`. Enter the settings, and test with a second browser while you
stay signed in with the first. Only then limit passwords to emergency accounts, of which you keep two, with long
passwords in a safe. A person who has an account here with the same address is linked only after a sign-in with the
password, so nobody takes over an account by an address at the provider.

**Nobody can sign in any more?** On the server:

```sh
sudo orisoc exec backend python -m app.cli.sign_in passwords          # everybody may use passwords again
sudo orisoc exec backend python -m app.cli.sign_in reset EMAIL        # remove the second factor of one account
```

**A lost phone.** The person uses a recovery code. Without one, an administrator removes the second factor under
**Admin → Users**. This ends the sessions of the account and is in the audit log.

**Tokens for other systems**, on the same page, belong to nobody's account. Each has its own rights, an end, and a last use. A token
cannot manage users, approve actions or make other tokens.

What was tested: a provider written for the tests, with signed tokens and PKCE. No product of a provider was connected.


### A company directory (LDAP)

**Admin → Sign-in → Company directory.** OriSOC looks the person up with an account that may only read, and then signs in to the directory with the password that was typed. It stores no
password.

- Only with encryption: `ldaps://`, or `ldap://` with StartTLS. Put the certificate of your authority into `certs/`, and its name into the form.
- For Active Directory: filter `(&(objectClass=user)(userPrincipalName={login}))`, and `objectGUID` as the attribute that never changes.
- Roles come from groups. The first line that fits decides. Nobody else gets in.
- An existing account is not taken over because the email is the same. The person connects it with `POST /auth/directory/link`.

Tested with OpenLDAP. Active Directory was not available.

### SAML 2.0

Give your provider the address of the metadata that the form shows, and enter its entity ID, address and certificate. OriSOC accepts only an answer that is signed by this certificate, belongs to a sign-in that
OriSOC began in the same browser, and was not used before. There is no sign-in that begins at the provider, and no sign-out from there. Encrypted assertions are not read.

### Passkeys

Everybody can add passkeys under **Account**. They need HTTPS, and work only at the address in `PUBLIC_URL`. A passkey asks for the PIN or finger of the device, so it counts as
two factors. An administrator can remove the keys of somebody who lost a device.

## Roles

![A new role from a template](images/roles.png)

**Admin → Roles** shows the built-in roles `viewer`, `analyst`, `admin` and `auditor`, and roles of your own. **New role** begins with one of 17 templates: administrators of the platform and of a tenant, manager, analysts of level 1 to 3, hunter, rule author,
responder, approver, auditor, compliance officer and approver, fraud team, management, customer, and programs. Change the rights, and save it under your name for it.

- You cannot give more rights than you have.
- The [access matrix](ACCESS_MATRIX.md) shows every right of every role, what limits it further, and the test that proves it.
- Some rights do not go together in one person, such as writing rules and approving them. OriSOC refuses the own approval in any case, and the control IAM-05 counts such people.
- Programs get a [token](#sign-in) and no role. A token can never approve, manage people or read referrals.

## Tenants

Only administrators of the first tenant see Admin, Tenants. Each tenant is a separate world with its own
sources, alerts, users, rules and cases.

1. Register it, with a short name and, if you want, a limit of events per second.
2. Create its databases on the server: `sudo orisoc run --rm migrate`.
3. Switch to it at the top of the page, and create its first administrator under Admin.
4. Add its log sources there. The sender's address or the key decides which tenant a log belongs to, so two
   tenants cannot use the same sender address.

To delete a tenant with everything in it:
`sudo orisoc run --rm migrate python -m app.cli.tenants remove NAME --delete-all-data`.

## Integrations

**Integrations** shows everything that sends or is read, with its health, statistics and problems, and the catalog to
connect more. The [integration guide](INTEGRATION_GUIDE.md) explains it, with [credentials](INTEGRATION_GUIDE.md#credentials)
and [what to do about a problem](INTEGRATION_GUIDE.md#health-and-problems). Inputs, connection tests and forwarding
need an administrator of the platform, because they make the server connect to other addresses.

## Messages

**Messages** decides who hears about security alerts, reports, cases and log sources. Nothing is sent until you make a
channel and a route.

1. For mail, set `SMTP_HOST`, `SMTP_FROM` and the login in `.env`, and start again. See
   [Configuration](CONFIGURATION.md#detection-and-notifications). For a chat, store its webhook address as a credential.
2. **Add channel**, then **Send test**. "Accepted" means that the mail server or the webhook took the message. Nobody
   can say more. "Unclear" means that the connection ended before it answered.
3. **Add route**: what, from which severity, and optionally only the work of one person. An alert route can also wait,
   and send only when nobody has taken the alert after so many minutes.

- **Contents.** A message names the rule, the severity, the time and a link. It names no users, computers or addresses,
  because mail passes servers of others. The link asks for a sign-in and shows only what the reader may see.
- **A receiver that is down** delays messages. OriSOC tries again after 1, 2, 5, 15 minutes and so on, nine times in a
  day. **History** shows every message, and **Send now** tries a failed one again. A message can arrive twice when a
  connection breaks at the wrong moment. Both have the same id.
- **Many alerts of one rule** at once are one message.
- **Maintenance.** Matching messages stay in the history and are not sent. Alerts are still raised.
- `ALERT_WEBHOOK_URL` works as before, next to the channels.

## The test event

`CANARY_MINUTES=5` sends a harmless event through the collector, the parser, the storage, a rule and, with
`CANARY_CHANNEL`, the messages. **Messages → Test event** shows how long each stage took. It raises no alert and counts
in no figure. When none came through for 30 minutes, Prometheus raises `TestEventMissing`. It reads the figure itself,
so it notices also when the messages of OriSOC are what is broken.

## Problems of the platform itself

With `COMPOSE_PROFILES=monitoring`, Prometheus watches OriSOC, and Alertmanager sends what it finds to
`MONITORING_EMAIL_TO` and `MONITORING_WEBHOOK_URL`, once when it starts and once when it is over. This way uses nothing
of OriSOC except the settings of the mail server. For the case that the whole server is gone, set
`MONITORING_HEARTBEAT_URL` to a service outside that expects a call every minute.

## Health of log sources

Every ten minutes, OriSOC compares what each source sends with the seven days before, and tells the route "Log sources"
once when something is lost and once when it is back:

- A source with a time limit is silent.
- A field that at least half of the events had is now in less than half as many. The message names the rules that need it.
- Many more lines than before are not understood.
- The number of events is a tenth or ten times of the usual.

It needs a day with at least 200 events to compare with. **Log sources** lists the problems of the last seven days.

## Language models

None is needed. **AI settings** holds the providers, the policy for what may leave the platform, and a log of every
request. The [AI integration guide](AI_INTEGRATION_GUIDE.md) shows the steps. Decide the policy together with whoever
answers for data protection, before you add a hosted model.

## Service desks and Fleet

**Integrations → Desks and computers.** Both are off until you turn them on.

- **Jira and ServiceNow.** A ticket holds the number and the severity of a case and a link, and the title only if you allow it. Notes go out only when somebody marks them. Changes come back every two minutes. When nobody knows whether
  a ticket was made, because the connection broke, OriSOC asks a person and does not make a second one.
- **Fleet** asks computers with osquery. Use an account with the role observer+. The questions are fixed, and each one is in the audit log.

Only simulators of these products answered so far. After you set one up, run the [check of real connections](#check-real-connections).

## Check real connections

```sh
docker compose exec backend python -m app.cli.verify_live           # what is on, and what was never checked
docker compose exec backend python -m app.cli.verify_live --run     # asks each one. It changes nothing.
```

It asks language models, archives, service desks, Fleet and the directory. Needs: the connection is turned on, and for a desk, one ticket with a link. Expected: `OK` and what was read. The result goes to the audit log as
`live.verify`. Mail and webhooks have **Send test** under Messages, and inputs have their own test.

## Use and service

**Use and service** shows events, bytes, alerts, cases and requests to models for each month, and when the disks are likely full. It needs 14 days of figures for that, and says so before. With several tenants, each one sees its own.

**People of the provider.** An administrator of the first tenant can open every tenant. A tenant can change that: **Ask for a grant each time**. From then on, a visit needs a grant with a reason and an end, given by somebody of the tenant.

## New sources

**New sources** leads a source from a sample to its use, and back: see [Onboard a log source](LOG_SOURCE_ONBOARDING.md#with-the-guided-way).

## Log sources

The page shows the state of each source, the events of the last 24 hours, and how many could not be
parsed. Details are in the [connector catalog](CONNECTOR_CATALOG.md).

- **Unknown senders** are stored, but nobody maintains them. Assign them to a source.
- **Not parsed**: the text is stored and can be searched, but rules cannot use it. Search for
  `source_name:"My source" parse_status:failed`, and add a format.
- **New key** replaces the key of an HTTPS source. The old one stops within 15 seconds.
- **Inputs** reads from Kafka, SQL, files and other places. The page shows when each one ran, what it
  brought, and its last error.
- **Routing** drops, tags, combines or forwards events before they are stored.
- **Keep for** applies to new events. "Also change events that are stored already" applies it to old ones;
  a shorter time then deletes events for good.

## Storage

Watch the free space on the disk with Docker's data, `/var/lib/docker`. The
[monitoring](DEPLOYMENT_GUIDE.md#monitoring) warns at 85%, if you turned it on. When the disk is full, new
events wait in the collector's spool (1 GB) and are then lost.

```sh
df -h /var/lib/docker
sudo orisoc exec clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" --query "
  SELECT source_name, formatReadableQuantity(count()) AS events, formatReadableSize(sum(length(raw))) AS text
  FROM analytics.security_events WHERE timestamp > now() - INTERVAL 1 DAY GROUP BY 1 ORDER BY count() DESC FORMAT Pretty"'
```

To save space, stop logging what nobody uses at the source, such as allowed connections between internal
servers. [Routing](CONNECTOR_CATALOG.md#routing) can drop it here instead. Shorter retention is the next step,
and then [cold storage](DEPLOYMENT_GUIDE.md#cold-storage).

## Services

Under Log sources, Services shows if the collector and the detector are running. On the server:

```sh
sudo orisoc ps
sudo orisoc verify
sudo orisoc logs --since 1h detector | grep ERROR
```

| Service | If it stops |
|---|---|
| `collector` | Syslog is lost, except from senders that wait and retry, such as rsyslog over TCP or TLS |
| `detector` | No new alerts. It catches up to 24 hours after a restart. |
| `backend` | No web app and no HTTPS intake. Agents wait and retry. |
| `inputs` | Kafka, SQL and the others are not read, and connections cannot be tested. They go on where they stopped. |
| `postgres` | No cases, assets or response. Logs are still stored. |
| `clickhouse` | Web app down. Syslog waits in the spool, up to `SPOOL_MAX_BYTES`. |

Nothing outside the server notices when the whole server is down. Monitor it from another system, for
example by requesting `https://siem.company.example/`.

## Audit log

**Admin → Audit log**: sign-ins, denied access, questions, exports, opened events, look-ups, response actions, reports and who opened them, questions by MCP, and
every change to alerts, cases, assets, rules, sources, inputs, users, roles and tenants. It is kept for 365 days. The application can add
records but not change them, and it writes no password, key or whole question to a model there.

Every few minutes it is [sealed](AUDITOR_GUIDE.md#an-independent-copy-of-the-audit-log). Send the copy to a computer that other people run. Without it, the seal protects against mistakes and not against administrators.

## Regular tasks

| Every | Do |
|---|---|
| Day | Look at silent sources, failing inputs and rules, and actions that wait for approval |
| Week | Check that the backup ran: `systemctl status orisoc-backup` |
| Month | `sudo apt upgrade`, and [upgrade](UPGRADING.md) OriSOC. Review accounts. |
| Month | **Evidence → Changed settings**: what differs from the settings that somebody accepted? It shows the version of OriSOC too. |
| Three months | Look at the log of AI requests, if a hosted model is used. Restore a backup on a test machine. Review the rules with the analysts. |
