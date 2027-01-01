# From an empty server to the first report

One path for somebody who does this for the first time: an empty Ubuntu server at the beginning, and at the end a log source, an alert, a case, a playbook, a report and a backup that you restored. Plan two hours.

Each step says what to type, **what you should see**, and what to do when you do not. Words in capitals and `siem.company.example` are examples: put in your own.

| | Step | You have afterwards |
|---|---|---|
| 1 | [The server and its name](#1-the-server-and-its-name) | A name that leads to the server |
| 2 | [Get OriSOC and set three values](#2-get-orisoc-and-set-three-values) | A settings file |
| 3 | [The certificate](#3-the-certificate) | HTTPS without a warning, or a warning that you understand |
| 4 | [Check, then install](#4-check-then-install) | OriSOC runs |
| 5 | [Sign in, second factor](#5-sign-in-and-turn-on-the-second-factor) | An account that a stolen password does not open |
| 6 | [The first source](#6-the-first-log-source) | Records that you can trust |
| 7 | [The first alert](#7-the-first-alert) | Something found |
| 8 | [The first case](#8-the-first-case) | Somebody works on it |
| 9 | [A playbook, simulated](#9-a-playbook-simulated) | A plan that ran, and touched nothing |
| 10 | [The first report](#10-the-first-report) | A file to show |
| 11 | [Backup and restore](#11-backup-and-restore) | A backup that works |
| 12 | [What is next](#12-what-is-next) | |

**To try it on a laptop instead**, with invented data and without a server name: [README](../README.md#try-it-on-your-own-computer). Steps 6 to 10 are the same there.

## 1. The server and its name

You need Ubuntu Server 24.04 or 22.04 with 4 CPU cores, 8 GB of memory, 50 GB of free SSD, and a user with `sudo`. [Step by step for a virtual machine](DEPLOY_UBUNTU_24_04.md#step-1-create-the-virtual-machine).

Ask whoever manages your DNS for an **A record**: `siem.company.example` leads to the address of the server. Then, on the server:

```sh
getent hosts siem.company.example
timedatectl | grep synchronized
```

**You should see** the address of the server, and `System clock synchronized: yes`. Nothing after the first command: the record is not there yet. `no` after the second: allow NTP (UDP 123) to your time server. Rules compare times, so this matters.

## 2. Get OriSOC and set three values

```sh
sudo apt update && sudo apt install -y git
git clone https://github.com/Ahnaf702/orisoc.git ~/orisoc
cd ~/orisoc/ansible
cp inventory/group_vars/local.yml.example inventory/group_vars/local.yml
nano inventory/group_vars/local.yml
```

```yaml
orisoc_domain: siem.company.example
orisoc_admin_email: you@company.example
orisoc_syslog_networks: [10.0.0.0/8]      # only these may send logs
```

**Never put this file into Git.** It is left out already.

## 3. The certificate

Without one, OriSOC makes its own, and browsers warn. That is fine for a trial.

With one from your company: put the certificate with its whole chain and the key next to each other, and add two lines to `local.yml`:

```yaml
orisoc_tls_cert: files/siem.crt
orisoc_tls_key: files/siem.key
```

## 4. Check, then install

```sh
sudo ./install.sh playbooks/preflight.yml     # looks, and changes nothing
```

**You should see** lines that begin with `ok`. Read those with `WARN`. Correct those with `BLOCK` first: [what each one means](DEPLOY_UBUNTU_24_04.md#preflight-messages).

```sh
sudo ./install.sh
```

**You should see**, after 3 to 15 minutes:

```text
- ok    web app answers at https://127.0.0.1:443
- ok    UDP and TCP messages are stored (2 of 2)
- Everything works.
```

Something else? Run it again: it continues where it stopped. Then look at [Troubleshooting](TROUBLESHOOTING.md#installation-and-start).

## 5. Sign in and turn on the second factor

```sh
sudo cat /etc/orisoc/admin-password
```

1. Open `https://siem.company.example`, and sign in with your address and this password.
2. **Account → Second factor**. Scan the picture with an app for codes, and type the code.
3. **Keep the recovery codes** in a safe. They are shown once.
4. Change the password on the same page. Then `sudo rm /etc/orisoc/admin-password`.
5. **Admin → New user**: one account for each person. You need a second one in the steps below, because nobody can approve the own work. Give it the role `admin` for this trial.

**You should see** that the next sign-in asks for a code. Codes are refused? The clock of the phone or the server is wrong.

## 6. The first log source

On another Linux server, in `/etc/rsyslog.d/90-orisoc.conf`:

```text
auth,authpriv.* @@siem.company.example:514
```

```sh
sudo systemctl restart rsyslog
logger -p auth.info "hello from $(hostname)"
```

1. **New sources → Connect a source**: a name such as "Linux servers", read as `linux`, by syslog, and the address of this server as the sender.
2. Paste two or three lines of its `/var/log/auth.log`, and **Look at the sample**. **You should see** that all records can be read, and that `host` has a value in each.
3. **Put it into use**.

**The first event that you checked:** sign in to that server once with a wrong password. Under **Logs**, search:

```text
source_name:"Linux servers" action:logon outcome:failure
```

**You should see** your attempt. Open it, and compare it with the original line below it: is the person right, the address, the computer, the time? This comparison is the whole point of this step.

Nothing there? **Log sources → Unknown senders** shows who sends without being known. Nothing there either: the firewall, or the network in `orisoc_syslog_networks`.

## 7. The first alert

Twelve invented attempts from an address that belongs to nobody. On the OriSOC server:

```sh
for i in $(seq 12); do
  logger --server 127.0.0.1 --port 514 --udp --tag sshd "Failed password for root from 203.0.113.9 port $((4711+i)) ssh2"
done
```

**You should see** under **Alerts**, within two minutes: *Brute force from one address: 203.0.113.9*. Open it. "Why this was raised" explains the rule, and the events are below it.

## 8. The first case

1. **Open a case** in the alert, and give it a title.
2. The case shows the alert, the times and an analysis. Write a note. Set the status to *Investigating*.

**You should see** your name under "Assigned to", and the first step under **Times** as done.

Everything from step 6 to here, checked by a program: `sudo ./install.sh playbooks/acceptance.yml`. It needs the first password and an account without a second factor, so run it before step 5 or leave it out.

## 9. A playbook, simulated

1. **Playbooks → Library → Suspicious sign-in or stolen session**. Look at the picture, and **Try it** with an example. Nothing happens anywhere.
2. **Take it as a draft**.
3. Sign in with the **second account**, open the draft, and **Put it into use**. With the first account this button is missing, on purpose.
4. **Start** it with a user and an address of your choice, and answer its questions.

**You should see** under **Response** actions with the word *Simulated*. No account was locked and no address was blocked. That stays so until somebody [turns live actions on](INCIDENT_RESPONSE_GUIDE.md#turn-on-live-actions).

## 10. The first report

1. **Reporting → Catalog → SOC manager, daily**, then **Make** and **Make the report**.
2. The second account opens it, **I reviewed it**, then **Approve it as final**.
3. Get the PDF, and **All with proof (zip)**.
4. Check the file on any computer with the repository. The public key is under **Evidence → Archives and keys**:

   ```sh
   python3 scripts/verify_evidence.py REPORT.zip --key PUBLIC_KEY
   ```

**You should see** `OK` and the number of files. Many figures in the report are "not known", because nobody set them up yet. That is right: OriSOC does not write 0 when it does not know.

## 11. Backup and restore

```sh
sudo cat /etc/orisoc/backup-passphrase           # into your password manager, now
sudo orisoc backup
sudo ls -t /var/backups/orisoc | head -3
sudo orisoc restore /var/backups/orisoc/FILE.tar.gpg --check      # changes nothing
```

**You should see** that the file is complete. Then try it for real, **today, while nothing is lost when it fails**:

```sh
sudo orisoc restore /var/backups/orisoc/FILE.tar.gpg          # asks you to type: restore
sudo orisoc verify
```

**You should see** `Everything works.`, and your case in the console. Copy the file to another computer. A backup on the same disk dies with the disk.

## 12. What is next

| | |
|---|---|
| Before you depend on it | [Production readiness](PRODUCTION_READINESS.md), [Security hardening](SECURITY_HARDENING.md) |
| The next sources | Firewall, domain controllers, VPN: [Onboard a log source](LOG_SOURCE_ONBOARDING.md) |
| Your team | [Guide for analysts](ANALYST_GUIDE.md), and roles from [templates](ADMIN_GUIDE.md#roles) |
| Laws and audits | [Compliance guide](COMPLIANCE_GUIDE.md). Talk to your legal people first. |
| A new version | [Upgrades](UPGRADING.md) |
