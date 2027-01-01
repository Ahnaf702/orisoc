# Test report of the deployment

What was run for the deployment on Ubuntu Server 24.04, and with which result. 27 December 2026, OriSOC 0.4.0 with the
changes listed as "Unreleased" in the [changelog](../CHANGELOG.md). Installing 0.5.0 on Ubuntu 24.04, the upgrade to 0.6.0, the way back and a
failed upgrade were run again on 1 January 2027: see the [test report](TEST_REPORT.md#results).

**Conclusion: ready for a proof of concept. Not shown to be ready for production**, because
[critical checks](#not-run) were not run.

- [Where it was tested](#where-it-was-tested)
- [Results](#results)
- [Not run](#not-run)
- [Found and corrected](#found-and-corrected)
- [Run it yourself](#run-it-yourself)

## Where it was tested

Three separate system containers with Ubuntu 24.04.5 LTS and systemd, each with its own Docker, on one machine with 2 CPUs and
8 GB of memory.

The third one was only for check 25. The first two:

| | Server A | Server B |
|---|---|---|
| Ansible runs | On the server, `sudo ./install.sh` | On server A, over SSH as an ordinary user with a sudo password |
| First password | Set in an encrypted vault | Another one, in another vault |

**They are not virtual machines.** They share the kernel of the machine below, and their clock is not synchronized by
themselves. The test network needs a proxy, so packages came through it, and the base images were loaded from a file.
Docker 29.1.3, Compose 2.40.3, ansible-core 2.21.7.

## Results

| # | Check | Result | Seen |
|---|---|---|---|
| 1 | Preflight with 8 wrong settings, profile `production` | passed | 8 lines `BLOCK`, stop, no user, folder or Docker on the server. Only `python3-venv` for Ansible itself was added, by `install.sh`. |
| 2 | Preflight with a used port | passed | `BLOCK Ports: tcp/80 already used` |
| 3 | Preflight with a wrong key, a wrong name, an expiring certificate, no certificate file | passed | Each one named. Name and date were checked with the script alone, the others with the playbook. |
| 4 | Fresh deployment with one command, server A | passed | 2 min 48 s, 11 of 11 health checks, `failed=0` |
| 5 | Fresh deployment over SSH, server B | passed | 11 of 11 health checks, `failed=0` |
| 6 | The same command again, A and B | passed | `changed=0`, the same containers with the same start times |
| 7 | Password from the vault works, and is not in the output of Ansible | passed | |
| 8 | Event, search, alert, case, evidence, closed (`acceptance.yml`) | passed | 9 of 9 steps, A and B |
| 9 | Reboot of server A | passed | Console after 22 s. The case, its 12 events and its alert are there, firewall rules too. |
| 10 | Reboot of server B | passed | All checks pass after about a minute. **A check made a few seconds after the start fails**, because services are still starting. |
| 11 | Ports seen from another machine | passed | Open: 80, 443, 514, 6514. Closed: 5432, 8000, 8123, 8443, 9000, 9090, 3000. |
| 12 | Settings, keys and backups on disk | passed | Settings and passphrase 600 root, private key 640 for root and the service account, folder of backups 700 |
| 13 | `configure.yml --check --diff` with one change | passed | Shows it, changes nothing |
| 14 | `release.yml --check` and `deploy.yml --check` on an installed server | passed | `changed=0` |
| 15 | `--check` on a fresh server | failed | Not possible, because Docker is not there yet. The preflight is the check for that. |
| 16 | Backup, and copy to the machine with Ansible | passed | Encrypted, with a checksum |
| 17 | Upgrade to a newer version | passed | Backup, switch, checks. The console did not answer for 16 s. |
| 18 | Upgrade to a version that is broken on purpose | passed | Stopped, the earlier version ran again by itself, data complete |
| 19 | Rollback without consent | passed | Shows the plan, changes nothing |
| 20 | Rollback with consent | passed | The older release runs with the present data, `acceptance.yml` passes on it |
| 21 | Rollback to a release that does not work | passed | The present one was started again |
| 22 | Restore without consent, with a damaged file, with the wrong passphrase | passed | Refused, the installation still passes its checks |
| 23 | **Restore of A's backup on the separate server B** | passed | 28 s for a backup of 0.5 MB. A's administrator, case, events and alert are on B, and new events raise alerts. |
| 24 | A certificate and key of your own, made for the test | passed | `curl` verified it by its name |
| 25 | Fresh deployment from the ZIP package on a third, empty server, with the settings copied from `local.yml.example` and a random first password; the same again; `acceptance.yml` | passed | `failed=0`, then `changed=0`, then 9 of 9 steps |
| 26 | Settings for production together, on a fourth server: certificate of a private CA with an intermediate, networks for the console and for log senders, `orisoc_monitoring: true`, backups with the settings | passed | 11 of 11 health checks, `acceptance.yml`, then `changed=0`. The chain is trusted from the root certificate. Prometheus reads all 3 targets. |
| 27 | All other checks of the profile `production` | passed | Its clock was not synchronized, and CPU, memory and disk were too small. These lines were the only ones with `BLOCK`, some after lowering the limits for the test. |
| 28 | Ports from a machine outside the two network lists | passed | None open |
| 29 | UFW turned on next to OriSOC, and a reboot | passed | All checks pass |
| 30 | Backup copied by the nightly service with rsync and a key that can do nothing else | passed | To an account on the same machine |
| 31 | `ansible-lint` (profile production), syntax of all playbooks, `shellcheck`, `ruff` | passed | No findings |

## Not run

| Check | Critical for production | Why not |
|---|---|---|
| Steps 1 and 2 of the [guide](DEPLOY_UBUNTU_24_04.md): virtual machine in ESXi or VirtualBox, Ubuntu installer | yes | No hypervisor available. The labels are from their usual screens. |
| Deployment on a virtual or physical machine | yes | The same. The [appliance](APPLIANCE_GUIDE.md) was started in an emulated machine with a kernel of its own, with the earlier playbooks. |
| Preflight with the profile `production` passes on a server of that size | yes | No machine with 4 CPUs, 16 GB and a synchronized clock |
| Load for hours or days, more than 8,600 events a second, terabytes of data | yes | No such machine. Sizes in the guide are estimates. |
| Restore of a large backup, and its duration | yes | The same |
| Log senders of real vendors | yes | Only invented events were used |
| High availability | yes | OriSOC has no database cluster |
| Security test by somebody else | yes | |
| Certificate of a public CA, and its renewal | yes | No public name |
| Download of base images from Docker Hub inside the playbook | no | The test network cannot do it without a file. The address was reachable. |
| Ubuntu 22.04 with this release of the playbooks | no | Tested with [earlier ones](ANSIBLE_DEPLOYMENT.md#what-was-tested) |
| arm64 | no | No machine |
| Clicking through step 7 by hand | no | The same steps ran through the API that the console uses |

## Found and corrected

| Found by | Problem | Now |
|---|---|---|
| Check 26 | With a disk of its own for `/var/lib/docker`, the checks measured the system disk, and refused a correct server | They measure the data disk |
| Check 1 | In a folder that everybody can write to, Ansible ignored its own settings and did not find the roles | `install.sh` names the settings file |
| Check 21 | After a failed upgrade, rollback chose the newer, broken release. Its checks noticed, and went back. | Only older releases are chosen |
| Check 24 | A relative path such as `files/siem.crt`, as in the examples, was not found | It begins in the folder `ansible` |
| Check 16 | A copied backup had the usual permissions of the user | Only the user can read it |
| Check 5 | A sudo password in the vault is read too late | The guide uses `-K` |

## Run it yourself

On a new virtual machine, in this order. Write down each result.

```sh
cd ~/orisoc/ansible
sudo ./install.sh playbooks/preflight.yml                       # no BLOCK
sudo ./install.sh                                               # Everything works, failed=0
sudo ./install.sh                                               # changed=0
sudo ./install.sh playbooks/acceptance.yml                      # All steps passed
sudo reboot
# two minutes later
sudo ./install.sh playbooks/acceptance.yml -e recheck=yes       # All steps passed
sudo ./install.sh playbooks/backup.yml                          # Saved ...
```

Then the restore on a second machine, as in the [runbook](OPERATOR_RUNBOOK.md#recover-a-lost-server), and the list
[before you go live](PRODUCTION_READINESS.md#before-you-go-live).
