# Audits and reports: what is there

<!-- Written by backend/tools/governance_docs.py. Do not edit. -->

One row for each step of the 13 audit programs, and one for each named report. *Implemented* means that OriSOC collects the population or the figures itself, and that a test reads them. *Partial* means that a part of the evidence is outside OriSOC, and the row says which. A report whose source is missing says so, and never shows a zero for it.

Nothing here was checked by an auditor or an authority. The tests use invented data.

| Asked for | Rows | Implemented | Partial |
|---|---|---|---|
| Steps of audits | 75 | 62 | 13 |
| Named reports | 168 | 158 | 10 |

Where the code is:

* Audits: `compliance/programs.yml`, `backend/app/compliance/audits.py`, `backend/app/compliance/populations.py`. Test: `backend/tests/integration/test_compliance.py::test_an_audit_from_its_plan_to_its_end`. Every population is read by `test_every_population_can_be_read`.
* Reports: `reporting/templates.yml`, `backend/app/reporting/datasets.py`, `backend/app/reporting/engine.py`. Each row is made by `backend/tests/integration/test_reporting.py::test_every_named_report_can_be_made`, and each list is read by `test_every_dataset_can_be_read`.

## Audits

| Domain | Step | State | Everything to choose from | Controls | Limits |
|---|---|---|---|---|---|
| Identity and privileged access | People who joined, moved and left | Implemented | `accounts_changed`: Changes of accounts | IAM-06 | Everything that OriSOC recorded in the period. |
| Identity and privileged access | Accounts without use or owner | Implemented | `accounts`: Accounts as they are now | IAM-02, KEY-01 | All accounts of this tenant, also those that are off. Accounts of other systems are not here. |
| Identity and privileged access | Second factor and identity provider | Implemented | `accounts`: Accounts as they are now | IAM-01 | All accounts of this tenant, also those that are off. Accounts of other systems are not here. |
| Identity and privileged access | Changes of roles and pairs of rights | Implemented | `roles_changed`: Changes of roles | IAM-05 | Everything that OriSOC recorded in the period. |
| Identity and privileged access | Emergency access | Implemented | `elevations`: Rights that were given for a time | IAM-04 | Everything that OriSOC recorded in the period. |
| Identity and privileged access | Privileged sessions | Implemented | `sign_ins`: Sign-ins to OriSOC, and those that were refused | IAM-04 | Everything that OriSOC recorded in the period. |
| Identity and privileged access | Keys of programs | Implemented | `tokens`: Tokens for programs | KEY-01 | Everything that OriSOC recorded in the period. |
| Identity and privileged access | Regular reviews | Implemented | `access_reviews`: Decisions of access reviews | IAM-03 | Everything that OriSOC recorded in the period. |
| Platform administration | Changes of the configuration | Implemented | `settings_changed`: Changes of settings that have versions | CHG-02 | Settings that keep their versions. Others are in the audit log. |
| Platform administration | Exceptions from policies | Implemented | `control_exceptions`: Exceptions from controls | GOV-02 | Exceptions that were asked for. |
| Platform administration | Access of the supplier and of the provider | Implemented | `provider_visits`: Visits of the provider and grants for them | IAM-04, SUP-01 | Every action of an account of another tenant in this one, and every grant. |
| Platform administration | Operations that failed or were refused | Implemented | `refused`: Operations that were refused or failed | LOG-08 | Every record of the audit log that is not a success. |
| Platform administration | Identities of services | Implemented | `tokens`: Tokens for programs | KEY-01 | Everything that OriSOC recorded in the period. |
| Platform administration | Changes of tenants and delegated rights | Implemented | `tenants_changed`: Changes of tenants | IAM-05 | Only the first tenant can change tenants, so the others have none. |
| Platform administration | Exports by administrators | Implemented | `exports`: Approved exports | PRV-02 | Everything that OriSOC recorded in the period. |
| Telemetry and data quality | Completeness of the sources | Implemented | `log_sources`: Log sources | LOG-01 | The sources of OriSOC. Systems that were never connected are missing here: compare with the inventory. |
| Telemetry and data quality | Missing numbers and silence | Implemented | `source_problems`: Problems of log sources | LOG-04 | Problems that OriSOC noticed. |
| Telemetry and data quality | Clocks | Implemented | `log_sources`: Log sources | LOG-03 | The sources of OriSOC. Systems that were never connected are missing here: compare with the inventory. |
| Telemetry and data quality | Reading and original records | Implemented | `log_sources`: Log sources | LOG-02 | The sources of OriSOC. Systems that were never connected are missing here: compare with the inventory. |
| Telemetry and data quality | Duplicates and filters | Implemented | `routing_changed`: Rules that drop, combine or forward events | LOG-04 | Every change since the audit log begins. |
| Telemetry and data quality | Outages of the collection | Implemented | `source_problems`: Problems of log sources | LOG-04, RES-03 | Problems that OriSOC noticed. |
| Storage and privacy | Retention | Implemented | `log_sources`: Log sources | LOG-05, PRV-01 | The sources of OriSOC. Systems that were never connected are missing here: compare with the inventory. |
| Storage and privacy | Holds | Implemented | `holds`: Legal holds | EVD-01 | All holds, also released ones. |
| Storage and privacy | Encryption and keys | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | KEY-01 | The paper, the request and the review are in OriSOC, the evidence is not |
| Storage and privacy | Copies that cannot be changed | Implemented | `archives`: Archives | LOG-06 | Every archive that OriSOC wrote. |
| Storage and privacy | Restore | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | RES-01 | The paper, the request and the review are in OriSOC, the evidence is not |
| Storage and privacy | Masking and sensitive fields | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | PAY-01 | The paper, the request and the review are in OriSOC, the evidence is not |
| Storage and privacy | Requests of people about their data | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | PRV-03 | The paper, the request and the review are in OriSOC, the evidence is not |
| Storage and privacy | Transfers and deletions | Implemented | `exports`: Approved exports | PRV-02, PRV-01 | Everything that OriSOC recorded in the period. |
| SOC operations | Handovers | Implemented | `handovers`: Handovers | INC-07 | Handovers in OriSOC. |
| SOC operations | People on duty | Implemented | `sign_ins`: Sign-ins to OriSOC, and those that were refused | INC-07 | Everything that OriSOC recorded in the period. |
| SOC operations | Quality of the triage | Implemented | `alerts_closed`: Closed alerts | LOG-07 | Alerts that were closed in the period, whenever they began. |
| SOC operations | Pauses and late steps | Implemented | `case_pauses`: Pauses of cases | INC-01 | Every pause of the clock. |
| SOC operations | Escalations that did not happen | Implemented | `alerts_serious`: Critical and high alerts | LOG-07 | Alerts that began in the period. |
| SOC operations | Quality of the closure | Implemented | `cases_closed`: Cases that were closed | INC-02 | Everything that OriSOC recorded in the period. |
| SOC operations | Cases that were opened again | Implemented | `cases_reopened`: Cases that were opened again | INC-02 | Changes of the status back to open. |
| Detection and hunting | Origin and review of rules | Implemented | `rules_changed`: Changes of detection rules | CHG-01 | Everything that OriSOC recorded in the period. |
| Detection and hunting | Rules that are off and exceptions | Implemented | `rules_off`: Rules that are off | DET-01, DET-03 | Rules that are off now. |
| Detection and hunting | Attacks that were missed | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | DET-01 | The paper, the request and the review are in OriSOC, the evidence is not |
| Detection and hunting | Dependencies of the coverage | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | DET-02 | The paper, the request and the review are in OriSOC, the evidence is not |
| Detection and hunting | Hunts | Implemented | `notebooks`: Hunts | DET-02 | Notebooks. Searches without one are in the history of searches. |
| Incident response and forensics | Times of the declaration | Implemented | `cases_serious`: Critical and high cases | INC-01 | Cases that were opened in the period. Cases that you may not see are not counted. |
| Incident response and forensics | Custody of evidence | Implemented | `custody`: Entries of the chain of custody | EVD-02 | Every entry of the chain. |
| Incident response and forensics | Decisions and containment | Implemented | `live_actions`: Live response actions | AUT-01 | Actions in live mode only. |
| Incident response and forensics | Messages to authorities | Implemented | `duties`: Duties to tell an authority | INC-04 | Duties that began in the period. |
| Incident response and forensics | Lessons | Implemented | `cases_serious`: Critical and high cases | INC-05 | Cases that were opened in the period. Cases that you may not see are not counted. |
| Automation | Protected targets and two people | Implemented | `live_actions`: Live response actions | AUT-01 | Actions in live mode only. |
| Automation | Simulation and reality | Implemented | `actions`: All response actions | AUT-01 | Live and simulated actions. |
| Automation | Repetition and way back | Implemented | `playbook_runs`: Runs of playbooks | AUT-01 | Everything that OriSOC recorded in the period. |
| Automation | Emergency stop | Implemented | `playbook_runs`: Runs of playbooks | AUT-01 | Everything that OriSOC recorded in the period. |
| Banking applications | Core banking and treasury | Implemented | `payment_changes`: Changes in payment systems | PAY-03 | Events that the payment systems sent. |
| Banking applications | ATM and payment switch | Implemented | `reconciliations`: Business days of payment sources | PAY-02 | Days that OriSOC compared. Sources without numbers or totals are not here. |
| Banking applications | SWIFT | Implemented | `payment_changes`: Changes in payment systems | PAY-04 | Events that the payment systems sent. |
| Banking applications | Changes in databases | Implemented | `payment_changes`: Changes in payment systems | PAY-03 | Events that the payment systems sent. |
| Banking applications | Maker and checker | Implemented | `maker_checker`: Payments that one person did alone | PAY-03 | Alerts of the rule about one person in both roles. |
| Banking applications | Suspicious transactions | Implemented | `referrals`: Restricted referrals | PAY-05 | Only for people who may read referrals. |
| Infrastructure and resilience | Health of network, endpoints, databases, cloud, containers and industrial systems | Implemented | `assets`: Assets of high and critical importance | AST-01, LOG-01 | Assets that OriSOC knows. |
| Infrastructure and resilience | Patches and configuration | Implemented | `vulnerabilities`: Serious vulnerabilities | VUL-01, CHG-04 | Vulnerabilities with a score of 7 or more, or that attackers use. |
| Infrastructure and resilience | Backup, recovery and failover | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | RES-01, RES-02, RES-03 | The paper, the request and the review are in OriSOC, the evidence is not |
| Infrastructure and resilience | Capacity | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | OPS-03 | The paper, the request and the review are in OriSOC, the evidence is not |
| Development and suppliers | Changes and emergency releases | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | CHG-03 | The paper, the request and the review are in OriSOC, the evidence is not |
| Development and suppliers | Parts and signatures | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | DEV-01, DEV-02 | The paper, the request and the review are in OriSOC, the evidence is not |
| Development and suppliers | Access and contracts of suppliers | Implemented | `suppliers`: Companies | SUP-01 | Companies under Assurance. |
| Development and suppliers | Outages of suppliers | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | SUP-01 | The paper, the request and the review are in OriSOC, the evidence is not |
| AI operations | Approved models and prompts | Implemented | `ai_requests`: Requests to language models | AI-01 | Every request, also those that were stopped. |
| AI operations | What leaves | Implemented | `ai_requests`: Requests to language models | AI-02 | Every request, also those that were stopped. |
| AI operations | Rights in the search | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | AI-02 | The paper, the request and the review are in OriSOC, the evidence is not |
| AI operations | Claims and hidden orders | Partial | No list in OriSOC. The auditor asks for it, and keeps it as evidence | AI-04 | The paper, the request and the review are in OriSOC, the evidence is not |
| AI operations | Decisions of people | Implemented | `ai_drafts`: Drafts of the assistant | AI-03 | Drafts of the eight workflows. |
| AI operations | Cost and outage | Implemented | `ai_requests`: Requests to language models | AI-02 | Every request, also those that were stopped. |
| Integrity of the audit system | Monitoring that was turned off | Implemented | `protection_changed`: Monitoring that was changed or turned off | LOG-08, OPS-01 | Changes of rules, sources, inputs, messages, playbooks and sign-in. |
| Integrity of the audit system | Changed evidence and reports | Implemented | `checkpoints`: Checkpoints of the audit log | LOG-08, EVD-02 | Every checkpoint. |
| Integrity of the audit system | What readers of the audit did | Implemented | `report_access`: Who read and downloaded reports | LOG-08 | Reports of version 0.7. Older ones are in the audit log as report.download. |
| Integrity of the audit system | Attempts to delete | Implemented | `refused`: Operations that were refused or failed | LOG-08 | Every record of the audit log that is not a success. |
| Integrity of the audit system | Receipt by somebody independent | Implemented | `checkpoints`: Checkpoints of the audit log | LOG-08 | Every checkpoint. |

## Reports

| Audience | Report | State | Template | Lists and metrics | Sources | Rights | Limits |
|---|---|---|---|---|---|---|---|
| Analysts, live and at a change of shift | Live queue<br>লাইভ সারি | Implemented | `live-queue` | `alert_queue`, `alerts_open`, `urgent_unassigned` | Alerts, Metric dictionary | `alerts:read` |  |
| Analysts, live and at a change of shift | Urgent unassigned alerts<br>দায়িত্বহীন জরুরি সতর্কতা | Implemented | `urgent-unassigned` | `urgent_unassigned`, `urgent_unassigned` | Alerts, Metric dictionary | `alerts:read` |  |
| Analysts, live and at a change of shift | Handover<br>দায়িত্ব হস্তান্তর | Implemented | `handover` | `handovers` | Handovers | `cases:read` |  |
| Analysts, live and at a change of shift | Open investigations<br>চলমান তদন্ত | Implemented | `open-investigations` | `open_cases`, `cases_open` | Cases, Metric dictionary | `cases:read` |  |
| Analysts, live and at a change of shift | Pending approvals<br>অনুমোদনের অপেক্ষায় | Implemented | `pending-approvals` | `pending_approvals` | Response actions | `cases:read` |  |
| Analysts, live and at a change of shift | Duty roster<br>দায়িত্ব তালিকা | Implemented | `duty-roster` | `duty_roster` | Rosters | `cases:read` |  |
| Analysts, live and at a change of shift | Source outages<br>উৎসের বিভ্রাট | Implemented | `source-outages` | `source_outages`, `affected_detections`, `source_coverage` | Checks of the sources, Metric dictionary | `detections:read`, `sources:read` |  |
| Analysts, live and at a change of shift | Notable events<br>উল্লেখযোগ্য ঘটনা | Implemented | `notable-events` | `alerts_raised` | Alerts | `alerts:read` |  |
| Analysts, live and at a change of shift | Next actions<br>পরবর্তী করণীয় | Implemented | `next-actions` | `next_actions` | Tasks of cases | `cases:read` |  |
| SOC manager, daily | Daily security summary<br>দৈনিক নিরাপত্তা সারাংশ | Implemented | `daily-summary` | `alerts_by_day`, `alerts_raised`, `alerts_open`, `cases_opened`, `cases_closed`, `cases_open`, `source_coverage`, `events_received` | Alerts, Metric dictionary | `alerts:read`, `cases:read`, `sources:read` |  |
| SOC manager, daily | Alert disposition<br>সতর্কতার নিষ্পত্তি | Implemented | `alert-disposition` | `alert_disposition`, `false_alarm_share` | Alerts, Metric dictionary | `alerts:read` |  |
| SOC manager, daily | Incident register<br>ঘটনা নিবন্ধন | Implemented | `incident-register` | `incident_register` | Cases | `cases:read` |  |
| SOC manager, daily | Critical asset exposure<br>গুরুত্বপূর্ণ সম্পদের ঝুঁকি | Implemented | `critical-asset-exposure` | `critical_asset_exposure`, `weaknesses_exploited` | Metric dictionary, Weaknesses of assets | `assets:read` |  |
| SOC manager, daily | SLA breaches<br>সেবা-সময় লঙ্ঘন | Implemented | `sla-breaches` | `sla_breaches`, `service_level_share` | Metric dictionary, Service levels | `cases:read` |  |
| SOC manager, daily | Unresolved escalations<br>অমীমাংসিত উচ্চতর প্রেরণ | Implemented | `unresolved-escalations` | `unresolved_escalations` | Cases | `cases:read` |  |
| SOC manager, daily | Failed automation<br>ব্যর্থ স্বয়ংক্রিয় কাজ | Implemented | `failed-automation` | `failed_automation`, `automation_confirmed` | Metric dictionary, Response actions and playbooks | `cases:read`, `response:read` |  |
| SOC manager, daily | Comparison with the previous day<br>আগের দিনের সঙ্গে তুলনা | Implemented | `previous-day` | `alerts_raised`, `cases_opened`, `cases_closed`, `events_received`, `activity_to_detection`, `alert_acknowledgment` | Metric dictionary | `alerts:read`, `cases:read`, `sources:read` |  |
| SOC manager, weekly | Backlog aging<br>বকেয়া কাজের বয়স | Implemented | `backlog-aging` | `backlog_aging`, `cases_open`, `alerts_open` | Cases, Metric dictionary | `alerts:read`, `cases:read` |  |
| SOC manager, weekly | Workload by team and shift<br>দল ও পালা অনুযায়ী কাজের চাপ | Implemented | `workload` | `workload_people`, `workload_shifts` | Alerts and cases, Cases | `cases:read` | Shifts of eight hours from 00:00, 08:00 and 16:00 in the time zone of the service levels. |
| SOC manager, weekly | Triage sampling<br>প্রাথমিক বাছাইয়ের নমুনা | Implemented | `triage-sampling` | `triage_sample`, `false_alarm_share` | Alerts, Metric dictionary | `alerts:read` | Twenty-five alerts in an order that nobody chose. The same period always gives the same ones. |
| SOC manager, weekly | Reopened cases<br>পুনরায় খোলা তদন্ত | Implemented | `reopened-cases` | `reopened_cases`, `cases_reopened` | Case history, Metric dictionary | `cases:read` |  |
| SOC manager, weekly | Escalation quality<br>উচ্চতর প্রেরণের মান | Implemented | `escalation-quality` | `escalations` | Case history | `cases:read` |  |
| SOC manager, weekly | Service coverage<br>সেবার আওতা | Implemented | `service-coverage` | `duty_roster`, `source_coverage`, `source_coverage`, `delivery_share` | Log sources and events, Metric dictionary, Rosters | `cases:read`, `sources:read` |  |
| SOC manager, weekly | Recurring incidents<br>বারবার ঘটা ঘটনা | Implemented | `recurring-incidents` | `recurring_alerts` | Alerts | `alerts:read` |  |
| SOC manager, weekly | Training gaps<br>প্রশিক্ষণের ঘাটতি | Partial | `training-gaps` | `sla_steps`, `triage_sample`, `case_acknowledgment`, `false_alarm_share` | Alerts, Metric dictionary, Service levels | `alerts:read`, `cases:read` | Shows slow and corrected work. Who needs training is a judgment of people. Paused time and, where the calendar says so, time outside working hours does not count. Twenty-five alerts in an order that nobody chose. The same period always gives the same ones. |
| SOC manager, weekly | Improvement actions<br>উন্নতির পদক্ষেপ | Implemented | `improvement-actions` | `findings_open`, `next_actions` | Findings, Tasks of cases | `cases:read`, `compliance:read` |  |
| CISO and board, monthly or quarterly | Executive summary<br>নির্বাহী সারাংশ | Implemented | `executive-summary` | `alerts_by_day`, `cases_opened`, `cases_closed`, `cases_open`, `case_containment`, `controls_passed`, `source_coverage`, `deadlines_missed` | Alerts, Metric dictionary | `alerts:read`, `cases:read`, `compliance:read`, `sources:read` |  |
| CISO and board, monthly or quarterly | Business impact<br>ব্যবসার ওপর প্রভাব | Partial | `business-impact` | `material_incidents`, `business_services` | Cases, Tags of assets | `assets:read`, `cases:read` | Money and customers that were lost are not in OriSOC. |
| CISO and board, monthly or quarterly | Material incidents<br>গুরুতর ঘটনা | Implemented | `material-incidents` | `material_incidents` | Cases | `cases:read` |  |
| CISO and board, monthly or quarterly | Top risks<br>প্রধান ঝুঁকি | Implemented | `top-risks` | `top_risks` | Findings, exceptions and weaknesses | `compliance:read` |  |
| CISO and board, monthly or quarterly | Risk trend<br>ঝুঁকির ধারা | Implemented | `risk-trend` | `alerts_by_day`, `alerts_raised`, `cases_opened`, `false_alarm_share` | Alerts, Metric dictionary | `alerts:read`, `cases:read` |  |
| CISO and board, monthly or quarterly | Control effectiveness<br>নিয়ন্ত্রণের কার্যকারিতা | Implemented | `control-effectiveness` | `control_failures`, `controls_passed`, `evidence_fresh` | Metric dictionary, Results of controls | `compliance:read` |  |
| CISO and board, monthly or quarterly | Risk acceptance<br>গৃহীত ঝুঁকি | Implemented | `risk-acceptance` | `exception_register` | Exceptions | `compliance:read` |  |
| CISO and board, monthly or quarterly | Resilience<br>সহনশীলতা | Implemented | `resilience` | `recovery_tests`, `service_state` | Heartbeats, Results of controls | `compliance:read`, `sources:read` |  |
| CISO and board, monthly or quarterly | Budget<br>বাজেট | Partial | `budget` | `usage`, `ai_cost`, `stored_bytes` | Daily use, Metric dictionary | `audit:read`, `sources:read` | Staff, licences and hardware are not in OriSOC. |
| CISO and board, monthly or quarterly | Capacity<br>সক্ষমতা | Implemented | `capacity` | `capacity` | Daily use and the disks | `sources:read` |  |
| CISO and board, monthly or quarterly | Decisions requested<br>প্রয়োজনীয় সিদ্ধান্ত | Implemented | `decisions` | `decisions` | Obligations, exceptions, actions and reports | `compliance:read` |  |
| Incident commander, for one incident | Initial incident notice<br>প্রাথমিক ঘটনা বিজ্ঞপ্তি | Implemented | `initial-notice` | `case_facts`, `case_description`, `case_entities` | Alerts of the case, Cases | `alerts:read`, `cases:read` |  |
| Incident commander, for one incident | Periodic situation update<br>নিয়মিত পরিস্থিতি হালনাগাদ | Implemented | `situation-update` | `case_facts`, `case_actions`, `case_tasks` | Cases, Response actions, Tasks of cases | `cases:read` |  |
| Incident commander, for one incident | Decision timeline<br>সিদ্ধান্তের সময়রেখা | Implemented | `decision-timeline` | `case_history` | Case history | `cases:read` |  |
| Incident commander, for one incident | Affected entities<br>আক্রান্ত ব্যবস্থা ও ব্যবহারকারী | Implemented | `affected-entities` | `case_entities` | Alerts of the case | `alerts:read`, `cases:read` |  |
| Incident commander, for one incident | Impact<br>প্রভাব | Implemented | `impact` | `case_impact` | Alerts of the case and the inventory | `assets:read`, `cases:read` |  |
| Incident commander, for one incident | Containment and recovery<br>নিয়ন্ত্রণ ও পুনরুদ্ধার | Implemented | `containment-recovery` | `case_facts`, `case_actions` | Cases, Response actions | `cases:read` |  |
| Incident commander, for one incident | Final incident report<br>চূড়ান্ত ঘটনা প্রতিবেদন | Implemented | `final-report` | `case_facts`, `case_description`, `case_timeline`, `case_entities`, `case_impact`, `case_actions`, `case_evidence`, `case_duties` | Alerts of the case, Alerts of the case and the inventory, Alerts, evidence and history of the case, Cases, Duties, Evidence of cases, Response actions | `alerts:read`, `assets:read`, `cases:read`, `compliance:read` |  |
| Incident commander, for one incident | Root cause<br>মূল কারণ | Implemented | `root-cause` | `case_description`, `case_timeline` | Alerts, evidence and history of the case, Cases | `cases:read` |  |
| Incident commander, for one incident | Lessons learned<br>অর্জিত শিক্ষা | Implemented | `lessons` | `case_tasks`, `case_description` | Cases, Tasks of cases | `cases:read` |  |
| Regulatory liaison, for each obligation | Notification assessment<br>অবহিতকরণ মূল্যায়ন | Implemented | `notification-assessment` | `duties` | Duties | `compliance:read` |  |
| Regulatory liaison, for each obligation | Countdown and deadline history<br>সময়গণনা ও সময়সীমার ইতিহাস | Implemented | `countdown` | `duties`, `duties_missed`, `deadlines_missed` | Duties, Metric dictionary | `compliance:read` |  |
| Regulatory liaison, for each obligation | Initial, intermediate and final forms<br>প্রাথমিক, মধ্যবর্তী ও চূড়ান্ত ফরম | Implemented | `forms` | `duty_drafts` | Duties | `compliance:read` | A text is not sent by OriSOC. A named person sends it and writes down the receipt. |
| Regulatory liaison, for each obligation | Approval trail<br>অনুমোদনের ধারাবিবরণী | Implemented | `approval-trail` | `duty_trail` | History of duties | `compliance:read` |  |
| Regulatory liaison, for each obligation | Submission receipts<br>জমার প্রাপ্তিস্বীকার | Implemented | `submission-receipts` | `duties` | Duties | `compliance:read` |  |
| Regulatory liaison, for each obligation | Corrections<br>সংশোধন | Implemented | `corrections` | `duty_trail`, `report_deliveries` | History of duties, Reports | `compliance:read`, `reports:read` |  |
| Regulatory liaison, for each obligation | Missed deadlines<br>অতিক্রান্ত সময়সীমা | Implemented | `missed-deadlines` | `duties_missed`, `deadlines_missed` | Duties, Metric dictionary | `compliance:read` |  |
| Regulatory liaison, for each obligation | Regulator correspondence<br>নিয়ন্ত্রক সংস্থার সঙ্গে পত্রালাপ | Partial | `correspondence` | `duty_drafts`, `duty_trail` | Duties, History of duties | `compliance:read` | Letters that were written outside OriSOC are missing. A text is not sent by OriSOC. A named person sends it and writes down the receipt. |
| Detection engineers, weekly and for each change | ATT&CK coverage by usable telemetry<br>ব্যবহারযোগ্য তথ্য অনুযায়ী ATT&CK আওতা | Implemented | `attack-coverage` | `attack_coverage`, `rules_mapped`, `rules_enabled`, `rules_supplied`, `rules_evaluated`, `rules_tested` | Metric dictionary, Rules and sources | `detections:read` |  |
| Detection engineers, weekly and for each change | Untested techniques<br>অপরীক্ষিত কৌশল | Implemented | `untested-techniques` | `untested_rules` | Rules and sources | `detections:read` |  |
| Detection engineers, weekly and for each change | Failed rules<br>ব্যর্থ নিয়ম | Implemented | `failed-rules` | `rule_states`, `rules_not_working`, `affected_detections` | Checks of the sources, Rules and sources | `detections:read` |  |
| Detection engineers, weekly and for each change | Latency<br>বিলম্ব | Implemented | `detection-latency` | `latency`, `activity_to_detection`, `receipt_to_detection` | Events, alerts and messages, Metric dictionary | `alerts:read`, `sources:read` |  |
| Detection engineers, weekly and for each change | Noisy rules<br>অতিরিক্ত সতর্কতার নিয়ম | Implemented | `noisy-rules` | `noisy_rules`, `false_alarm_share` | Alerts, Metric dictionary | `alerts:read` |  |
| Detection engineers, weekly and for each change | Exception expiry<br>ব্যতিক্রমের মেয়াদ | Implemented | `exception-expiry` | `exception_expiry`, `silences`, `suppression`, `suppressed` | Lists that rules use, Metric dictionary, Routing rules, Silences | `detections:read` | An exception without an end stands first. |
| Detection engineers, weekly and for each change | Proposal comparisons<br>প্রস্তাবের তুলনা | Implemented | `proposal-comparisons` | `rule_proposals` | Proposals | `detections:read` |  |
| Detection engineers, weekly and for each change | Regression results<br>পুনঃপরীক্ষার ফল | Implemented | `regression-results` | `untested_rules`, `rules_not_working`, `rules_tested`, `recall` | Metric dictionary, Rules and sources | `detections:read` |  |
| Detection engineers, weekly and for each change | Rollback history<br>পূর্বাবস্থায় ফেরার ইতিহাস | Implemented | `rollback-history` | `rule_changes`, `rule_proposals` | History of the rules, Proposals | `detections:read` |  |
| Threat hunters, for each hunt | Hypothesis<br>অনুমান | Implemented | `hypothesis` | `hunts` | Notebooks | `logs:read` |  |
| Threat hunters, for each hunt | Query notebook<br>অনুসন্ধানের নোটবই | Implemented | `query-notebook` | `hunt_steps` | Notebooks | `logs:read` |  |
| Threat hunters, for each hunt | Sources searched<br>অনুসন্ধান করা উৎস | Implemented | `sources-searched` | `source_coverage` | Log sources and events | `sources:read` |  |
| Threat hunters, for each hunt | Blind spots<br>অদেখা অংশ | Implemented | `blind-spots` | `source_outages`, `rules_not_working` | Checks of the sources, Rules and sources | `detections:read`, `sources:read` |  |
| Threat hunters, for each hunt | Timeline<br>সময়রেখা | Implemented | `hunt-timeline` | `hunts` | Notebooks | `logs:read` |  |
| Threat hunters, for each hunt | Results<br>ফলাফল | Implemented | `hunt-results` | `hunts`, `hunt_steps` | Notebooks | `logs:read` |  |
| Threat hunters, for each hunt | Confidence<br>আস্থার মাত্রা | Implemented | `confidence` | `hunts`, `records_readable`, `source_coverage` | Metric dictionary, Notebooks | `logs:read`, `sources:read` |  |
| Threat hunters, for each hunt | Negative findings<br>যা পাওয়া যায়নি | Implemented | `negative-findings` | `hunt_steps` | Notebooks | `logs:read` |  |
| Threat hunters, for each hunt | Recommended detections<br>প্রস্তাবিত শনাক্তকরণ | Implemented | `recommended-detections` | `rule_proposals` | Proposals | `detections:read` |  |
| Threat hunters, for each hunt | Follow-up<br>পরবর্তী কাজ | Implemented | `hunt-follow-up` | `next_actions` | Tasks of cases | `cases:read` |  |
| Intelligence team, daily and weekly | Threat landscape<br>হুমকির চিত্র | Implemented | `threat-landscape` | `techniques`, `campaigns` | Alerts, Indicators | `alerts:read`, `intel:read` | The labels are those of the source. OriSOC does not say who is behind an attack. |
| Intelligence team, daily and weekly | Campaigns<br>আক্রমণ অভিযান | Implemented | `campaigns` | `campaigns` | Indicators | `intel:read` | The labels are those of the source. OriSOC does not say who is behind an attack. |
| Intelligence team, daily and weekly | Indicator matches<br>সূচকের মিল | Implemented | `indicator-matches` | `indicator_matches`, `intel_alerts` | Alerts, Events | `alerts:read`, `intel:read` |  |
| Intelligence team, daily and weekly | Source confidence<br>উৎসের নির্ভরযোগ্যতা | Implemented | `source-confidence` | `feed_freshness` | Indicators | `intel:read` |  |
| Intelligence team, daily and weekly | Feed freshness<br>তথ্যধারার হালনাগাদ | Implemented | `feed-freshness` | `feed_freshness` | Indicators | `intel:read` |  |
| Intelligence team, daily and weekly | Expired indicators<br>মেয়াদোত্তীর্ণ সূচক | Implemented | `expired-indicators` | `expired_indicators` | Indicators | `intel:read` |  |
| Intelligence team, daily and weekly | Retrospective matches<br>পুরোনো তথ্যে মিল | Implemented | `retrospective-matches` | `retro_matches` | Searches in older logs | `alerts:read`, `intel:read` |  |
| Intelligence team, daily and weekly | Permitted sharing history<br>অনুমোদিত তথ্য-ভাগের ইতিহাস | Implemented | `sharing-history` | `sharing_history` | Sharing | `intel:read` |  |
| Identity and insider risk, daily and monthly | Privileged activity<br>বিশেষ অধিকারের ব্যবহার | Implemented | `privileged-activity` | `privileged_activity` | Events | `logs:read` |  |
| Identity and insider risk, daily and monthly | Abnormal access<br>অস্বাভাবিক প্রবেশ | Implemented | `abnormal-access` | `anomalies` | Behaviour analysis | `logs:read` | Out of the ordinary is not the same as harmful. |
| Identity and insider risk, daily and monthly | Authentication anomalies<br>সাইন-ইনে অস্বাভাবিকতা | Implemented | `authentication-anomalies` | `failed_logons`, `account_changes` | Events | `logs:read` |  |
| Identity and insider risk, daily and monthly | Access reviews<br>অধিকার পর্যালোচনা | Implemented | `access-reviews` | `access_reviews` | Reviews of rights | `users:manage` |  |
| Identity and insider risk, daily and monthly | Emergency accounts<br>জরুরি অধিকার | Implemented | `emergency-accounts` | `emergency_access` | Elevations | `users:manage` |  |
| Identity and insider risk, daily and monthly | Unusual exports<br>অস্বাভাবিক রপ্তানি | Implemented | `unusual-exports` | `exports`, `denied_access` | Audit log | `audit:read` |  |
| Identity and insider risk, daily and monthly | Approved investigation referrals<br>অনুমোদিত তদন্ত প্রেরণ | Implemented | `investigation-referrals` | `referrals` | Referrals | `restricted:read` |  |
| Banking and fraud teams, daily and for each incident | Suspicious account changes<br>সন্দেহজনক হিসাব পরিবর্তন | Implemented | `account-changes` | `account_changes`, `payment_alerts` | Alerts, Events | `alerts:read`, `logs:read` |  |
| Banking and fraud teams, daily and for each incident | Operator conflicts<br>অপারেটরের স্বার্থের দ্বন্দ্ব | Implemented | `operator-conflicts` | `operator_conflicts` | Events | `logs:read` |  |
| Banking and fraud teams, daily and for each incident | Unusual payment activity<br>অস্বাভাবিক পরিশোধ কার্যক্রম | Implemented | `unusual-payments` | `payment_alerts`, `payment_activity` | Alerts, Events | `alerts:read`, `logs:read` |  |
| Banking and fraud teams, daily and for each incident | Transaction sequence gaps<br>লেনদেন ক্রমের ফাঁক | Implemented | `sequence-gaps` | `sequence_gaps` | Completeness of payments | `sources:read` |  |
| Banking and fraud teams, daily and for each incident | Reconciliation<br>মিলকরণ | Implemented | `reconciliation` | `reconciliation`, `payment_loss` | Completeness of payments, Metric dictionary | `sources:read` |  |
| Banking and fraud teams, daily and for each incident | Channel outages<br>চ্যানেলের বিভ্রাট | Implemented | `channel-outages` | `source_outages` | Checks of the sources | `sources:read` |  |
| Banking and fraud teams, daily and for each incident | Restricted escalation records<br>সীমিত প্রবেশাধিকারের প্রেরণ নথি | Implemented | `restricted-escalations` | `referrals` | Referrals | `restricted:read` |  |
| Exposure management, weekly | Asset inventory gaps<br>সম্পদ তালিকার ঘাটতি | Implemented | `inventory-gaps` | `asset_gaps` | Assets | `assets:read` |  |
| Exposure management, weekly | Critical vulnerabilities<br>গুরুতর দুর্বলতা | Implemented | `critical-vulnerabilities` | `critical_vulnerabilities`, `weaknesses_exploited` | Metric dictionary, Weaknesses of assets | `assets:read` |  |
| Exposure management, weekly | Affected business services<br>আক্রান্ত ব্যবসায়িক সেবা | Implemented | `affected-services` | `business_services` | Tags of assets | `assets:read` |  |
| Exposure management, weekly | Remediation aging<br>সংশোধনের বয়স | Implemented | `exposure-aging` | `vulnerability_aging` | Weaknesses of assets | `assets:read` |  |
| Exposure management, weekly | Patch exceptions<br>প্যাচের ব্যতিক্রম | Implemented | `patch-exceptions` | `patch_exceptions` | Weaknesses of assets | `assets:read` |  |
| Exposure management, weekly | Configuration drift<br>বিন্যাসের বিচ্যুতি | Partial | `configuration-drift` | `config_drift` | Accepted configuration | `compliance:read` | Only the configuration of OriSOC. Other systems need their own tools. |
| Exposure management, weekly | Compensating controls<br>বিকল্প নিয়ন্ত্রণ | Implemented | `compensating-controls` | `exception_register` | Exceptions | `compliance:read` |  |
| Platform engineering, live and daily | Collector availability<br>সংগ্রাহকের প্রাপ্যতা | Implemented | `collector-availability` | `service_state`, `delivery_share` | Heartbeats, Metric dictionary | `sources:read` |  |
| Platform engineering, live and daily | Ingestion throughput<br>তথ্য গ্রহণের হার | Implemented | `ingestion-throughput` | `ingestion_by_day`, `events_received` | Events, Metric dictionary | `sources:read` |  |
| Platform engineering, live and daily | Dropped events<br>হারানো ঘটনা | Implemented | `dropped-events` | `delivery_checks`, `delivery_share`, `payment_loss` | Metric dictionary, Test events | `sources:read` |  |
| Platform engineering, live and daily | Parser quality<br>পার্সারের মান | Implemented | `parser-quality` | `parser_quality`, `field_states`, `records_readable` | Events, Metric dictionary | `sources:read` | Missing, unknown, not valid and made unreadable are four different things. Only the last one is on purpose. |
| Platform engineering, live and daily | Source silence<br>নীরব উৎস | Implemented | `source-silence` | `source_coverage`, `source_outages`, `source_coverage` | Checks of the sources, Log sources and events, Metric dictionary | `sources:read` |  |
| Platform engineering, live and daily | Clock skew<br>ঘড়ির পার্থক্য | Implemented | `clock-skew` | `clock_skew`, `clock_anomalies`, `events_without_time`, `late_events` | Events, Metric dictionary | `sources:read` |  |
| Platform engineering, live and daily | Queue lag<br>সারির বিলম্ব | Implemented | `queue-lag` | `queue_lag`, `latency` | Events, alerts and messages, Queues | `sources:read` |  |
| Platform engineering, live and daily | Storage growth<br>সংরক্ষণের বৃদ্ধি | Implemented | `storage-growth` | `storage_growth`, `capacity`, `stored_bytes` | Daily use, Daily use and the disks, Metric dictionary | `sources:read` |  |
| Platform engineering, live and daily | Database health<br>ডেটাবেসের অবস্থা | Implemented | `database-health` | `service_state`, `capacity` | Daily use and the disks, Heartbeats | `sources:read` |  |
| Platform engineering, live and daily | Query performance<br>অনুসন্ধানের গতি | Implemented | `query-performance` | `rule_runtime` | Runs of the rules | `sources:read` |  |
| Continuity team, for each exercise | Backup success<br>ব্যাকআপের সাফল্য | Implemented | `backup-success` | `recovery_tests` | Results of controls | `compliance:read` |  |
| Continuity team, for each exercise | Restore validation<br>পুনরুদ্ধার যাচাই | Implemented | `restore-validation` | `recovery_tests` | Results of controls | `compliance:read` |  |
| Continuity team, for each exercise | Achieved recovery time and data loss<br>অর্জিত পুনরুদ্ধার সময় ও তথ্য ক্ষতি | Implemented | `recovery-objectives` | `recovery_tests` | Results of controls | `compliance:read` |  |
| Continuity team, for each exercise | Failover timeline<br>বিকল্পে স্থানান্তরের সময়রেখা | Implemented | `failover-timeline` | `recovery_tests`, `delivery_checks` | Results of controls, Test events | `compliance:read`, `sources:read` |  |
| Continuity team, for each exercise | Missing or duplicate records<br>অনুপস্থিত বা দ্বৈত তথ্য | Implemented | `missing-duplicates` | `reconciliation`, `payment_loss`, `delivery_share` | Completeness of payments, Metric dictionary | `sources:read` |  |
| Continuity team, for each exercise | Site readiness<br>স্থাপনার প্রস্তুতি | Implemented | `site-readiness` | `service_state`, `recovery_tests` | Heartbeats, Results of controls | `compliance:read`, `sources:read` |  |
| Continuity team, for each exercise | Exercise actions<br>মহড়ার পদক্ষেপ | Implemented | `exercise-actions` | `findings_open` | Findings | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Applicability statement<br>প্রযোজ্যতার বিবৃতি | Implemented | `applicability` | `applicability` | Obligations | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Control matrix<br>নিয়ন্ত্রণ ছক | Implemented | `control-matrix` | `control_matrix`, `controls_passed`, `evidence_fresh` | Controls and obligations, Metric dictionary | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Evidence index<br>প্রমাণের সূচি | Implemented | `evidence-index` | `evidence_index` | Results of controls | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Control failures<br>ব্যর্থ নিয়ন্ত্রণ | Implemented | `control-failures` | `control_failures` | Results of controls | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Exception register<br>ব্যতিক্রম নিবন্ধন | Implemented | `exception-register` | `exception_register` | Exceptions | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Sample results<br>নমুনার ফল | Implemented | `sample-results` | `sample_results` | Samples of audits | `audits:read` |  |
| Compliance and audit, on request and at the end of a period | Audit findings<br>নিরীক্ষার পর্যবেক্ষণ | Implemented | `audit-findings` | `audit_findings`, `findings_open`, `findings_late` | Findings, Metric dictionary | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Remediation aging<br>সংশোধনের বয়স | Implemented | `remediation-aging` | `remediation_aging` | Findings | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Retest outcomes<br>পুনঃপরীক্ষার ফলাফল | Implemented | `retest-outcomes` | `retests` | History of findings | `compliance:read` |  |
| Compliance and audit, on request and at the end of a period | Management sign-off<br>ব্যবস্থাপনার স্বাক্ষর | Implemented | `management-sign-off` | `sign_offs` | Obligations, exceptions, samples and reports | `compliance:read` |  |
| Privacy team, monthly and on request | Sensitive data discovery<br>সংবেদনশীল তথ্য শনাক্তকরণ | Implemented | `sensitive-discovery` | `sensitive_data` | Events | `logs:read` | Found by their form alone. Some of them can be other numbers. |
| Privacy team, monthly and on request | Access and export history<br>প্রবেশ ও রপ্তানির ইতিহাস | Implemented | `access-export-history` | `sensitive_access`, `exports` | Audit log | `audit:read` |  |
| Privacy team, monthly and on request | Masking failures<br>আড়াল করার ব্যর্থতা | Implemented | `masking-failures` | `sensitive_data` | Events | `logs:read` | Found by their form alone. Some of them can be other numbers. |
| Privacy team, monthly and on request | Processing locations<br>প্রক্রিয়াকরণের স্থান | Implemented | `processing-locations` | `processing_locations` | Companies | `compliance:read` |  |
| Privacy team, monthly and on request | Transfer approvals<br>স্থানান্তরের অনুমোদন | Implemented | `transfer-approvals` | `transfer_approvals` | Rules for AI providers | `compliance:read` |  |
| Privacy team, monthly and on request | Hold inventory<br>আইনি সংরক্ষণের তালিকা | Implemented | `hold-inventory` | `holds` | Legal holds | `compliance:read` |  |
| Privacy team, monthly and on request | Deletion<br>মুছে ফেলা | Implemented | `deletion` | `deletions` | Events | `sources:read` | The database deletes by itself when the days are over. A record that is older than its days is a finding of the control PRV-02. |
| Privacy team, monthly and on request | Breach assessment<br>তথ্য লঙ্ঘনের মূল্যায়ন | Implemented | `breach-assessment` | `material_incidents`, `duties` | Cases, Duties | `cases:read`, `compliance:read` |  |
| AI governance, daily and monthly | Provider usage<br>সেবাদাতার ব্যবহার | Implemented | `provider-usage` | `ai_usage`, `ai_questions` | Log of the AI gateway, Metric dictionary | `audit:read` |  |
| AI governance, daily and monthly | Permitted and blocked egress<br>অনুমোদিত ও আটকানো বহির্গমন | Implemented | `egress` | `ai_egress` | Log of the AI gateway | `audit:read` |  |
| AI governance, daily and monthly | Prompt and model changes<br>প্রম্পট ও মডেলের পরিবর্তন | Implemented | `prompt-model-changes` | `ai_changes` | Log of the AI gateway | `audit:read` |  |
| AI governance, daily and monthly | Citation quality<br>উদ্ধৃতির মান | Implemented | `citation-quality` | `ai_corrections`, `ai_accepted` | Drafts of the assistant, Metric dictionary | `audit:read` |  |
| AI governance, daily and monthly | Abstentions<br>উত্তর না দেওয়া | Partial | `abstentions` | `ai_failures` | Log of the AI gateway | `audit:read` | Counted from answers that failed or named no source. Models do not report it in one way. |
| AI governance, daily and monthly | Analyst corrections<br>বিশ্লেষকের সংশোধন | Implemented | `analyst-corrections` | `ai_corrections`, `ai_accepted` | Drafts of the assistant, Metric dictionary | `audit:read` |  |
| AI governance, daily and monthly | Model drift<br>মডেলের বিচ্যুতি | Partial | `model-drift` | `ai_changes`, `ai_corrections`, `ai_accepted` | Drafts of the assistant, Log of the AI gateway, Metric dictionary | `audit:read` | A change of accepted drafts is a sign and no proof. There is no fixed set of questions that runs by itself. |
| AI governance, daily and monthly | Fallback<br>বিকল্প মডেলের ব্যবহার | Implemented | `fallback` | `ai_failures` | Log of the AI gateway | `audit:read` |  |
| AI governance, daily and monthly | Policy violations<br>নীতি লঙ্ঘন | Implemented | `policy-violations` | `ai_egress` | Log of the AI gateway | `audit:read` |  |
| AI governance, daily and monthly | Cost<br>ব্যয় | Implemented | `ai-cost` | `ai_usage`, `ai_cost` | Log of the AI gateway, Metric dictionary | `audit:read` |  |
| Service providers, monthly for each customer | Service review of this customer<br>এই গ্রাহকের সেবা পর্যালোচনা | Implemented | `service-review` | `incident_register`, `alerts_raised`, `cases_opened`, `cases_closed`, `source_coverage` | Cases, Metric dictionary | `alerts:read`, `cases:read`, `sources:read` |  |
| Service providers, monthly for each customer | SLA performance<br>সেবা-সময়ের ফলাফল | Implemented | `sla-performance` | `sla_steps`, `service_level_share` | Metric dictionary, Service levels | `cases:read` | Paused time and, where the calendar says so, time outside working hours does not count. |
| Service providers, monthly for each customer | Contractual exclusions<br>চুক্তির বাইরের বিষয় | Partial | `contract-exclusions` | `suppliers` | Companies | `compliance:read` | The text of contracts is not in OriSOC. |
| Service providers, monthly for each customer | Usage<br>ব্যবহার | Implemented | `usage` | `usage` | Daily use | `sources:read` |  |
| Service providers, monthly for each customer | Allocation of shared costs<br>যৌথ ব্যয়ের বণ্টন | Partial | `cost-allocation` | `usage`, `stored_bytes`, `events_received`, `ai_cost` | Daily use, Metric dictionary | `audit:read`, `sources:read` | Shares of use. Prices of the contract are not in OriSOC. |
| Service providers, monthly for each customer | Forecast<br>পূর্বাভাস | Implemented | `forecast` | `capacity` | Daily use and the disks | `sources:read` |  |
| Service providers, monthly for each customer | Customer action plan<br>গ্রাহকের কর্মপরিকল্পনা | Implemented | `customer-actions` | `findings_open`, `source_outages` | Checks of the sources, Findings | `compliance:read`, `sources:read` |  |
| Forensic examiner, for each case | Evidence inventory<br>প্রমাণের তালিকা | Implemented | `evidence-inventory` | `case_evidence` | Evidence of cases | `cases:read` |  |
| Forensic examiner, for each case | Custody ledger<br>হেফাজতের খতিয়ান | Implemented | `custody-ledger` | `case_custody` | Chain of custody | `cases:read` |  |
| Forensic examiner, for each case | Normalized and original event timeline<br>স্বাভাবিকৃত ও মূল ঘটনার সময়রেখা | Implemented | `event-timeline` | `case_timeline`, `case_evidence` | Alerts, evidence and history of the case, Evidence of cases | `cases:read` |  |
| Forensic examiner, for each case | Integrity results<br>অখণ্ডতার ফল | Implemented | `integrity-results` | `custody_state` | Chain of custody and audit log | `compliance:read` |  |
| Forensic examiner, for each case | Investigative limitations<br>তদন্তের সীমাবদ্ধতা | Implemented | `limitations` | `source_outages`, `clock_skew`, `source_coverage`, `clock_anomalies` | Checks of the sources, Events, Metric dictionary | `sources:read` |  |
| Forensic examiner, for each case | Signed export manifest<br>স্বাক্ষরিত রপ্তানি তালিকা | Implemented | `export-manifest` | `case_evidence`, `archives` | Archive, Evidence of cases | `cases:read`, `compliance:read` |  |
| Change and supplier assurance, for each change and quarterly | Release approvals<br>প্রকাশের অনুমোদন | Implemented | `release-approvals` | `rule_proposals`, `configuration_changes` | Audit log, Proposals | `audit:read`, `detections:read` |  |
| Change and supplier assurance, for each change and quarterly | Emergency changes<br>জরুরি পরিবর্তন | Implemented | `emergency-changes` | `emergency_access` | Elevations | `users:manage` |  |
| Change and supplier assurance, for each change and quarterly | Build provenance<br>নির্মাণের উৎস | Partial | `build-provenance` | `config_drift` | Accepted configuration | `compliance:read` | The signed list is made with a release and is a file beside it. |
| Change and supplier assurance, for each change and quarterly | Supplier risk<br>সরবরাহকারীর ঝুঁকি | Implemented | `supplier-risk` | `suppliers` | Companies | `compliance:read` |  |
| Change and supplier assurance, for each change and quarterly | External access<br>বাইরের প্রবেশাধিকার | Implemented | `external-access` | `external_access` | API tokens | `users:manage` |  |
| Change and supplier assurance, for each change and quarterly | Dependency exposure<br>নির্ভরতার ঝুঁকি | Implemented | `dependency-exposure` | `dependencies` | Weaknesses of assets | `assets:read` |  |
| Change and supplier assurance, for each change and quarterly | Overdue reviews<br>বিলম্বিত পর্যালোচনা | Implemented | `overdue-reviews` | `suppliers`, `access_reviews` | Companies, Reviews of rights | `compliance:read`, `users:manage` |  |
| Change and supplier assurance, for each change and quarterly | Contract exceptions<br>চুক্তির ব্যতিক্রম | Implemented | `contract-exceptions` | `exception_register`, `suppliers` | Companies, Exceptions | `compliance:read` |  |
