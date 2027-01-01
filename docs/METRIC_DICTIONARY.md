# Metric dictionary

<!-- Written by backend/tools/governance_docs.py. Do not edit. -->

Version 1. Every figure of a board and of a report comes from here, so the same name is always counted the same way. What cannot be known is unknown, and never zero.

| Metric | Formula | Unit | Clock | What is counted | Left out | Given as | Fields | Owner |
|---|---|---|---|---|---|---|---|---|
| Time from activity to detection<br>`activity_to_detection` | alert.created_at - alert.first_seen | minutes | elapsed | Alerts raised in the period by rules | Alerts whose first event has no time or lies after the alert; they are counted apart | count, mean, median, p95 | `alerts.first_seen`, `alerts.created_at` | Detection engineering |
| Time from receipt to detection<br>`receipt_to_detection` | alert_activity.delay_ms | minutes | elapsed | Alerts raised in the period by rules | Alerts without a measured delay | count, mean, median, p95 | `alert_activity.data.delay_ms` | Detection engineering |
| Time until somebody looks at an alert<br>`alert_acknowledgment` | alert.acknowledged_at - alert.created_at | minutes | elapsed | Alerts raised in the period | Alerts that nobody looked at yet; they are counted apart | count, mean, median, p95 | `alerts.created_at`, `alert_state.acknowledged_at` | SOC manager |
| Time until an alert is closed<br>`alert_closure` | alert.closed_at - alert.created_at | minutes | elapsed | Alerts raised in the period | Alerts that are open; they are counted apart | count, mean, median, p95 | `alerts.created_at`, `alert_state.closed_at` | SOC manager |
| Time until a case has a person<br>`case_assignment` | first assignee change - case.created_at | minutes | elapsed | Cases opened in the period | Cases without a person; they are counted apart | count, mean, median, p95 | `case_activity.assignee`, `cases.created_at` | SOC manager |
| Time until work on a case begins<br>`case_acknowledgment` | case.acknowledged_at - case.created_at - pauses | minutes | both | Cases opened in the period | Cases without this step; they are counted apart | count, mean, median, p95 | `cases.acknowledged_at`, `case_pauses` | SOC manager |
| Time until an incident is contained<br>`case_containment` | case.contained_at - case.created_at - pauses | minutes | both | Cases opened in the period | Cases without this step; they are counted apart | count, mean, median, p95 | `cases.contained_at`, `case_pauses` | Incident response |
| Time until systems are recovered<br>`case_recovery` | case.recovered_at - case.created_at - pauses | minutes | both | Cases opened in the period | Cases without this step; they are counted apart | count, mean, median, p95 | `cases.recovered_at`, `case_pauses` | Incident response |
| Time until a case is closed<br>`case_closure` | case.closed_at - case.created_at - pauses | minutes | both | Cases opened in the period | Cases that are open; they are counted apart | count, mean, median, p95 | `cases.closed_at`, `case_pauses` | SOC manager |
| Alerts raised<br>`alerts_raised` | count of alerts | count |  | Alerts raised in the period |  | count | `alerts.created_at` | SOC manager |
| Open alerts<br>`alerts_open` | count of alerts that are new or in work | count |  | All alerts at the time of the snapshot |  | count | `alert_state.status` | SOC manager |
| Urgent alerts that nobody has<br>`urgent_unassigned` | count of open critical and high alerts without a person | count |  | All alerts at the time of the snapshot |  | count | `alert_state.assignee`, `alerts.severity` | SOC manager |
| Share of false alarms<br>`false_alarm_share` | Alerts closed as a false alarm ÷ Alerts that a person judged | percent |  | Alerts raised in the period | Alerts that nobody judged; their number stands beside it | share | `alert_state.status` | Detection engineering |
| Cases opened<br>`cases_opened` | count of cases | count |  | Cases opened in the period |  | count | `cases.created_at` | SOC manager |
| Cases closed<br>`cases_closed` | count of cases | count |  | Cases closed in the period |  | count | `cases.closed_at` | SOC manager |
| Open cases<br>`cases_open` | count of cases | count |  | Cases that were open at the end of the period |  | count | `cases.created_at`, `cases.closed_at` | SOC manager |
| Cases that were opened again<br>`cases_reopened` | count of changes from closed to another state | count |  | Changes in the period |  | count | `case_activity` | SOC manager |
| Steps within their service level<br>`service_level_share` | Steps that were in time ÷ Steps that have a target and are done or late | percent | working time | Cases opened in the period | Steps without a target and steps that still run | share | `cases`, `case_pauses`, `service_levels` | SOC manager |
| Sources that were received<br>`source_coverage` | Expected sources that sent at least one readable record ÷ Log sources that are on | percent |  | The period | Sources that are off | share | `log_sources`, `source_activity` | Platform engineering |
| Records that can be read<br>`records_readable` | Records that a parser understood ÷ Records received | percent |  | The period |  | share | `source_activity` | Platform engineering |
| Test events that arrived from end to end<br>`delivery_share` | Test events that raised their alert ÷ Test events that were sent | percent |  | The period | The last ten minutes | share | `canary_runs` | Platform engineering |
| Payment records that are missing<br>`payment_loss` | claimed - received over all batches | count |  | Batches with a statement in the period | Batches without a statement; they are counted apart | count | `reconciliations` | Banking operations |
| Events that came more than an hour late<br>`late_events` | Events received more than an hour after their own time ÷ Events with a time | percent |  | Events received in the period | Events without a time | share | `security_events.timestamp`, `security_events.received_at` | Platform engineering |
| Events with an impossible time<br>`clock_anomalies` | count of events whose time is more than two minutes after their receipt or older than their storage time | count |  | Events received in the period |  | count | `security_events.timestamp` | Platform engineering |
| Events without a time<br>`events_without_time` | count of events without a time of their own | count |  | Events received in the period |  | count | `security_events.timestamp` | Platform engineering |
| Events received<br>`events_received` | count of events | count |  | Events received in the period |  | count | `source_activity` | Platform engineering |
| Rules with an ATT&CK technique<br>`rules_mapped` | count of rules | count |  | All rules now |  | count | `detection_rules.definition` | Detection engineering |
| Rules that are on<br>`rules_enabled` | count of rules | count |  | All rules now |  | count | `detection_rules.is_enabled` | Detection engineering |
| Rules that get usable records<br>`rules_supplied` | count of rules whose fields arrive | count |  | Rules that are on |  | count | `source_quality`, `security_events` | Detection engineering |
| Rules that ran lately<br>`rules_evaluated` | count of rules that ran without an error | count |  | Rules that are on |  | count | `rule_state` | Detection engineering |
| Rules whose examples pass<br>`rules_tested` | count of rules that are the same as in the tested library | count |  | All rules now | Rules that were changed here | count | `detection_rules.definition` | Detection engineering |
| Share of known attacks that were found<br>`recall` | Exercises and known attacks that raised an alert ÷ Exercises and known attacks that were written down | percent |  | The period | Everything without a known truth. Without exercises this stays unknown | share | `control_results DET-04` | Detection engineering |
| Messages that were held back<br>`suppressed` | count of messages | count |  | The period |  | count | `notifications.status` | Detection engineering |
| Actions that the target confirmed<br>`automation_confirmed` | Actions whose target confirmed them ÷ Real actions that ended | percent |  | Actions of the period | Simulated actions; their number stands beside it | share | `response_actions` | Automation |
| Reports that failed<br>`report_failures` | count of report runs | count |  | Report runs of the period |  | count | `report_runs` | SOC manager |
| Controls that passed<br>`controls_passed` | Controls whose evidence is valid and right ÷ Controls that apply | percent |  | At the time of the snapshot | Controls that do not apply. Unknown, old and untested ones stay in the denominator | share | `control_results` | Compliance |
| Controls with valid evidence<br>`evidence_fresh` | Controls whose last result is not too old ÷ Controls that apply | percent |  | At the time of the snapshot | Controls that do not apply | share | `control_results.valid_until` | Compliance |
| Open findings<br>`findings_open` | count of findings | count |  | At the time of the snapshot |  | count | `findings` | Compliance |
| Findings past their date<br>`findings_late` | count of open findings whose date passed | count |  | At the time of the snapshot | Findings without a date; they are counted apart | count | `findings.due_at` | Compliance |
| Deadlines that were missed<br>`deadlines_missed` | count of duties without a receipt in time | count |  | Deadlines in the period | Duties that a person judged as not needed | count | `notification_duties` | Regulatory liaison |
| Open weaknesses that attackers use<br>`weaknesses_exploited` | count of weaknesses | count |  | At the time of the snapshot |  | count | `asset_vulnerabilities` | Exposure management |
| Questions to language models<br>`ai_questions` | count of questions | count |  | The period |  | count | `ai_log` | AI governance |
| Drafts of the assistant that people accepted<br>`ai_accepted` | Drafts that were accepted without a change ÷ Drafts that a person judged | percent |  | Drafts of the period | Drafts that wait | share | `ai_drafts` | AI governance |
| Cost of language models<br>`ai_cost` | sum of the cost that the prices of the provider give | money |  | The period | Questions whose use was not reported; they are counted apart | sum | `ai_log.cost` | AI governance |
| Stored data<br>`stored_bytes` | size of the event tables on the last day | bytes |  | The last counted day |  | last | `usage_daily.stored_bytes` | Platform engineering |
