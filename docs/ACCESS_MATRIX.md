# Who may do what

<!-- Written by backend/tools/governance_docs.py. Do not edit. -->

Everything that is not allowed here is refused, by the server and not only by the web app. A right opens a kind of work. Which data somebody sees with it is limited further:

| Limited by | How | Where | Test |
|---|---|---|---|
| Tenant | Rows of another tenant do not exist for a session. Each tenant has its own tables for events | `postgres/migrations`, `backend/app/core/clickhouse.py` | `test_tenants.py`, `test_another_tenant_sees_nothing` |
| Log source, and with it its systems | A scope names the sources. Somebody with a scope loses everything that could show other data: `alerts:read`, `alerts:write`, `assets:read`, `assets:write`, `assistant:use`, `audit:evidence`, `audit:read`, `audits:read`, `audits:write`, `behavior:read`, `cases:write`, `compliance:read` and more | `backend/app/services/access.py` | `test_access.py` |
| Field | A scope hides fields in searches, exports, samples and answers | `backend/app/services/access.py` | `test_access.py` |
| Case | A group for a case: others do not learn that it exists, also not in a count or a report | `backend/app/core/postgres.py` | `test_a_case_of_a_closed_group_is_in_no_report_of_others` |
| Board | Look, change, share and take out are separate. Data come with the rights of the person who looks | `backend/app/siem/console_boards.py` | `test_a_shared_board_gives_no_rights_to_data` |
| Action | A list of protected targets, and a second person for everything that is not a simulation | `backend/app/siem/response.py` | `test_operations.py` |
| Time | Rights for a time end by themselves. A change of rights counts at once | `backend/app/services/access.py` | `test_access.py` |
| Programs | A token never has: `ai:manage`, `boards:publish`, `compliance:approve`, `reports:approve`, `response:approve`, `restricted:read`, `tenants:manage`, `users:manage` | `backend/app/services/sign_in.py` | `test_sign_in.py` |

## Roles that come with OriSOC

| Right | viewer | analyst | admin | auditor |
|---|---|---|---|---|
| `dashboards:read` | yes | yes | yes |  |
| `views:write` | yes | yes | yes |  |
| `events:read` |  | yes | yes |  |
| `exports:read` |  | yes | yes |  |
| `assistant:use` |  | yes | yes |  |
| `ingest:write` |  | yes | yes |  |
| `schemas:read` |  | yes | yes |  |
| `schemas:write` |  |  | yes |  |
| `users:manage` |  |  | yes |  |
| `audit:read` |  |  | yes |  |
| `soc:read` | yes | yes | yes |  |
| `logs:read` |  | yes | yes |  |
| `alerts:read` |  | yes | yes |  |
| `alerts:write` |  | yes | yes |  |
| `detections:read` |  | yes | yes |  |
| `detections:write` |  |  | yes |  |
| `intel:read` |  | yes | yes |  |
| `intel:write` |  |  | yes |  |
| `sources:read` |  | yes | yes |  |
| `sources:write` |  |  | yes |  |
| `cases:read` |  | yes | yes |  |
| `cases:write` |  | yes | yes |  |
| `assets:read` |  | yes | yes |  |
| `assets:write` |  | yes | yes |  |
| `behavior:read` |  | yes | yes |  |
| `response:read` |  | yes | yes |  |
| `response:request` |  | yes | yes |  |
| `response:approve` |  |  | yes |  |
| `reports:read` | yes | yes | yes |  |
| `reports:write` |  |  | yes |  |
| `tenants:manage` |  |  |  |  |
| `ai:manage` |  |  | yes |  |
| `audit:evidence` |  |  | yes | yes |
| `compliance:read` |  | yes | yes |  |
| `compliance:write` |  |  | yes |  |
| `compliance:approve` |  |  | yes |  |
| `audits:read` |  |  | yes |  |
| `audits:write` |  |  | yes |  |
| `reports:author` |  |  | yes |  |
| `reports:approve` |  |  | yes |  |
| `reports:share` |  |  | yes |  |
| `boards:publish` |  |  | yes |  |
| `restricted:read` |  |  |  |  |
| `mcp:use` |  | yes | yes |  |

`tenants:manage` belongs to administrators of the first tenant only. `restricted:read` belongs to nobody until an own role names it. The role `auditor` works only while an audit names the person.

## Templates for own roles

Administrators choose one under Admin, Roles, and change it. Nothing of them is there before that.

* **platform administrator**: Runs OriSOC: sources, accounts and settings. Sees no case. `ai:manage`, `audit:read`, `logs:read`, `reports:read`, `schemas:read`, `schemas:write`, `soc:read`, `sources:read`, `sources:write`, `users:manage`
* **tenant administrator**: Accounts and settings of one tenant. `audit:read`, `compliance:read`, `reports:read`, `soc:read`, `sources:read`, `users:manage`
* **soc manager**: Leads the SOC and answers for its reports. `alerts:read`, `alerts:write`, `assets:read`, `assets:write`, `assistant:use`, `behavior:read`, `boards:publish`, `cases:read`, `cases:write`, `compliance:read`, `compliance:write`, `dashboards:read`, `detections:read`, `events:read`, `exports:read`, `intel:read`, `logs:read`, `mcp:use`, `reports:author`, `reports:read`, `reports:share`, `reports:write`, `response:read`, `response:request`, `soc:read`, `sources:read`, `views:write`
* **analyst l1**: Looks at alerts first. `alerts:read`, `alerts:write`, `assets:read`, `assistant:use`, `behavior:read`, `cases:read`, `cases:write`, `compliance:read`, `dashboards:read`, `detections:read`, `events:read`, `intel:read`, `logs:read`, `mcp:use`, `reports:read`, `response:read`, `soc:read`, `sources:read`, `views:write`
* **analyst l2**: Investigates and asks for actions. `alerts:read`, `alerts:write`, `assets:read`, `assets:write`, `assistant:use`, `behavior:read`, `cases:read`, `cases:write`, `compliance:read`, `dashboards:read`, `detections:read`, `events:read`, `exports:read`, `intel:read`, `logs:read`, `mcp:use`, `reports:read`, `response:read`, `response:request`, `soc:read`, `sources:read`, `views:write`
* **analyst l3**: Leads difficult cases and improves the detection. `alerts:read`, `alerts:write`, `assets:read`, `assets:write`, `assistant:use`, `behavior:read`, `cases:read`, `cases:write`, `compliance:read`, `dashboards:read`, `detections:read`, `events:read`, `exports:read`, `intel:read`, `intel:write`, `logs:read`, `mcp:use`, `reports:read`, `response:read`, `response:request`, `soc:read`, `sources:read`, `views:write`
* **threat hunter**: Looks for what no rule found. `alerts:read`, `alerts:write`, `assets:read`, `assistant:use`, `behavior:read`, `cases:read`, `cases:write`, `compliance:read`, `dashboards:read`, `detections:read`, `events:read`, `exports:read`, `intel:read`, `intel:write`, `logs:read`, `mcp:use`, `reports:read`, `response:read`, `soc:read`, `sources:read`, `views:write`
* **detection engineer**: Writes and tests rules. Another person approves proposals. `alerts:read`, `assets:read`, `assistant:use`, `behavior:read`, `cases:read`, `compliance:read`, `dashboards:read`, `detections:read`, `detections:write`, `intel:read`, `logs:read`, `mcp:use`, `reports:read`, `response:read`, `schemas:read`, `schemas:write`, `soc:read`, `sources:read`, `views:write`
* **responder**: Asks for actions and works with playbooks. `alerts:read`, `alerts:write`, `assets:read`, `assistant:use`, `behavior:read`, `cases:read`, `cases:write`, `compliance:read`, `dashboards:read`, `detections:read`, `events:read`, `intel:read`, `logs:read`, `mcp:use`, `reports:read`, `response:read`, `response:request`, `soc:read`, `sources:read`, `views:write`
* **response approver**: Approves actions that others ask for. `alerts:read`, `assets:read`, `behavior:read`, `cases:read`, `compliance:read`, `dashboards:read`, `detections:read`, `intel:read`, `logs:read`, `reports:read`, `response:approve`, `response:read`, `soc:read`, `sources:read`, `views:write`
* **internal auditor**: Audits, and changes nothing that is audited. `audit:evidence`, `audit:read`, `audits:read`, `audits:write`, `compliance:read`, `reports:read`
* **compliance officer**: Obligations, controls and duties to authorities. `audits:read`, `cases:read`, `compliance:read`, `compliance:write`, `reports:author`, `reports:read`, `reports:share`, `reports:write`, `soc:read`
* **compliance approver**: Approves obligations, exceptions and reports of others. `audits:read`, `compliance:approve`, `compliance:read`, `reports:approve`, `reports:read`
* **fraud and aml**: Restricted referrals about payments and people. `cases:read`, `compliance:read`, `reports:read`, `restricted:read`
* **executive**: Reads reports and dashboards. `compliance:read`, `dashboards:read`, `reports:read`, `soc:read`
* **customer**: A customer of a provider: reports and the portal. `reports:read`
* **automation**: For tokens of programs that send events and read alerts. `alerts:read`, `ingest:write`, `mcp:use`
