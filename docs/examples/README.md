# Examples

Made by version 0.7.0 from invented data of the demo. No person, bank or number here is real. Each page says "Synthetic example data".

| File | What it is |
|---|---|
| [soc-daily.pdf](soc-daily.pdf), [.docx](soc-daily.docx), [.xlsx](soc-daily.xlsx), [.csv](soc-daily.csv), [.html](soc-daily.html), [.json](soc-daily.json) | One snapshot for the manager of a SOC, in each format |
| [soc-daily.zip](soc-daily.zip) | The same with its signature |
| [board-monthly.pdf](board-monthly.pdf), [in Bengali](board-monthly-bn.pdf) | For the management |
| [compliance-period.pdf](compliance-period.pdf) | For an audit: controls, evidence, failures, exceptions, samples, findings |
| [audit-log.zip](audit-log.zip) | Three hours of the audit log with its checkpoints |
| [public-key.txt](public-key.txt) | The public key of that demo. Your installation has its own. |

```sh
python3 scripts/verify_evidence.py docs/examples/soc-daily.zip --key docs/examples/public-key.txt
python3 scripts/verify_audit_log.py docs/examples/audit-log.zip --key docs/examples/public-key.txt
```

The [reporting guide](../REPORTING_GUIDE.md) and the [guide for auditors](../AUDITOR_GUIDE.md) explain them.
