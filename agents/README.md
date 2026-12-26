# Agent configurations

Examples that send logs to OriSOC. Replace `siem.company.example` and the key, which you get
when you add a log source with the type HTTPS under Log sources.

| File | Sends | Checked with |
|---|---|---|
| `rsyslog/60-orisoc.conf` | Linux system logs, syslog over TLS | rsyslog 8.2112 (Ubuntu 22.04) |
| `fluent-bit/linux.yaml` | Linux journal, nginx access logs, HTTPS | Fluent Bit 5.2.2 |
| `fluent-bit/windows.yaml` | Windows event logs, Sysmon, Defender, HTTPS | Not run on Windows. Fluent Bit 5.2.2 on Linux sent a record in the format of this input |
| `windows/orisoc-agent.ps1` | Windows event logs, forwarded events and WMI, HTTPS | PowerShell on Linux with invented events (`windows/test-agent.ps1`). Not run on Windows |
| `vector/aws-cloudtrail.yaml` | AWS CloudTrail files from S3, through SQS | Vector 0.64.0: syntax, and the output with CloudTrail records from a file. Not with AWS |
| `vector/azure-event-hub.yaml` | Entra ID, Azure and Microsoft 365 diagnostic logs | Vector 0.64.0: syntax only |
| `vector/gcp-pubsub.yaml` | Google Cloud audit logs | Vector 0.64.0: syntax only |

For many Ubuntu servers at once, use `ansible/playbooks/forward-logs.yml` instead of the rsyslog file.
