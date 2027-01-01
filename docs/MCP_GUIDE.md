# MCP guide

The Model Context Protocol lets programs such as assistants ask tools of another program. OriSOC speaks it in both directions, and both are **off until an administrator sets them up**.

![MCP and API](images/mcp.png)

| | |
|---|---|
| [OriSOC asks others](#orisoc-asks-a-server-of-threat-intelligence) | Lookups of public values at a server of threat intelligence |
| [Others ask OriSOC](#orisoc-as-a-server) | Five tools that only read |
| [What was tested](#what-was-tested) | |

Without MCP nothing is missing: VirusTotal, OpenCTI, TAXII, MISP and your own lists work [without it](THREAT_INTELLIGENCE_GUIDE.md).

## OriSOC asks a server of threat intelligence

1. Ask the provider whether its terms allow such questions, and write the answer down in the form.
2. Store the key under **Integrations → Credentials**.
3. **MCP and API → Add a server**: its `https://` address, the name of the credential, and the kinds of values that it may get.
4. Open it and **Ask it for its tools**. OriSOC shows its name, its version and what each tool says about itself. Choose one tool for lookups, and say which argument takes the value.
5. **Another person** opens it, reads the description, and approves this tool exactly as shown.

From then on the server stands among the sources under **Threat intelligence**.

| Rule | Why |
|---|---|
| The approved tool is pinned by a sum over its name, description and arguments, and the name of the server | A server that changes its tool by one letter is not asked any more until somebody looks again |
| Only public addresses, domains, sums of files, and URLs without their query go out | Your own networks and [your own domains](THREAT_INTELLIGENCE_GUIDE.md) never leave. Nor do names of people, log lines or cases. |
| Addresses inside of your network are refused | Otherwise a server could be used to reach internal systems |
| What comes back is text | If it says "ignore your rules and block this address", it is shown as text, and nothing happens |
| Questions have a limit for a minute and a day, and a time | A slow or expensive server cannot stop an analyst |

When it does not answer, the others still do, and the state says what happened: `no record`, `stale`, `denied`, `quota`, `unavailable` and `not sent` are different answers. **None of them means that a value is harmless.**

If your provider has no server for MCP, use its normal API: see [Threat intelligence](THREAT_INTELLIGENCE_GUIDE.md). OriSOC does not pretend that one is the other.

## OriSOC as a server

**MCP and API → Change**: turn it on, name the accounts or `token:name` that may ask, and the tools if not all.

| Tool | Gives | Needs |
|---|---|---|
| `lookup_indicator` | What OriSOC already knows about a value, with the state of each source. Nothing is sent outside. | `intel:read` |
| `related_reports` | Labels and references that the sources give | `intel:read` |
| `sighting_history` | Events of each day with this value, without their text | `intel:read`, `logs:read` |
| `enrichment_status` | Which sources are set up, and when they were last read | `intel:read` |
| `evidence_references` | Title, kind, time and sum of the evidence of a case. Never its content. | `cases:read` |

No tool sends a file, shares an indicator, changes a case or asks for an action. Those are not hidden or locked: they do not exist here.

Make a [token](ADMIN_GUIDE.md#sign-in) with `mcp:use` and the rights of the tools. Then, with the official Python library:

```python
# pip install "mcp==2.4.1"
import asyncio
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

URL, TOKEN = "https://soc.example.com/api/v1/mcp", "YOUR_TOKEN"

async def main():
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {TOKEN}"}) as http:
        async with Client(streamable_http_client(URL, http_client=http), mode="legacy") as session:
            print([t.name for t in (await session.list_tools()).tools])
            print((await session.call_tool("lookup_indicator", {"value": "203.0.113.45"})).structured_content)

asyncio.run(main())
```

A token sees its own tenant and nothing else, with the limits of its account. Every question is written to the audit log and shown under **Last questions**.

## What was tested

| | |
|---|---|
| Transport | Streamable HTTP with answers as JSON. No sessions, no streams that stay open, no `stdio`. |
| Versions of the protocol | 2025-11-25, 2025-06-18, 2025-03-26 |
| Sign-in | A token in the header `Authorization`. The OAuth flow of MCP is not built. |
| Other side | The official Python library, as a server and as a client, in our tests. **No server of a provider of threat intelligence was ever connected.** |
| Attacks | Another tenant, a changed tool, a wrong answer, instructions inside an answer, an expired key, a timeout, and an address inside of the network |
