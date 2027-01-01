import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api";
import { FormDialog, StepButton, useChange } from "../components/forms";
import { ConfirmButton, Rows } from "../components/soc";
import { Dialog, ErrorNote, Loading, Panel, Status } from "../components/ui";
import type { McpServer, McpStatus } from "../console";
import type { Stored } from "../governance";
import { formatDateTime, formatMoment } from "../format";
import { useCan, useSession } from "../session";

interface Seen { identity: Record<string, string>; protocol: string; tools: { name: string; description: string; sha256: string; is_pinned: boolean }[] }

/** One outside server: what it says about itself, and which of its tools a second person approved. */
function Server({ server, onClose }: { server: Stored<McpServer>; onClose: () => void }) {
  const { user } = useSession();
  const seen = useChange(() => api.post<Seen>(`/mcp/servers/${server.id}/inspect`), []);
  const remove = useChange(() => api.delete(`/mcp/servers/${server.id}`), ["mcp"], onClose);
  const s = server.data;
  const pinned = seen.data?.tools.find((t) => t.name === s.tool);
  const mine = (s as McpServer & { added_by?: string }).added_by === user.email;
  return (
    <Dialog side title={server.name} onClose={onClose}>
      <dl className="details"><div><dt>Address</dt><dd>{s.url}</dd></div><div><dt>Tool for lookups</dt><dd>{s.tool || "not chosen"}</dd></div><div><dt>Kinds of values</dt><dd>{s.kinds.join(", ")}</dd></div><div><dt>Terms</dt><dd>{s.marking || "nobody wrote them down"}</dd></div><div><dt>Limits</dt><dd>{s.per_minute} a minute, {s.per_day} a day, {s.timeout_seconds} seconds</dd></div>{s.approved_by && <div><dt>Approved by</dt><dd>{s.approved_by}{s.approved_until && `, until ${formatDateTime(s.approved_until)} UTC`}</dd></div>}</dl>
      <p className="hint">Only public addresses, domains, sums of files and URLs without their query leave OriSOC. What comes back is data, and nothing in it is followed.</p>
      <ErrorNote error={seen.error ?? remove.error} />
      <div className="actions"><button type="button" disabled={seen.isPending} onClick={() => seen.mutate(undefined)}>Ask it for its tools</button><ConfirmButton label="Delete" confirm="Delete this server" onConfirm={() => remove.mutate(undefined)} />{server.status === "active" && <StepButton label="Take the approval back" keys={["mcp"]} work={() => api.post(`/mcp/servers/${server.id}/revoke`)} />}</div>
      {seen.data && <><p>{Object.values(seen.data.identity).join(" ")}, MCP {seen.data.protocol}</p>
        <Rows head={["Tool", "What it says about itself", ""]} empty="It has no tool." rows={seen.data.tools.map((t) => ({ key: t.name, cells: [<code key="n">{t.name}</code>, <span key="d" className="wrap-text">{t.description}</span>, t.is_pinned ? <Status key="p" kind="good">approved</Status> : ""] }))} />
        {pinned && !pinned.is_pinned && (mine ? <p className="hint">Somebody else approves it.</p> : <StepButton primary label={`Approve ${pinned.name} exactly as shown`} keys={["mcp"]} work={() => api.post(`/mcp/servers/${server.id}/approve`, { sha256: pinned.sha256 })} />)}</>}
    </Dialog>
  );
}

const FIELDS = [
  { name: "name", label: "Name", required: true }, { name: "url", label: "Address", required: true, hint: "https://, and no address inside of your network" }, { name: "credential", label: "Name of the stored credential", hint: "From Integrations. Its value is never shown." }, { name: "tool", label: "Tool for lookups", hint: "Ask the server for its tools first if you do not know it" },
  { name: "argument", label: "Argument for the value" }, { name: "type_argument", label: "Argument for its kind", hint: "Empty if it has none" }, { name: "kinds", label: "Kinds of values", kind: "lines" as const, hint: "ip, domain, hash or url, one on each line" }, { name: "marking", label: "What its terms allow" },
  { name: "per_minute", label: "Questions in a minute", kind: "number" as const, min: 1, max: 600 }, { name: "per_day", label: "Questions in a day", kind: "number" as const, min: 1 }, { name: "approved_until", label: "Approve at most until (UTC)", kind: "time" as const },
];

export default function Connect() {
  const isAdmin = useCan("users:manage");
  const found = useQuery({ queryKey: ["mcp"], enabled: isAdmin, queryFn: () => api.get<McpStatus>("/mcp/status") });
  const [open, setOpen] = useState(""), [edit, setEdit] = useState(false), [isNew, setNew] = useState(false);
  const d = found.data;
  const server = d?.servers.find((s) => s.id === open);
  return (
    <>
      <header className="page-head"><h1>MCP and API</h1></header>
      <Panel title="The API">
        <p>Everything in this console goes through the same API, with the same rights. Programs sign in with a token that an administrator makes for them under Account, and a token can never approve something.</p>
        <p className="hint">In the repository: <code>docs/api/openapi.yaml</code> is the contract, <code>docs/api/orisoc.collection.json</code> a collection of requests, and <code>docs/api/examples</code> has three programs to begin with. The address <code>/api/docs</code> is open only on servers that are not in production.</p>
      </Panel>
      {!isAdmin && <p className="empty">An administrator sets up MCP.</p>}
      <ErrorNote error={found.error} />{isAdmin && found.isPending && <Loading />}
      {d && <>
        <Panel title="OriSOC as an MCP server" actions={<button type="button" onClick={() => setEdit(true)}>Change</button>}>
          <p>{d.is_enabled ? <Status kind="good">On for {d.settings.clients.join(", ") || "nobody"}</Status> : <Status kind="idle">Off</Status>}</p>
          <p className="hint">Programs such as assistants can read from it, and never change something. {d.transport}. {d.authentication}. Versions {d.protocol_versions.join(", ")}. Address: <code>/api/v1/mcp</code></p>
          <Rows head={["Tool", "What it gives", "Needs"]} empty="No tool." rows={d.tools.map((t) => ({ key: t.name, cells: [<>{t.title}<span className="sub"><code>{t.name}</code></span></>, <span key="d" className="wrap-text">{t.description}</span>, t.needs.join(", ")] }))} />
        </Panel>
        <Panel title="Servers that OriSOC asks" className="flush" actions={<button type="button" onClick={() => setNew(true)}>Add a server</button>}>
          <p className="hint inset">For lookups of public values only. A second person approves one tool, and a tool that changes by one letter is not asked any more.</p>
          <Rows head={["Server", "Tool", "State", "Approved by"]} empty="No server. Lookups use the other sources of threat intelligence." rows={d.servers.map((s) => ({ key: s.id, cells: [<button key="b" type="button" className="link" onClick={() => setOpen(s.id)}>{s.name}</button>, s.data.tool, <Status key="s" kind={s.status === "active" ? "good" : s.status === "draft" ? "warn" : "bad"}>{s.status === "active" ? "In use" : s.status === "draft" ? "Needs approval" : s.status}</Status>, s.data.approved_by ?? ""] }))} />
        </Panel>
        <Panel title="Last questions" className="flush"><Rows head={["When (UTC)", "Direction", "Server and tool", "Answer", "Who"]} empty="Nothing was asked yet." rows={d.calls.slice(0, 50).map((c, i) => ({ key: String(i), cells: [formatMoment(String(c.ts)), c.direction === "in" ? "to us" : "to outside", `${String(c.server)}, ${String(c.tool)}`, String(c.state), String(c.actor)] }))} /></Panel>
      </>}
      {edit && d && <FormDialog title="OriSOC as an MCP server" onClose={() => setEdit(false)} submit="Save" keys={["mcp"]} initial={d.settings as unknown as Record<string, unknown>} fields={[{ name: "is_enabled", label: "On", kind: "check" }, { name: "clients", label: "Accounts that may ask", kind: "lines", hint: "They need the right mcp:use" }, { name: "tools", label: "Tools", kind: "lines", hint: `Empty: all of ${d.tools.map((t) => t.name).join(", ")}` }, { name: "per_minute", label: "Questions in a minute for each account", kind: "number", min: 1 }]} save={(v) => api.put("/mcp/settings", v)} />}
      {isNew && <FormDialog title="Add a server" onClose={() => setNew(false)} submit="Add it as a draft" keys={["mcp"]} initial={{ argument: "value", kinds: ["ip", "domain", "hash"], per_minute: 10, per_day: 1000 }} fields={FIELDS} save={(v) => api.post("/mcp/servers", v)} />}
      {server && <Server server={server} onClose={() => setOpen("")} />}
    </>
  );
}
