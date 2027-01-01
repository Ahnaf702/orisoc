import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../../api";
import { FormDialog, StepButton, useChange } from "../../components/forms";
import { ConfirmButton, Rows } from "../../components/soc";
import { Dialog, ErrorNote, Panel, Status } from "../../components/ui";
import type { Shared } from "../../governance";
import { useCan, useSession } from "../../session";

const MARKINGS = ["clear", "green", "amber", "amber+strict", "red"];
const STATE = { waiting: { kind: "warn", label: "Waits for a second person" }, shared: { kind: "good", label: "Shared" }, rejected: { kind: "bad", label: "Rejected" }, revoked: { kind: "idle", label: "Taken back" } } as const;
interface Recipient { id: string; name: string; contact: string; highest: string; is_enabled: boolean }

/** Indicators of this organization for partners, as a STIX 2.1 feed. */
export function Sharing() {
  const canWrite = useCan("intel:write");
  const canManage = useCan("users:manage");
  const { user } = useSession();
  const found = useQuery({ queryKey: ["sharing"], queryFn: () => api.get<{ indicators: Shared[]; recipients: Recipient[] }>("/sharing") });
  const [add, setAdd] = useState<"indicator" | "recipient" | null>(null);
  const [secret, setSecret] = useState<{ address: string; token: string } | null>(null);
  const remove = useChange((id: string) => api.delete(`/sharing/recipients/${id}`), ["sharing"]);
  const d = found.data;
  return (
    <>
      <Panel title="Shared with others" className="flush" actions={canWrite && <button type="button" disabled={!d?.recipients.length} onClick={() => setAdd("indicator")}>Share an indicator</button>}>
        <p className="hint inset">Each one needs a second person. Internal addresses, your own domains and links with a user or a query are refused.</p>
        <ErrorNote error={found.error ?? remove.error} />
        {d && <Rows head={["Indicator", "About", "Marking", "For", "State", ""]} empty="Nothing is shared." rows={d.indicators.map((i) => ({ key: i.id, cells: [
          <><code>{i.value}</code><span className="sub">{i.kind}</span></>, <>{i.description}<span className="sub">From {i.origin}, {i.license}</span></>, `TLP:${i.marking.toUpperCase()}`, i.recipients.join(", "), <Status key="s" kind={STATE[i.status].kind}>{STATE[i.status].label}</Status>,
          canWrite && <div key="a" className="actions">
            {i.status === "waiting" && i.created_by !== user.email && <StepButton primary label="Share" keys={["sharing"]} work={() => api.post(`/sharing/indicators/${i.id}/decision`, { share: true })} />}
            {i.status === "waiting" && <StepButton label="Reject" keys={["sharing"]} work={() => api.post(`/sharing/indicators/${i.id}/decision`, { share: false })} />}
            {i.status === "shared" && <StepButton label="Take back" keys={["sharing"]} work={() => api.post(`/sharing/indicators/${i.id}/revoke`)} />}
          </div>,
        ] }))} />}
      </Panel>
      <Panel title="Who gets them" className="flush" actions={canManage && <button type="button" onClick={() => setAdd("recipient")}>Add a recipient</button>}>
        {d && <Rows head={["Name", "Contact", "At most", ""]} empty="No recipient yet." rows={d.recipients.map((r) => ({ key: r.id, cells: [r.name, r.contact, `TLP:${r.highest.toUpperCase()}`, canManage && <ConfirmButton key="d" label="Remove" confirm="Remove, and close the address" onConfirm={() => remove.mutate(r.id)} />] }))} />}
      </Panel>
      {add === "indicator" && <FormDialog title="Share an indicator" onClose={() => setAdd(null)} submit="Propose" keys={["sharing"]} initial={{ marking: "amber", confidence: 50, days: 30, license: "own", recipients: d?.recipients.map((r) => r.name) }}
        fields={[{ name: "kind", label: "Kind", kind: "select", options: ["ip", "domain", "url", "hash"] }, { name: "value", label: "Value", required: true }, { name: "description", label: "What it did", kind: "area", required: true }, { name: "origin", label: "Where you know it from", required: true }, { name: "license", label: "May it be passed on?", hint: "“own” for what you found yourself" }, { name: "marking", label: "Marking (TLP)", kind: "select", options: MARKINGS }, { name: "confidence", label: "Confidence, 0 to 100", kind: "number", min: 0, max: 100 }, { name: "days", label: "Valid for days", kind: "number", min: 1, max: 365 }, { name: "recipients", label: "For", kind: "lines", required: true }]}
        save={(v) => api.post("/sharing/indicators", v)} />}
      {add === "recipient" && <FormDialog title="New recipient" onClose={() => setAdd(null)} submit="Add" keys={["sharing"]} initial={{ highest: "green" }} fields={[{ name: "name", label: "Name", required: true, hint: "A part of the address: letters, digits, - and _" }, { name: "contact", label: "Contact", required: true }, { name: "highest", label: "May get at most", kind: "select", options: MARKINGS }]} save={async (v) => setSecret(await api.post("/sharing/recipients", v))} />}
      {secret && <Dialog title="Give this to the recipient" onClose={() => setSecret(null)}><p>Copy both now. <strong>The token is not shown again.</strong></p><pre className="wrap">{secret.address}{"\n"}Authorization: Bearer {secret.token}</pre></Dialog>}
    </>
  );
}
