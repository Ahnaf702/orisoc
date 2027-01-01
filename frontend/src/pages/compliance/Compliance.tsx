import { useState } from "react";

import { Tabs } from "../../components/ui";
import { useCan } from "../../session";
import { Controls, Exceptions } from "./Controls";
import { Duties, Findings, Referrals } from "./Findings";
import { Assessment, Obligations } from "./Obligations";

const PARTS = [
  { value: "state", label: "Where we are" }, { value: "obligations", label: "Obligations" }, { value: "controls", label: "Controls" }, { value: "findings", label: "Findings" },
  { value: "exceptions", label: "Exceptions" }, { value: "duties", label: "Duties to authorities" }, { value: "referrals", label: "Referrals" },
] as const;

export default function Compliance() {
  const [part, setPart] = useState<(typeof PARTS)[number]["value"]>("state");
  const canCases = useCan("cases:read"), mayRefer = useCan("cases:write"), mayRead = useCan("restricted:read");
  const shown = PARTS.filter((p) => (p.value !== "duties" || canCases) && (p.value !== "referrals" || mayRefer || mayRead));
  return (
    <>
      <header className="page-head"><h1>Compliance</h1></header>
      <Tabs label="Part of compliance" value={part} options={shown} onChange={setPart} />
      {part === "state" && <Assessment />}{part === "obligations" && <Obligations />}{part === "controls" && <Controls />}{part === "findings" && <Findings />}{part === "exceptions" && <Exceptions />}{part === "duties" && <Duties />}{part === "referrals" && <Referrals />}
    </>
  );
}
