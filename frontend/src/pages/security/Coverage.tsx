import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";

import { api } from "../../api";
import { Dialog, ErrorNote, Loading, Status } from "../../components/ui";
import { counted } from "../../format";
import type { Coverage as Data } from "../../soc";

interface Technique {
  id: string;
  name: string;
  tactics: string[];
  link: string;
  rules: { id: string; name: string; is_enabled: boolean; description: string; investigation: string }[];
}

function TechniqueDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const found = useQuery({ queryKey: ["technique", id], queryFn: () => api.get<Technique>(`/hunts/techniques/${encodeURIComponent(id)}`) });
  return (
    <Dialog side title={found.data ? `${id} ${found.data.name}` : id} onClose={onClose}>
      <ErrorNote error={found.error} />
      {found.data && (
        <>
          <p>{found.data.tactics.join(", ")}. <a href={found.data.link} target="_blank" rel="noreferrer">Read about it at MITRE</a></p>
          <h3>{counted(found.data.rules.length, "rule")}</h3>
          <ul className="history">
            {found.data.rules.map((r) => (
              <li key={r.id}>
                <strong>{r.name}</strong>
                {!r.is_enabled && <Status kind="idle">Off</Status>}
                <span>{r.description}</span>
                {r.investigation && <span className="hint">{r.investigation}</span>}
              </li>
            ))}
          </ul>
        </>
      )}
    </Dialog>
  );
}

/** The techniques in rules/mitre_attack. One without an active rule is shown as a gap. */
export function Coverage() {
  const [open, setOpen] = useState("");
  const coverage = useQuery({ queryKey: ["coverage"], queryFn: () => api.get<Data>("/detections/coverage") });
  if (coverage.isPending) return <Loading height={400} />;
  if (coverage.isError) return <ErrorNote error={coverage.error} />;
  const { tactics, techniques } = coverage.data;
  const all = Object.values(techniques).flat();
  const covered = new Set(all.filter((t) => t.rules > 0).map((t) => t.id)).size;
  return (
    <>
      <p className="hint">
        {covered} techniques have at least one rule that is turned on. A rule covers some ways to use a technique, not all. This page lists the techniques that
        Vigitara knows about. MITRE describes several hundred more, and <Link to="/hunting">hunting</Link> is the way to look for those.
      </p>
      <div className="matrix">
        {Object.entries(tactics).map(([key, label]) => (
          <section key={key} aria-label={label}>
            <h3>{label}</h3>
            {(techniques[key] ?? []).map((t) => (
              <button key={t.id} type="button" className={t.rules === 0 ? "cell cell-0" : t.rules < 3 ? "cell cell-1" : "cell cell-2"} onClick={() => setOpen(t.id)}>
                <span>{t.name}</span>
                <span className="cell-meta">{t.id}<strong>{t.rules || "None"}</strong></span>
              </button>
            ))}
          </section>
        ))}
      </div>
      {open && <TechniqueDialog id={open} onClose={() => setOpen("")} />}
    </>
  );
}
