import { formatDateTime } from "../format";
import type { IntelResult } from "../security";
import { Status } from "./ui";

const KIND = { malicious: "bad", suspicious: "warn", harmless: "good", unknown: "idle" } as const;
const PROVIDERS: Record<string, string> = {
  indicators: "Your indicator list", opencti: "OpenCTI", virustotal: "VirusTotal",
};

function detail(value: unknown): string {
  if (Array.isArray(value)) return value.join(", ");
  if (value !== null && typeof value === "object") {
    return Object.entries(value).map(([k, v]) => `${k} ${String(v)}`).join(", ");
  }
  return String(value ?? "");
}

export function IntelResults({ results, errors }: { results: IntelResult[]; errors: string[] }) {
  return (
    <>
      {errors.map((error) => <p key={error} className="note note-warn">{error}</p>)}
      {results.length === 0 && <p className="hint">No service has information about this.</p>}
      {results.map((result) => (
        <article className="intel" key={`${result.provider}-${result.value}`}>
          <header>
            <Status kind={KIND[result.verdict]}>{result.verdict.charAt(0).toUpperCase() + result.verdict.slice(1)}</Status>
            <code>{result.value}</code>
            <span className="hint">
              {PROVIDERS[result.provider] ?? result.provider}
              {result.score > 0 && `, score ${result.score}`}
            </span>
          </header>
          <p>{result.summary}</p>
          <dl className="details">
            {Object.entries(result.details)
              .map(([name, value]) => [name, detail(value)] as const)
              .filter(([, text]) => text !== "")
              .map(([name, text]) => (
                <div key={name}><dt>{name.replaceAll("_", " ")}</dt><dd>{text}</dd></div>
              ))}
          </dl>
          <p className="hint">
            Looked up {formatDateTime(result.looked_up)} UTC
            {result.link && <> <a href={result.link} target="_blank" rel="noreferrer">Open report</a></>}
          </p>
        </article>
      ))}
    </>
  );
}
