#!/usr/bin/env node
// Prints the urgent alerts that nobody has. Needs Node 20, ORISOC_URL and ORISOC_TOKEN with alerts:read and reports:read.
const base = `${process.env.ORISOC_URL.replace(/\/$/, "")}/api/v1`;

async function ask(path, options = {}) {
  const answer = await fetch(base + path, {
    ...options,
    headers: { Authorization: `Bearer ${process.env.ORISOC_TOKEN}`, "Content-Type": "application/json", ...options.headers },
    signal: AbortSignal.timeout(30_000),
  });
  const body = await answer.json();
  if (!answer.ok) throw new Error(`${body.error.message} (request ${body.error.request_id})`);
  return body;
}

const table = await ask("/reporting/datasets/urgent_unassigned?limit=50");
// "unknown" means that nobody can say, which is something else than "nothing".
if (table.status === "unknown") console.log(`Not known: ${table.note}`);
for (const row of table.rows) console.log(row.slice(0, 5).join(" | "));
console.log(`${table.total} urgent alerts wait. As of ${table.snapshot_at}`);
