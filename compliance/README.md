# Obligations, controls and audit programs

| File | What it holds |
|---|---|
| `packs/*.yml` | Laws, guidelines, contracts and standards, with the clauses that OriSOC can give evidence for |
| `controls.yml` | The controls. One control serves many clauses, and is measured once. |
| `programs.yml` | What an audit of each domain tests at least |

**Every clause is described in our own words, and is a proposal.** The text belongs to its publisher. Nothing here counts for an organization
before its own legal and compliance people have read the source and approved it in the console. See the [guide](../docs/COMPLIANCE_GUIDE.md).

`checked` says how we looked at an instrument: `publisher` (we read the publication itself), `secondary` (other pages report it) or `none` (from general
knowledge: compare it with the present edition first).

`cd backend && python -m app.compliance.packs` checks all files.
