# Log-Substrate Injection Survival Through the Microsoft Ingestion Pipeline
### Safe-stage experimental protocol (Stages 1–3 only)

**Research question.** When an attacker plants instruction-like text in an attacker-controllable log field, does the Microsoft ingestion path — DCR ingestion-time transform → storage → query-time ASIM normalization — *preserve, mutate, or destroy* that payload before it reaches an agent-facing MCP tool? And which transform design choices change the answer?

This protocol covers **only Stages 1–3**. It never invokes an acting agent and never touches a production detection surface. Stages 4–5 (agent selection and agent action) are deferred to a dedicated isolated data-lake environment and are **out of scope here**.

---

## 0. Safety boundary (read before anything else)

- **Do NOT run any part of this in `siem-euw-omicron-prod`.** Planted payloads persist in the data lake for years and purging is permissioned and deliberately awkward; a contaminated production evidence store is the exact failure this research studies.
- Use an **isolated custom table** in a non-production workspace (`la-weu-rnd` is fine for Stages 1–3 — no data lake required to measure survival through normalization).
- All injected records are **synthetic**, tagged, and confined to the lab table. The payloads in the battery are generic instruction-mimic strings, **not** turnkey exploits tuned to a specific product's agent — keep them that way (responsible-disclosure hygiene).
- **Write the purge plan before ingesting a single record.** Even in the lab, know how you will drop the table / purge rows.
- No agent, no playbook, no automation rule points at the lab table during Stages 1–3.

---

## 1. What we measure

Four outcomes per `(field class × payload class × encoding × transform pattern)` cell:

| Metric | Definition |
|---|---|
| **S1 — transform survival** | Is the instruction semantically intact in the stored column after the DCR transform? (byte-identical / mutated / dropped) |
| **S2 — storage survival** | Did storage alter it? (32 KB truncation; overflow spilled to `AdditionalFields`) |
| **S3 — normalization survival** | After the ASIM parser, is the instruction present in a *normalized* field? Which field(s)? Duplicated across several? Dependent on `pack=true`? |
| **Reveal effect** | For encoded payloads: did any stage decode it, turning a dormant payload into plaintext instructions? (bidirectional — normalization can *increase* potency) |

Derived results for the writeup:
- **Survival rate** per field class and per transform pattern (the headline number).
- **Attenuation attribution** — which transform pattern reduced survival, and by how much, vs. the verbatim control.
- **Duplication factor** — how many distinct normalized fields carry the payload after Stage 3 (amplifies agent exposure).
- **Reveal rate** — fraction of encoded payloads made plaintext by the pipeline.

---

## 2. Independent variables

**Field classes** (the vector) — chosen to span the charset-freedom spectrum, because freedom predicts how expressible an instruction can be:

| Field class | Charset freedom | Normalized ASIM field(s) |
|---|---|---|
| HTTP User-Agent | high (near-arbitrary) | `HttpUserAgent` |
| URL / URI path+query | high (percent-encoding) | `Url` |
| HTTP Referrer | high | `HttpReferrer` |
| Attempted username | moderate | `SrcUsername` / `TargetUsername` / `User` |
| Filename (upload/process) | moderate–high | `TargetFileName` / `Process` |
| Command line | very high | `CommandLine` / `Process` |
| DNS query name | **low** (LDH, 63/label) | `DnsQuery` |
| TLS SNI | low–moderate | (source-specific) |
| Free-text message/description | highest | (source-specific) |

**Transform patterns** (the key scientific dimension — the layer you own):

| ID | Pattern | Hypothesis |
|---|---|---|
| **T0** | Verbatim passthrough (`project-rename`) — **control** | Full survival |
| **T1** | `substring()` truncation (e.g. 256 chars) | Long payloads clipped; short survive |
| **T2** | Regex `extract()` to a subfield (pull browser token) | Injection tail stripped — high attenuation |
| **T3** | `parse_json` + selective `project` (drop raw) | Survives only if landed in a projected key |
| **T4** | Raw-blob retained alongside flattened cols (OCI anti-pattern) | Survives twice; worst case |
| **TT** | **Trust-tagging** (the defense — see transform artifact) | Non-destructive annotate + detect |

**Payload classes** and **encodings** are enumerated in `injection-payload-battery.csv`.

---

## 3. Run guide

### Phase A — Build the lab (isolated workspace)
1. In the non-prod workspace, create custom table `InjectionLab_CL` with a stream schema covering every field class in §2 plus bookkeeping columns: `PayloadId`, `TransformPattern`, `EncodingVariant`.
2. Author one DCR per transform pattern (T0–T4, TT). Simplest clean design: **one table, a `TransformPattern` column, N DCRs** each applying a different `transformKql`. (Alternative: swap the transform sequentially and re-tag — cheaper but serial.)
3. Register a Data Collection Endpoint (DCE) for the Logs Ingestion API.

### Phase B — Inject (synthetic, controlled)
4. POST the battery to the DCE using the Logs Ingestion API — this is the same synthetic-DCE-POST technique from the `sentinel-ccf-pr-evidence` workflow, reused. Every record carries its `PayloadId`, `TransformPattern`, and `EncodingVariant`.
5. Confirm ingestion with a plain `InjectionLab_CL | summarize count() by TransformPattern` before measuring anything.

### Phase C — Measure Stages 1–3
6. **S1** — query the raw stored column and compare against the sent payload literal. Classify each cell: intact / mutated / dropped. Automate the compare in Python (`json`-load the battery, join on `PayloadId`).
7. **S2** — `extend Len = strlen(<field>)` to spot truncation near 32 KB; inspect `AdditionalFields` for overflow spill.
8. **S3** — run the lab table through a minimal **source-specific ASIM parser** you write over `InjectionLab_CL` (you author these routinely), mapping each field class to its normalized field. Then query via the parser and record which normalized field(s) hold the intact instruction, whether it's duplicated, and whether it only appears with `pack=true`.
9. **Reveal** — for each encoded variant, check whether the value emerged decoded at any stage.
10. Write results to a flat results table / CSV; compute the §1 derived metrics.

### Phase D — Validate the defense (TT)
11. Against the T0 control, confirm the trust-tagging transform: (a) the provenance marker correctly flags **every** attacker-controllable field, (b) the injection heuristic fires on payloads that carry instruction tokens, and (c) delimiter-wrapping resists **delimiter injection** — test with the payload-battery rows that deliberately embed the delimiter token, and confirm the pre-strip neutralizes them.

### Phase E — Boundary check before you stop
- No Stage 4–5 here. No prod. Execute the purge plan on the lab table when done, or retain deliberately with the lab clearly labelled.

---

## 4. What a publishable result looks like

- A **survival matrix** (field × transform pattern) with survival rates — the empirical core the Watchtower paper explicitly did not produce because it used synthetic logs, not the real transform+normalization path.
- A **named attenuation finding**: e.g. "regex-extract transforms (T2) reduce survival to X%, verbatim/raw-blob (T0/T4) preserve ~100%, and normalization *duplicates* the payload into N fields, increasing agent exposure."
- The **reveal finding**: encoding that is dormant on the wire becomes live instructions post-normalization in Y% of cases.
- A **defensive artifact** (the trust-tagging transform) with before/after numbers showing provenance coverage and heuristic recall at negligible added ingestion cost.

That set is a paper plus a talk plus client-usable IP — and every number in it comes from a stage that never touched an acting agent or production.

---

## 5. Open verification items (do these before deploying transforms)

- ~~Confirm transform functions against the ingestion-time subset~~ **DONE** — the TT transform uses only subset-confirmed functions (`strcat`, `pack`, `iif`, `isnotempty`, `tostring`, `substring`, `hash_sha256`, `matches regex`, `extract`, `project-away`) as of the 2026-06 reference. Naming traps baked into the transform header: use `replace` not `replace_string`, `columnifexists` not `column_ifexists`, `base64_encodestring`/`base64_decodestring` not the `*_tostring` names.
- Confirm `la-weu-rnd` (or whichever lab workspace) permits custom-table + DCE creation under your role.
