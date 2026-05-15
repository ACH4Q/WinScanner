# Major changes vs. requirements PDFs (detailed alignment)

This document ties **large changes in the WinScanner POC** to the goals in your two requirement PDFs:

- *Windows Vulnerability Scanner – Full Requirements* (comprehensive two-page spec)  
- *Windows Vulnerability Scanner Requirements* (shorter checklist)

It is written for **stakeholders and future you**: what we implemented, **which PDF bullets it satisfies**, and what is still **out of scope or partial**.

---

## 1 How the PDFs want the product to behave (compressed)

Across both PDFs, the intended product is:

| Theme | PDF expectation (paraphrased) |
| ----- | ------------------------------ |
| **Posture** | Local-only, read-only, no exploitation, no lateral movement, no credential dumping; JSON reporting; optional scheduling (e.g. every 4 hours). |
| **Discovery** | Multiple evidence sources: registry, WMI/CIM, filesystem/processes/services/tasks/AppX/MSI, etc. |
| **OS updates** | Know Windows context: edition, build, installed/missing KBs, unsupported/EOL where relevant. |
| **Applications** | Rich inventory: vendor, product, version, paths, publisher, install date, **confidence**. |
| **Vuln intel** | Map to CVEs using NVD/CPE concepts, **CISA KEV**, vendor/MSRC guidance, exploit awareness. |
| **Risk** | Prioritise using CVSS, exploitability, exposure, patch availability, age, etc. |
| **Reporting** | Structured JSON with metadata + findings + remediation + **evidence** for how each item was found. |

The POC deliberately stays **CLI + JSON** (no portal UI), consistent with your team chat: the portal consumes this JSON later.

---

## 2 Big change area A — **JSON report contract** (PDF §11, §14–15, “Required fields”)

**What we did**

- Stabilised a **single JSON document** per run with explicit sections: `scanner`, `metadata`, `inventory.installedApps`, `findings`, `configurationDrift`, and (later) **`installedHotfixes`**.
- **`schemaVersion`** bumps when the shape changes (e.g. **0.3** → **0.4**) so a future portal can branch parsers safely.

**PDF alignment**

- Satisfies the PDFs’ call for **structured JSON**, **scan metadata**, and **findings** with the **required-field style** list (vendor/product/version/CVE/CVSS-style rating/exploit flags/remediation/detection method/confidence/evidence/timestamp), progressively filled as the POC matured.

**Gaps**

- Some fields remain **placeholders** (e.g. fixed confidence in early versions) or **null** where data is not yet sourced (e.g. `LatestAvailableVersion` until MSRC/vendor automation exists).

---

## 3 Big change area B — **Full application inventory** (PDF §6, inventory language in your manager notes)

**What we did**

- Registry-based enumeration across **HKLM**, **WOW6432Node**, and **HKCU** uninstall hives.
- Every retained row appears under **`inventory.installedApps`**, **even when there are zero findings** — so the file supports **asset inventory**, not only “bad software.”
- **`metadata.inventoryNote`** and **`inventorySummary`** make that distinction explicit for readers and dashboards.

**PDF alignment**

- Matches the PDF’s **application detection** intent and your manager’s requirement: **list all applications** for inventory, independent of vulnerability hits.

**Gaps**

- Not yet all PDF-listed sources (AppX-only apps, MSI-only edge cases, deep filesystem correlation). Registry + WMI hotfixes are the **first two pillars**.

---

## 4 Big change area C — **Evidence and detection method** (PDF §16 “Evidence requirement”)

**What we did**

- Each **finding** carries **`detectionMethod`** (today: name-substring against uninstall display name) and **`evidenceCollected`** (registry path, display name/version, publisher, install location, matched threat name).
- **Configuration drift** rows carry their own evidence strings (e.g. `net user Guest` output line).

**PDF alignment**

- Directly supports the PDF requirement to show **how** a row was produced (registry path + uninstall evidence; process output for Guest).

**Gaps**

- Evidence is only as rich as the current detectors; there is **no** multi-source fusion score yet (PDF “confidence scoring” across registry + file + process).

---

## 5 Big change area D — **OS context & patch awareness** (PDF §5 “OS Patch Detection”, §4 WMI)

**What we did (major increment)**

- **WMI `Win32_OperatingSystem`** snapshot: **Caption**, **Version**, **BuildNumber**, **OSArchitecture**, and **last boot time (UTC)** — exposed in **`metadata`** alongside legacy CLR `Environment` OS strings.
- **WMI `Win32_QuickFixEngineering`**: full **`installedHotfixes`** array in JSON (`hotFixId`, `installedOn`, `description`), **deduped** by hotfix id, with **`metadata.installedHotfixesCount`** and optional **`wmiHotfixesError`** if enumeration fails.

**PDF alignment**

- Moves from “we know the OS string from .NET” to “we know **build** and **installed KB-style rows** from the same management plane enterprise tools use,” which is the core of **OS patch detection** in the PDF — even before **missing KB** logic or MSRC correlation.

**Gaps**

- PDF also wants **missing** patches, cumulative update semantics, and **EOL** classification — that requires **MSRC / update catalog** logic and policy baselines, not only “what is installed.”

---

## 6 Big change area E — **CVE + CISA KEV + exploit signals + risk score** (PDF §8–10, CISA/KEV, manager chat)

**What we did**

- Extended the **`Threat`** model and **`vulns.json`** so each row can carry **CVSS**, **CISA KEV**, **known exploited**, **public exploit**, **patch available**, and optional **weakness date** strings.
- **`RiskScoring`**: composite **0–100** score with a documented split: CVSS (or severity fallback) as the main slice, plus fixed boosts for **KEV**, **known exploited**, and **public exploit**, capped at 100; **`riskScoreBreakdown`** explains the math in JSON.
- **`Finding`** mirrors those fields and adds **`cisaKevListed`** and **`riskScore`**.

**PDF alignment**

- Implements the PDF’s **exploit intelligence** and **risk scoring** themes in a **transparent, auditable** way (numbers + breakdown), and matches your manager’s ask: **not CVSS alone** — **CVE row + exploit posture + CISA**.

**Gaps**

- CVSS is **local/config-driven**, not yet live **NVD** enrichment per CVE at scan time.
- No **EPSS**, temporal CVSS, or environmental scoring yet (PDF allows richer models later).

---

## 7 Big change area F — **CISA KEV as a refreshable feed** (PDF §8 “CISA KEV”, local-only §3)

**What we did**

- **`scripts/Refresh-ThreatsFromKev.ps1`**: downloads the **official CISA KEV JSON**, maps rows into the same **`Threat`** JSON shape the scanner already reads, and **merges by CVE** with your existing `vulns.json` (preserving hand-tuned fields when present).
- **`.kev-staging/`** (gitignored) stores the raw download for audit/repeatability.
- **README** documents cadence (e.g. weekly), merge semantics, and the **name-matching limitation**.

**PDF alignment**

- Satisfies “use CISA KEV” as a **data source** while keeping the scanner **offline on the endpoint** (feeds are prepared **out of band**, then copied or generated before/during ops — consistent with **local-only execution** on the scanned host).

**Gaps**

- PDF also mentions **NVD**, **CPE dictionary**, **vendor advisories**, **MSRC API** — KEV is one pillar; the others are **next integrations**.

---

## 8 Big change area G — **Configuration drift (OS hardening)** (PDF scope: services/accounts)

**What we did**

- **Guest account** check via **`net user Guest`**, structured as **`configurationDrift`** in JSON, with PASS/FAIL/UNKNOWN and remediation text.

**PDF alignment**

- Illustrates the pattern for **non-CVE** security signals the PDFs group under OS/configuration assessment.

**Gaps**

- PDF lists many more areas (services, tasks, drivers); each needs its own check, evidence, and false-positive analysis.

---

## 9 Big change area H — **Operations & scheduling** (PDF §12)

**What we did**

- **CLI** is stable (`scan`, `--output`, `--vulns`, verbosity, exit codes in help).
- Sprint **documentation** in `reports/` includes **Task Scheduler** plans for 4-hour runs (to be executed on a Windows VM per sprint checklist).

**PDF alignment**

- The **mechanism** for “every 4 hours” is prescribed as **Task Scheduler / service** in the PDF; we document and demo the **command** that produces JSON; full unattended deployment packaging is still **environment-specific**.

**Gaps**

- No built-in Windows **Service** binary or signed **MSI** yet — those are **production-hardening** items beyond the POC core.

---

## 10 Big change area I — **Microsoft / MSRC direction** (PDF §13)

**What we did**

- **Hotfix inventory** + **OS build** from WMI lays the **ground truth** layer MSRC articles reference (KB/build/product families).

**PDF alignment**

- Partial: we surface **what is installed**; MSRC describes **what is vulnerable / fixed by which KB**. Closing the loop needs **MSRC API or offline MSRC bundle** + correlation rules.

**Gaps**

- Explicit **“this CVE is fixed by KBxxxx / superseded by”** mapping is **not** implemented.

---

## 11 Chronology (how the big deltas landed)

| When | What moved the needle vs PDFs |
| ---- | -------------------------------- |
| **Day 01 report (14 May)** | Inventory richness, three registry roots, structured JSON sections, Guest drift in JSON — **reporting + evidence + inventory**. |
| **Day 02 report (15 May)** | Composite **risk score** + **KEV/exploit flags** on threats/findings, **last boot** metadata, inventory clarity — **risk + host context** (PDF §9–10, metadata). |
| **Sprint day 16 May** | **WMI OS snapshot** + **`installedHotfixes`** in JSON, schema **0.4** — **OS patch awareness** foundation (PDF §5–6, WMI). |
| **Sprint day 17 May** | **KEV import script** + README — **CISA KEV as operational feed** (PDF §8) without breaking local-only scan behaviour. |

---

## 12 Single table: PDF theme → current repo → next step

| PDF theme | Implemented today | Next hardening step |
| --------- | ------------------- | --------------------- |
| Local / safe | Read-only scan; JSON output; no exploit | Signing, packaging, stricter sec review |
| Multi-source apps | Registry uninstall + inventory JSON | AppX, MSI, file evidence |
| OS patches | Installed hotfixes list + OS build | Missing patches, MSRC correlation |
| CVE intel | Local `vulns.json` + optional KEV merge | NVD/CVE API or offline mirrors |
| CISA KEV | Flags on threats + refresh script | Better product→CPE→installed matching |
| Risk | Composite score + breakdown | EPSS, temporal CVSS, environmental |
| Evidence | Registry + process strings + WMI rows | Richer fusion + confidence model |
| Schedule | CLI + docs toward Task Scheduler | Hardened scheduled deployment playbook |
| Portal | JSON contract only | Consumer app reads same schema |

---

## 13 Where to read more in this repo

- [project-conceptual-overview.md](project-conceptual-overview.md) — non-code narrative.  
- [day-02.md](day-02.md) — risk + metadata day.  
- [day-03.md](day-03.md) — WMI hotfixes + KEV script day.  
- [winscanner-code-reference.md](winscanner-code-reference.md) — function-level map.  
- [README.md](../README.md) — build, run, KEV refresh commands.

This file is the **stakeholder bridge** between the PDF checklist and the **actual artefacts** in git; when the PDF changes, update **§12** first so drift stays visible.
