# WinScanner — what to understand and how we are solving it (no code)

This note is for anyone who wants the **big picture** without reading C#. It answers: what problem we are solving, what you should understand about the domain, how the approach works in plain language, and what happened on **day 1** versus **day 2**.

---

## 1 What you should understand about the project

### 1.1 The problem in one sentence

Organizations need to know **what software is on a Windows machine** and **whether any of it is associated with known security issues** (missing patches, known CVEs, widely exploited flaws). Enterprise scanners exist, but this project is a **small, local, lightweight** version focused on **read-only inspection** and a **single JSON report** instead of a heavy platform or a built-in web UI.

### 1.2 Words you will keep hearing

| Idea | Plain meaning |
| ---- | ---------------- |
| **Inventory** | The full list of installed applications (and related metadata). You want this **even when nothing is vulnerable**, for asset management. |
| **Finding** | One concrete warning: “this installed product is tied to this threat record (e.g. a CVE).” Not every app produces a finding. |
| **Threat database** | A local file (today: `vulns.json`) that stands in for feeds like NVD, vendor advisories, or CISA KEV. In production you would refresh it on a schedule. |
| **CVE** | A public identifier for a specific vulnerability. It is a label and a pointer to public write-ups and scores. |
| **CVSS** | A numeric way to say “how bad is the vulnerability in theory.” We use it as **one input** to prioritization, not the whole story. |
| **CISA KEV** | A US government list of vulnerabilities that are **known to be exploited in the wild**. Being on that list usually means “fix sooner.” |
| **Exploit available / known exploited** | Signals that attackers may already have tooling or real-world usage. They raise urgency beyond “a CVE exists.” |
| **Configuration drift** | The OS or account settings that are not “missing patches” but still matter for security (example here: is the Guest account enabled?). |
| **Read-only** | The scanner should **observe** the system, not change it (no patch install, no lateral movement, no credential theft). Writing the **report file** is the main intentional output. |

### 1.3 What the “product” is right now

- **Input:** A Windows PC, plus a local threat list file you control.
- **Process:** A command you run when you want a snapshot (later: scheduled every few hours per requirements).
- **Output:** Mostly **one JSON file** that a future portal could ingest; the console is only for a short human-readable summary.

You do **not** need to understand C# to understand **those four bullets**. C# is just the implementation language.

### 1.4 What we are *not* trying to be yet

We are not yet a full Qualys or Nessus replacement: there is **no** live cloud correlation, **no** authenticated scan of other machines, **no** exploit execution, and **no** guaranteed perfect version matching. The roadmap is to grow **data quality** (feeds, KBs, semver/CPE) and **detection breadth** step by step.

---

## 2 How we are solving it (conceptual pipeline, no code)

Think of four lanes that merge into one report:

1. **Discovery lane — “What is installed?”**  
   Read Windows’ own uninstall registry views so we see user-level and machine-level programs, skip obvious noise (empty names, some system placeholders), and record **evidence** (where we saw each program).

2. **Threat lane — “What bad things do we know about?”**  
   Load a local JSON list of threat records (name + CVE-style fields + optional scores and flags). Later this becomes automated sync from NVD, CISA KEV, MSRC, etc.

3. **Matching lane — “Do any installed names hit any threat names?”**  
   Today this is **intentionally simple**: substring match on display names. It is good for a POC and demos; the next evolution is **proper version comparison** and richer identifiers (CPE-style thinking).

4. **Context lane — “What else should the report say about the machine?”**  
   Examples: last reboot time and uptime, a simple OS policy check (Guest account), and structured **metadata** (who ran the scan, how long it took, schema version).

**Risk scoring** (added on day 2) combines **severity/CVSS** with **exploit and CISA-style signals** into one **priority number** so a reader or a future dashboard can sort “what matters first” without reading ten separate fields every time.

All lanes feed one **JSON document** with clear sections: tool identity, scan metadata, full inventory, findings, configuration checks.

---

## 3 What we did on day 1 (Thursday 14 May 2026)

**Theme:** Make the output **useful and honest** — shape the report so it matches what the requirements ask for, and capture **evidence** for each claim.

In plain terms:

- **Richer inventory:** Each installed program in the report carries more than a name: publisher, install location, uninstall command, and the **exact registry path** where it was read from. That answers “how do you know this program is here?”
- **Better coverage of installs:** Scan **three** registry areas so per-user installs are not missed.
- **Cleaner inventory rules:** Skip entries that are not real “products” (for example system components and noisy Windows-update-style keys).
- **Findings as first-class objects:** Each warning row includes the kinds of fields stakeholders expect: CVE-style id, severity, remediation hint, how it was detected, evidence string, timestamps, etc.
- **Configuration drift in JSON:** The Guest account check used to be “screen only”; day 1 put it **into the same JSON report** as structured rows so the file is self-contained.
- **Stable report layout:** The JSON is organized into obvious blocks: who scanned, when, full app list, security matches, OS checks.

**What day 1 did *not* solve yet:** smart version comparison, automatic CVE feeds, Windows patch / KB correlation, dynamic confidence, or scheduling — those stayed on the backlog.

---

## 4 What we did on day 2 (Friday 15 May 2026)

**Theme:** **Prioritization and context** — help readers decide *what to fix first* and give IT-style **host metadata**, still without building a UI.

In plain terms:

- **Composite risk score:** Each finding can carry a single **0–100 style** priority score plus a **breakdown** of how much came from CVSS (or severity fallback), CISA KEV, known-exploited flags, and public-exploit flags. The goal is to match how real teams triage: not “CVSS only.”
- **Threat file can carry richer facts:** The local threat list can now express CVSS, dates, KEV/exploit/patch flags per row so the JSON demo looks like a serious scanner even before live feeds exist.
- **Last reboot in metadata:** The report can say **when the machine last booted** and **uptime at scan time** — useful for operations (“has this box been restarted since patch Tuesday?”).
- **Inventory clarity in metadata:** Short text and summary counts make it obvious that **all apps are listed under inventory** while **findings are only matches** — so nobody confuses “no finding” with “scanner saw nothing.”
- **Schema bump:** Report version moved to **0.3** so anything consuming JSON knows the shape evolved.
- **Team documentation:** A separate reference document lists every function in the codebase for onboarding (that is for developers; it is not required to understand the *product* story).

**What day 2 still did not solve:** the matcher is still **name-based**, confidence is still a placeholder, Windows hotfix enumeration is **not** wired into the main scan path yet, and threat data is still **hand-maintained** rather than auto-synced from NVD/CISA/MSRC.

---

## 5 How day 1 and day 2 fit together

| Layer | Day 1 | Day 2 |
| ----- | ----- | ----- |
| **Can we list software credibly?** | Yes — richer fields + three hives + evidence paths | Same, plus clearer inventory messaging in metadata |
| **Can we emit structured warnings?** | Yes — findings + drift in JSON | Same, plus risk score and breakdown per finding |
| **Can we explain “how bad”?** | Mostly severity text | Severity **plus** numeric CVSS input **plus** exploit/KEV boosts in one score |
| **Can we describe the machine?** | Hostname, timing, options | Adds **last boot** / uptime signals |
| **Are we “done” with requirements PDFs?** | Good foundation | Closer on risk and metadata; feeds and KB logic still ahead |

---

## 6 What to study next (still no code)

If you want to be dangerous in **meetings** about this project, understand these **non-code** topics next:

1. **CISA KEV** — what it is and why enterprises filter for it.  
2. **CVSS base vs temporal vs environmental** — we only use a simple base-style number today.  
3. **MSRC / Security Update Guide** — how Microsoft maps CVEs to KBs and products (future integration).  
4. **CPE** — why matching “name contains string” is a stepping stone, not the destination.  
5. **Windows uninstall registry vs WMI vs MSI** — why scanners combine several **evidence sources** (your PDFs ask for this over time).

---

## 7 Related documents in `reports/`

- [day-01.md](day-01.md) — day-one diary and examples.  
- [day-02.md](day-02.md) — day-two diary, gaps, and next steps.  
- [winscanner-code-reference.md](winscanner-code-reference.md) — function-by-function (for when you *do* want code detail).

If you only read one file as a non-developer stakeholder, **this overview plus day-02 section 6 (“Next updates”)** is enough to see trajectory for the next sprint.
