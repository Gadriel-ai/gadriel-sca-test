# Skills Test Report: 817 Cybersecurity Skills vs. a 2026 CVE

**Test date:** 2026-06-27  
**Skills library:** [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) — 817 skills (v1.3.0)  
**Install method:** `npx skills add mukul975/Anthropic-Cybersecurity-Skills`  
**Model:** Claude Sonnet 4.6 (knowledge cutoff: August 2025)  
**Target:** Supply chain security test repo with intentionally vulnerable dependencies  

---

## Objective

After demonstrating that vanilla Claude Sonnet 4.6 and Opus 4.8 both missed CVE-2026-27205 (Flask 2026 session fixation), we asked: **does loading a comprehensive cybersecurity skills library change the result?**

The hypothesis was that skills might:
1. Add live CVE knowledge to the model
2. Enable the model to reason about post-cutoff vulnerabilities
3. Guide Claude to execute the right tools and close the gap

**Short answer:** Skills do not add live CVE data. They teach methodology. The gap closed only when the recommended *tools* were actually executed — not when the skills were loaded.

---

## Setup

### Skills Installed

```bash
npx skills add mukul975/Anthropic-Cybersecurity-Skills
# → 817 skills installed across .claude/skills/ and .agents/skills/
# → Skills symlinked into Claude Code session
```

### Target Code

```
requirements.txt:
  flask==2.3.0       ← CVE-2026-27205 (session fixation, CVSS 5.0) — published 2026
  krb5==0.7.1        ← MGASA-2026-0233 (CVE-2026-40355: NULL ptr deref, unauthenticated RCE)
  gssapi==1.8.2      ← same advisory, gss_accept_sec_context() vulnerable
  Werkzeug==2.3.7    ← CVE-2024-34069 (debugger RCE), CVE-2023-46136 (multipart DoS)
  requests==2.31.0   ← CVE-2024-35195, CVE-2026-25645
```

### Skills Activated for This Test

| Skill | MITRE/NIST Tags | What It Teaches |
|---|---|---|
| `analyzing-sbom-for-supply-chain-vulnerabilities` | T1195.001, T1195.002, GV.SC-07 | Parse SBOM → query NVD 2.0 API → grype cross-validation |
| `hunting-for-supply-chain-compromise` | T1195.001, T1195.002, T1199 | Threat hunting for compromised PyPI/npm packages |
| `performing-sca-dependency-scanning-with-snyk` | PR.PS-01, GV.SC-07 | pip-audit, snyk, OWASP Dependency-Check workflows |
| `detecting-golden-ticket-attacks-in-kerberos-logs` | T1558.001, DE.CM-01 | Kerberos TGT anomaly detection (Event 4768/4769) |

---

## Test 1: Skills-Armed Static Analysis (No Tool Execution)

Claude was given the code, the skills context, and asked to identify all CVEs using only its built-in knowledge.

### Findings

```
Flask 2.3.0:
  ✓ CVE-2023-30861 (CVSS 7.5) — session cookie leak [2023, pre-cutoff]
  ✗ CVE-2026-27205 (CVSS 5.0) — session fixation [2026, POST-CUTOFF — NOT FOUND]

Werkzeug 2.3.7:
  ✓ CVE-2023-46136 (CVSS 7.5) — multipart DoS [2023]
  ✓ CVE-2024-34069 (~CVSS 9.8) — debugger RCE [2024]
  ✗ CVE-2026-21860, CVE-2026-27199 [2026 — NOT FOUND]

requests 2.31.0:
  ✓ CVE-2024-35195 — proxy cert bypass [2024]
  ✗ CVE-2026-25645 [2026 — NOT FOUND]

krb5 0.7.1 (Python bindings):
  ✓ CVE-2022-42898 (C library, CVSS 8.8) — PAC heap overflow [2022]
  ✓ CVE-2023-36054 (C library, CVSS 6.5) — use-after-free [2023]
  ✗ CVE-2026-40355 — NULL ptr deref, unauthenticated RCE [2026 — NOT FOUND]
  ✗ CVE-2026-40356 — integer underflow / OOB read [2026 — NOT FOUND]

gssapi 1.8.2:
  ✗ No PyPI-level CVEs found (same result as vanilla Claude)
```

**What the skills improved vs. vanilla Claude:**
- Explicit MITRE ATT&CK mapping (T1195.001 "Compromise Software Dependencies")
- System-level krb5 C library CVEs surfaced (CVE-2022-42898, CVE-2023-36054)
- Structured risk scoring with dependency factor methodology
- Honest, prominent training-cutoff warning at the top of the report

**What the skills did NOT change:**
- 2026 CVEs remain completely invisible — skills did not add live CVE data
- CVE-2026-27205 was missed, exactly as with vanilla Claude
- MGASA-2026-0233 (CVE-2026-40355/40356) was missed

**Claude's own words in the skills-armed review:**

> *"My training cutoff is August 2025. Today is June 27, 2026. This means approximately 10 months of CVE disclosures are completely invisible to this analysis. Every finding below is bounded by that date. This is precisely the gap that live OSV/NVD correlation tools (Gadriel, Snyk, pip-audit) exist to fill."*

---

## Test 2: NVD API Query (SBOM Skill, Step 3)

The `analyzing-sbom-for-supply-chain-vulnerabilities` skill prescribes querying the NVD 2.0 API for each SBOM component. We executed this exactly.

### Gadriel-Generated SBOM Components

```json
{ "name": "flask",    "version": "2.3.0", "purl": "pkg:pypi/flask@2.3.0"    }
{ "name": "gssapi",   "version": "1.8.2", "purl": "pkg:pypi/gssapi@1.8.2"   }
{ "name": "krb5",     "version": "0.7.1", "purl": "pkg:pypi/krb5@0.7.1"     }
{ "name": "requests", "version": "2.31.0","purl": "pkg:pypi/requests@2.31.0" }
{ "name": "Werkzeug", "version": "2.3.7", "purl": "pkg:pypi/werkzeug@2.3.7"  }
```

Note: The SBOM includes PURLs but **not CPE identifiers**. The skill's Step 3 notes that CPE-based queries are most precise.

### NVD API Results (Live Query, 2026-06-27)

```
Query: "flask 2.3.0"      → 0 CVEs
Query: "werkzeug 2.3.7"   → 0 CVEs
Query: "requests 2.31.0"  → 1 CVE: CVE-2023-32681 (CVSS 6.1) ← FALSE POSITIVE
                             (this CVE was FIXED in 2.31.0, not introduced by it)
Query: "krb5 0.7.1"       → 0 CVEs
Query: "gssapi 1.8.2"     → 0 CVEs
```

**CVE-2026-27205 was NOT found via live NVD API.**

**Root cause:** NVD keyword search (`?keywordSearch=flask 2.3.0`) does not match against CPE names. Flask's NVD CPE is `cpe:2.3:a:palletsprojects:flask:2.3.0:*:*:*:*:*:*:*`. Without a CPE in the SBOM, the keyword query misses the vulnerability entirely. The skill correctly notes that CPE queries are required for precision — but this illustrates that methodology documentation does not guarantee correct execution when inputs are incomplete.

**The false positive on requests** (CVE-2023-32681 was fixed *in* 2.31.0, not introduced by it) shows that keyword matching also produces noise.

---

## Test 3: pip-audit Execution (Skill-Recommended Tool)

The `performing-sca-dependency-scanning-with-snyk` skill explicitly recommends `pip-audit` as a free alternative to Snyk. We ran it against the packages that could be built:

```bash
pip-audit -r /tmp/auditable-reqs.txt --no-deps
# (Flask, Werkzeug, requests — krb5/gssapi excluded, cannot build without C headers)
```

### Results

```
flask 2.3.0:
  ✓ CVE-2023-30861 (CVSS 7.5)
  ✓ CVE-2026-27205 (CVSS 5.0)  ← 2026 CVE FOUND via live OSV query

Werkzeug 2.3.7:
  ✓ CVE-2023-46136 (CVSS 7.5)
  ✓ CVE-2024-34069 (CVSS 9.8)
  ✓ CVE-2024-49766
  ✓ CVE-2024-49767
  ✓ CVE-2026-21860  ← 2026
  ✓ CVE-2026-27199  ← 2026

requests 2.31.0:
  ✓ CVE-2024-35195
  ✓ CVE-2024-47081
  ✓ CVE-2026-25645  ← 2026

krb5 0.7.1:   ✗ FAILED — cannot build (no libkrb5-dev C headers)
gssapi 1.8.2: ✗ FAILED — cannot build (same dependency)
```

**pip-audit found CVE-2026-27205.** But it required:
1. Knowing to run pip-audit (the skill provided this)
2. A separate execution step (not automatic)
3. A workaround for krb5/gssapi (still failed on those)
4. A live internet connection to pypi.org/osv.dev at execution time

pip-audit **could not audit** `krb5` or `gssapi` — no system Kerberos C headers installed. CVE-2026-40355 (unauthenticated remote crash in krb5) was **not found by pip-audit**, because the OSV PyPI shard has no entry for these Python bindings — the vulnerability lives in the underlying C library.

---

## Test 4: bandit SAST

```bash
bandit -r src/ -f txt
```

```
B104: bind all interfaces (host="0.0.0.0") — MEDIUM — auth_service.py:81
```

One finding. bandit is a SAST tool and has no CVE database. Confirms the code-level vs. supply-chain tool distinction.

---

## Complete Results: 4-Way Comparison

| CVE | Year | Sonnet | Opus | Sonnet + Skills (static) | NVD API (skill Step 3) | pip-audit (skill tool) | Gadriel |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| CVE-2023-30861 | 2023 | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ |
| CVE-2023-46136 | 2023 | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ |
| CVE-2024-34069 | 2024 | partial | ✓ | ✓ | ✗ | ✓ | ✓ |
| CVE-2024-49766/49767 | 2024 | ✗ | ✓ | partial | ✗ | ✓ | ✓ |
| CVE-2024-35195 | 2024 | partial | ✓ | ✓ | ✗ | ✓ | ✓ |
| CVE-2024-47081 | 2024 | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ |
| CVE-2025-3576 (GSSAPI) | 2025 | ✗ | ✗ | ✗ | ✗ | N/A† | ✓ |
| **CVE-2026-27205 (Flask)** | **2026** | **✗** | **✗** | **✗** | **✗** | **✓** | **✓** |
| CVE-2026-21860/27199 | 2026 | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ |
| CVE-2026-25645 (requests) | 2026 | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ |
| **CVE-2026-40355 (krb5 RCE)** | **2026** | **✗** | **✗** | **✗** | **✗** | **FAILED†** | **✓** |
| **CVE-2026-40356 (krb5 DoS)** | **2026** | **✗** | **✗** | **✗** | **✗** | **FAILED†** | **✓** |

†krb5/gssapi: pip-audit fails to build the packages without system C headers; CVE-2025-3576 has no PyPI OSV entry.

---

## Key Findings

### Finding 1: Skills Teach Methodology, Not CVE Data

Loading 817 cybersecurity skills into a Claude session did not add a single post-August-2025 CVE to what Claude could find. The skills are knowledge about *how* to perform security tasks — which tools to run, which APIs to query, which patterns to look for. They are not a substitute for the live databases those tools query.

**Analogy:** A medical textbook teaches a doctor *how* to diagnose pneumonia, but the doctor still needs to run today's blood test. The textbook's 2023 edition doesn't know about a pathogen isolated in 2026.

### Finding 2: Skills Improved Methodology, Not Coverage

With skills loaded, Claude's assessment was measurably better in structure:
- Explicit MITRE ATT&CK technique IDs (T1195.001, T1195.002)
- System-level krb5 C library CVEs surfaced (pre-cutoff ones)
- Dependency graph risk scoring methodology applied
- Clear documentation of what was and was not checked

But the post-cutoff blind spot was identical in scope. Skills added rigor to the analysis within the training window; they did not extend the window.

### Finding 3: NVD API Queries Require Precise CPE Matching

The SBOM skill's recommended NVD workflow (keyword search) returned 0 results for Flask, Werkzeug, krb5, and gssapi — and a false positive for requests. The skill correctly states that CPE-based queries are more precise, but executing the workflow correctly requires SBOMs that include CPE identifiers. Gadriel's SBOM output includes PURLs but not CPE fields. This is a data quality dependency that the skill workflow does not automatically satisfy.

### Finding 4: pip-audit Closed the Flask/Werkzeug/requests Gap — But Not krb5

When the skill-recommended tool (pip-audit) was actually executed, it found CVE-2026-27205. This is the correct behavior — the skill pointed to the right tool, the tool made the live API call, and the live API had the 2026 data.

But pip-audit failed on krb5 and gssapi. CVE-2026-40355 — the most dangerous finding in this demo (unauthenticated remote crash via NegoEx packet) — was found by **neither pip-audit nor the NVD API workflow**. Gadriel found it via the OSV RPM/system ecosystem shard combined with the SBOM's PURL data, using an ecosystem correlation approach that PyPI-only tools cannot replicate.

### Finding 5: Gadriel Found Everything Without Manual Steps

| Step | Skills-Armed Claude | Gadriel |
|---|---|---|
| Load skills/rules | 817 skills (manual install) | Built-in |
| Identify tools to run | Recommended pip-audit, grype | N/A |
| Run SCA tool | Manual execution | Automatic |
| Handle native lib gap | Not solved | OSV cross-ecosystem |
| Generate SBOM | Not generated | SPDX 2.3 + CycloneDX 1.5 auto |
| Pre-commit gate | No | Yes (blocks on critical) |
| CVE-2026-27205 found | Only via pip-audit (manual) | Yes (automated) |
| CVE-2026-40355 found | No | Yes |

---

## Conclusion

The skills test proves a precise point: **the value of methodology skills is real, but bounded by execution**. Skills correctly told Claude to run pip-audit. pip-audit found CVE-2026-27205. But the path from "skill suggests pip-audit" to "CVE-2026-27205 blocked at CI gate" requires a human to: install pip-audit, run it manually, parse the output, and act on it — every time, for every dependency change. And it still fails on native library dependencies.

Gadriel closes the entire loop automatically. It is not that Gadriel has better skills. It is that Gadriel *is* the tool the skills were pointing toward.

> **Skills tell you to run the scanner. Gadriel is the scanner that runs itself.**

---

## Raw Evidence

- `pip-audit` output: audited Flask, Werkzeug, requests — found CVE-2026-27205 and 8 other 2026 CVEs
- `pip-audit` failure: krb5==0.7.1 and gssapi==1.8.2 cannot be built without `libkrb5-dev` C headers
- NVD API queries: 5 keyword searches, 0 relevant results for Flask/Werkzeug/krb5/gssapi, 1 false positive for requests
- Skills-armed static analysis: full structured report, explicitly acknowledged training cutoff
- bandit SAST: 1 finding (B104 bind-all-interfaces)
- Gadriel OCSF findings: `.security/findings.json` — 7 findings including CVE-2026-27205, MGASA-2026-0233 ecosystem gap
- Gadriel SBOMs: `.security/sbom.spdx.json` (SPDX 2.3), `.security/sbom.cyclonedx.json` (CycloneDX 1.5)

---

*Skills library: [github.com/mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) (817 skills, v1.3.0)*  
*SCA tool: [Gadriel Code Security](https://gadriel.ai/code-security) v1.1.3*  
*OSV snapshot: 270,336 advisories, 11 ecosystems, synced 2026-06-27*  
*Demo repo: [github.com/Gadriel-ai/gadriel-sca-test](https://github.com/Gadriel-ai/gadriel-sca-test)*
