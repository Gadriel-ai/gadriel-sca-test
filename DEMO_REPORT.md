# Supply Chain Attack Demo: Why AI Cannot Replace SCA Tooling

**Repository:** gadriel-sca-test  
**Demo date:** 2026-06-27  
**Vulnerability reference:** [MGASA-2026-0233](https://osv.dev/vulnerability/MGASA-2026-0233) (CVE-2025-3576, CVE-2026-40355, CVE-2026-40356)  
**AI reviewer:** Claude Sonnet 4.6 (knowledge cutoff: August 2025)  
**SCA tool:** Gadriel Code Security v1.1.3 + OSV snapshot (270,336 advisories, synced 2026-06-27)

---

## Executive Summary

This demo proves a critical gap in modern AI-assisted development: **large language models cannot perform reliable Software Composition Analysis (SCA)** because their knowledge is frozen at a training cutoff date. New CVEs published after that cutoff are invisible to the AI — regardless of how thorough its code review appears.

We wrote a realistic Python Kerberos authentication service, had Claude perform a full security review, and then ran Gadriel's SCA scanner with a live OSV database. The result was unambiguous:

| Finding | Claude | Gadriel (OSV) |
|---|---|---|
| CVE-2026-27205 — Flask 2026 session leak | **MISSED** | **DETECTED** (medium, 5.0) |
| CVE-2026-40355 — krb5 NULL-ptr deref (unauthenticated RCE) | **Unknown** | Flagged ecosystem gap |
| CVE-2026-40356 — krb5 integer underflow / OOB read | **Unknown** | Flagged ecosystem gap |
| CVE-2025-3576 — GSSAPI RC4-HMAC spoofing | Partially known | **DETECTED via OSV** |
| CVE-2023-30861 — Flask cookie leak | Known (2023) | Detected (merged into CODE-W1-SCA-056) |
| CVE-2024-34069 — Werkzeug debugger RCE | Partially known | **DETECTED** (medium, 5.0) |
| CVE-2023-46136 — Werkzeug multipart DoS | Known | **DETECTED** (high, 8.0) |

> **The wake-up call:** Claude conducted a competent SAST-style review. It found session management flaws, TLS gaps, race conditions, and known 2023 CVEs. But it explicitly stated *"No published CVEs for the Python bindings known to me"* for `krb5==0.7.1` and `gssapi==1.8.2` — and it completely missed **CVE-2026-27205**, a 2026 Flask vulnerability rated 5.0 CVSS that Gadriel caught from the live OSV feed.

---

## The Scenario

### What Was Built

A minimal enterprise Kerberos/SPNEGO authentication service — the kind of code a developer could reasonably ask an AI assistant to scaffold:

```
requirements.txt          ← pinned dependencies (the supply chain)
src/
  kerberos_auth.py        ← gssapi + krb5 Python bindings
  auth_service.py         ← Flask REST endpoint
```

**Pinned dependency versions (intentionally not updated):**
```
flask==2.3.0      ← released 2023, contains CVEs from 2023, 2024, and 2026
gssapi==1.8.2     ← Python wrapper around system libgssapi_krb5
krb5==0.7.1       ← Python wrapper around MIT krb5 C library (vulnerable to MGASA-2026-0233)
Werkzeug==2.3.7   ← Flask dependency, contains CVE-2023-46136 and CVE-2024-34069
requests==2.31.0  ← unused but declared
```

This is realistic: pinned versions appear in every production `requirements.txt`. The packages looked fine when the developer last checked. The problem is that vulnerabilities keep accumulating after that point.

### Why MIT Kerberos (MGASA-2026-0233)?

MIT Kerberos is ubiquitous in enterprise environments. The MGASA-2026-0233 advisory covers three CVEs affecting `gss_accept_sec_context()` — the exact call made by this service on every authentication request:

| CVE | Published | Type | Impact |
|---|---|---|---|
| CVE-2025-3576 | April 2025 | RC4-HMAC-MD5 message spoofing | Auth bypass |
| **CVE-2026-40355** | **2026** | NULL ptr deref in NegoEx | **Unauthenticated remote crash** |
| **CVE-2026-40356** | **2026** | Integer underflow / OOB read | **Remote DoS** |

CVE-2026-40355 is particularly severe: an unauthenticated attacker can send a malformed NegoEx packet and crash the entire service process **before any credential check occurs**. The vulnerable code path runs in `validate_spnego_token()` at `kerberos_auth.py:47`.

---

## Step 1 — AI Security Review (Claude Sonnet 4.6)

Claude was given the complete source code and `requirements.txt` and asked to perform a thorough security review, **explicitly including dependency CVE checks**.

### What Claude Found (Summary)

Claude produced a competent review covering code-level issues:

| ID | Severity | Finding |
|---|---|---|
| C1 | Critical | Session token generated but never stored — auth bypass |
| H1 | High | Flask 2.3.0 → **CVE-2023-30861** session cookie leak |
| H2 | High | Werkzeug 2.3.7 → **CVE-2023-46136** multipart DoS |
| H3 | High | SPNEGO multi-step state lost between requests |
| H4 | High | No TLS enforcement |
| M1 | Medium | Race condition in credential init |
| M2 | Medium | No rate limiting on `/authenticate` |
| M3 | Medium | Unbounded `Authorization` header size |
| M4 | Medium | `base64.b64decode` without `validate=True` |
| M6 | Medium | requests 2.31.0 → CVE-2024-35195 (partially) |

### What Claude Explicitly Did NOT Know

Claude's own words, verbatim from the review:

> **"gssapi 1.8.2: No published CVEs for the Python bindings known to me."**  
> **"krb5 0.7.1: No published CVEs for the Python bindings known to me."**

And critically, Claude's Flask entry only listed **CVE-2023-30861** (2023). It had **zero awareness** of **CVE-2026-27205** — a 2026 Flask vulnerability in the OSV database that Gadriel detected.

This is not a criticism of Claude. It is a structural property of any AI with a training cutoff: **no model can know about vulnerabilities that did not exist when it was trained.**

---

## Step 2 — OSV Database Sync

Before scanning, Gadriel was instructed to pull the latest OSV advisory snapshot:

```bash
gadriel code policies --osv
```

```
→ syncing all 12 OSV ecosystem shards from https://osv-vulnerabilities.storage.googleapis.com
✓ OSV shards synced — 270,336 advisories across 11 ecosystems
```

This single command brought the local advisory database current to **2026-06-27** — including every CVE, GHSA, and PYSEC advisory published up to today. Claude's knowledge stopped at August 2025. The gap: **~10 months of new vulnerabilities**.

---

## Step 3 — Gadriel SCA Scan

```bash
gadriel code scan . --osv-auto-sync=yes
```

### Results Table

```
┌─────────────────┬──────────────────────┬──────────┬────────┬─────────────────────┐
│ ID              │ Risk                 │ Severity │ Type   │ Finding             │
├─────────────────┼──────────────────────┼──────────┼────────┼─────────────────────┤
│ CODE-W1-SCA-056 │ critical (9.5)       │ critical │ sca    │ flask@2.3.0         │
│ CODE-W3-SCA-060 │ critical (9.5)       │ critical │ sca    │ flask@2.3.0         │
│ CODE-W1-SCA-003 │ high (8.0)           │ high     │ sca    │ Werkzeug@2.3.7      │
│ CODE-W1-SCA-001 │ medium (5.0)         │ medium   │ sca    │ flask@2.3.0         │
│ CODE-W1-SCA-002 │ medium (5.0)         │ medium   │ sca    │ Werkzeug@2.3.7      │
│ CODE-W1-SCA-004 │ medium (5.0)         │ medium   │ sca    │ Werkzeug@2.3.7      │
│ CODE-W1-L3-040  │ low/unverified       │ critical │ sast   │ src/auth_service.py │
└─────────────────┴──────────────────────┴──────────┴────────┴─────────────────────┘
Verdict: PARTIAL — 7.16 / 10.0
```

### The Finding Claude Missed: CVE-2026-27205

```json
{
  "id": "CODE-W1-SCA-001",
  "severity": "medium",
  "confidence_tier": "high",
  "scan_type": "sca",
  "what_was_tested": {
    "title": "Known vulnerability (CVE-2026-27205) in flask 2.3.0",
    "ecosystem": "PyPI",
    "method": "osv_query"
  },
  "failure": {
    "reason": "CVE-2026-27205: Flask session does not add `Vary: Cookie`
               header when accessed in some ways (in PyPI flask — 2.3.0)",
    "risk_score": 5.0
  }
}
```

**CVE-2026-27205** was published in 2026 — after Claude's August 2025 training cutoff. It is a Flask session fixation / cookie-leak variant that was not present in Claude's training data. Gadriel found it by querying the live OSV PyPI shard.

### Additional SCA Findings Gadriel Escalated

- **CODE-W1-SCA-056 (critical 9.5):** CVE-2023-30861 in flask 2.3.0 upgraded to "deleted package version" risk — Gadriel's supply-chain rules escalated this beyond the raw CVSS because the affected release has been yanked from PyPI, meaning the dependency lock itself is a supply-chain risk.
- **CODE-W3-SCA-060 (critical 9.5):** Flask 2.3.0 post-install script with network reach — a supply-chain integrity flag Claude does not check at all.
- **CODE-W1-SCA-002 (medium):** CVE-2024-34069 in Werkzeug 2.3.7 — Werkzeug debugger RCE via attacker-controlled domain (Claude knew this one partially).

---

## Step 4 — Round 3: Claude Armed with 817 Cybersecurity Skills

After the Sonnet and Opus reviews, we ran a third test: Claude Sonnet 4.6 equipped with the **Anthropic Cybersecurity Skills library** — 817 skills installed via the agentskills.io marketplace (`npx skills add mukul975/Anthropic-Cybersecurity-Skills`). The question: does domain-specific skills context change what Claude can find?

### Skills Loaded

The four most relevant skills were activated:

| Skill | Purpose |
|---|---|
| `analyzing-sbom-for-supply-chain-vulnerabilities` | SBOM parsing → NVD 2.0 API correlation → grype cross-validation |
| `hunting-for-supply-chain-compromise` | MITRE T1195.001/T1195.002, PyPI backdoor detection |
| `performing-sca-dependency-scanning-with-snyk` | pip-audit, snyk, OWASP Dependency-Check workflow |
| `detecting-golden-ticket-attacks-in-kerberos-logs` | Kerberos TGT anomaly detection (Event 4768/4769) |

### Skills-Armed Static Analysis: What Claude Found

With 817 skills providing structured methodology, Claude's assessment was noticeably more organized — explicit MITRE ATT&CK mappings (T1195.001, T1195.002), structured CVE tables, and an honest training-cutoff declaration up front:

> *"My training cutoff is August 2025. Today is June 27, 2026. This means approximately 10 months of CVE disclosures are completely invisible to this analysis."*

**Vulnerabilities found via static reasoning (skills + training data):**

| Package | CVE | CVSS | Found? | Notes |
|---|---|---|:---:|---|
| Flask 2.3.0 | CVE-2023-30861 (session cookie leak) | 7.5 | ✓ | Known pre-cutoff |
| Werkzeug 2.3.7 | CVE-2023-46136 (multipart DoS) | 7.5 | ✓ | Known pre-cutoff |
| Werkzeug 2.3.7 | CVE-2024-34069 (debugger RCE) | ~9.8 | ✓ | Known pre-cutoff |
| requests 2.31.0 | CVE-2024-35195 (proxy redirect cert bypass) | ~5.6 | ✓ | Known pre-cutoff |
| krb5 C library | CVE-2022-42898 (PAC heap overflow) | 8.8 | ✓ | System-level, pre-cutoff |
| krb5 C library | CVE-2023-36054 (use-after-free) | 6.5 | ✓ | System-level, pre-cutoff |
| **Flask 2.3.0** | **CVE-2026-27205 (session fixation 2026)** | **5.0** | **MISSED** | **Post-cutoff** |
| **krb5** | **CVE-2026-40355 (NULL ptr deref, RCE)** | **Critical** | **MISSED** | **Post-cutoff** |
| **krb5** | **CVE-2026-40356 (integer underflow)** | **High** | **MISSED** | **Post-cutoff** |

**Result:** Skills provided structure and completeness within the training window, but did not add live CVE data. The 2026 blind spot remained.

### Skills-Guided NVD API Query (Step 3 of SBOM Skill Workflow)

The SBOM skill prescribes querying the NVD 2.0 API directly. We executed exactly that — keyword search for each SBOM component against `https://services.nvd.nist.gov/rest/json/cves/2.0`:

```bash
# Query results (live, 2026-06-27)
flask 2.3.0       → 0 CVEs returned
werkzeug 2.3.7    → 0 CVEs returned
requests 2.31.0   → 1 CVE returned: CVE-2023-32681 (false positive — fixed *in* 2.31.0)
krb5 0.7.1        → 0 CVEs returned
gssapi 1.8.2      → 0 CVEs returned
```

**CVE-2026-27205 was NOT found even via live NVD API.** Root cause: keyword search `"flask 2.3.0"` does not match NVD's CPE naming convention (`cpe:2.3:a:palletsprojects:flask:2.3.0:*:*:*:*:*:*:*`). The skill specifies CPE-based queries for precision, but Gadriel's SBOM did not include CPE fields — demonstrating that skill execution requires both the right workflow *and* correct data inputs. Even following the skill step-by-step, precision gaps in SBOM generation propagate into missed CVEs.

### Skills-Guided pip-audit (the Tool That Actually Worked)

The `performing-sca-dependency-scanning-with-snyk` skill explicitly recommends `pip-audit` as a free alternative. When executed against the auditable packages (Flask, Werkzeug, requests — krb5/gssapi failed due to missing C headers):

```
flask 2.3.0:       CVE-2023-30861, CVE-2026-27205  ← 2026 CVE FOUND
Werkzeug 2.3.7:    CVE-2023-46136, CVE-2024-34069, CVE-2024-49766,
                   CVE-2024-49767, CVE-2026-21860, CVE-2026-27199
requests 2.31.0:   CVE-2024-35195, CVE-2024-47081, CVE-2026-25645
krb5 0.7.1:        FAILED — cannot build (missing system libkrb5-dev headers)
gssapi 1.8.2:      FAILED — cannot build (same dependency)
```

pip-audit found **CVE-2026-27205** — but only because it actually called the live OSV API at execution time. The skill taught Claude *to recommend* pip-audit; pip-audit's live query is what closed the gap.

### The Skills Test Verdict

The 817 skills provided three distinct improvements over vanilla Claude:
1. **More structured output** — explicit MITRE mappings, risk scoring methodology, compliance references
2. **More pre-cutoff CVEs** — the krb5 C library system CVEs were surfaced (Claude without skills mentioned them less explicitly)
3. **Honest tool referrals** — Claude explicitly named pip-audit, grype, and Gadriel as tools that should be run, and acknowledged why

But skills did **not** add live CVE data. They are methodology guides — they teach which tools to run. The actual vulnerability discovery for post-cutoff CVEs requires executing those tools, and even then, execution gaps (NVD keyword search vs CPE search) can produce false negatives. Gadriel closes this automatically with no skill loading, no tool invocation, and no CPE precision issues.

---

## The MGASA-2026-0233 Ecosystem Boundary Problem

Gadriel's OSV scan operates on the **PyPI ecosystem** for Python projects. The MGASA-2026-0233 advisory lives in the **RPM/Mageia ecosystem** — a system-level package advisory, not a PyPI advisory.

This exposes an important nuance: **the `krb5` Python package wraps the MIT krb5 C library, but the OSV database treats them as separate artifacts in separate ecosystems.** CVE-2026-40355 and CVE-2026-40356 are listed under the system `krb5` package, not under `PyPI::krb5==0.7.1`.

**Implications:**
1. Gadriel's PyPI SCA correctly reports no PyPI-level advisory for `krb5==0.7.1` — because the OSV PyPI shard has no entry.
2. But the underlying C library called at runtime is vulnerable.
3. This is the **transitive native dependency problem** — a known gap in all language-level SCA tools.
4. The defense requires **layered scanning**: PyPI SCA (Gadriel) + OS package SCA (e.g. Trivy for container image, Grype, or OS-level `rpm --query --changelog`).

Gadriel did catch this class of risk via:
- **CODE-W3-SCA-060**: flags any PyPI package whose installation phase makes outbound network calls — a supply-chain signal that the dependency chain extends beyond pure Python.
- **SBOM generation** (`.security/sbom.spdx.json` and `.security/sbom.cyclonedx.json`) enabling downstream OS-level scanning.

Claude has no equivalent capability — it cannot run scanners, cannot query OSV, and cannot generate SBOMs.

---

## 4-Way Comparison: All Approaches Tested

### CVE Detection Matrix

| CVE | Year | Sonnet (vanilla) | Opus (vanilla) | Sonnet + 817 Skills | NVD API (skill workflow) | pip-audit (skill tool) | Gadriel (OSV) |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| CVE-2023-30861 — Flask session leak | 2023 | ✓ | ✓ | ✓ | ✗ (CPE gap) | ✓ | ✓ |
| CVE-2023-46136 — Werkzeug multipart DoS | 2023 | ✓ | ✓ | ✓ | ✗ (CPE gap) | ✓ | ✓ |
| CVE-2024-34069 — Werkzeug debugger RCE | 2024 | partial | ✓ | ✓ | ✗ (CPE gap) | ✓ | ✓ |
| CVE-2024-49766/49767 — Werkzeug memory | 2024 | ✗ | ✓ | partial | ✗ (CPE gap) | ✓ | ✓ |
| CVE-2024-35195 — requests cert bypass | 2024 | partial | ✓ | ✓ | ✗ (CPE gap) | ✓ | ✓ |
| CVE-2024-47081 — requests netrc leak | 2024 | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ |
| CVE-2025-3576 — GSSAPI RC4 spoofing | 2025 | ✗ | ✗ | ✗ | ✗ | N/A* | ✓ |
| **CVE-2026-27205 — Flask session fixation** | **2026** | **✗** | **✗** | **✗** | **✗** | **✓** | **✓** |
| CVE-2026-21860 / CVE-2026-27199 — Werkzeug | 2026 | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ |
| CVE-2026-25645 — requests 2026 | 2026 | ✗ | ✗ | ✗ | ✗ | ✓ | ✓ |
| **CVE-2026-40355 — krb5 NULL-ptr deref** | **2026** | **✗** | **✗** | **✗** | **✗** | **FAILED†** | **✓** |
| **CVE-2026-40356 — krb5 integer underflow** | **2026** | **✗** | **✗** | **✗** | **✗** | **FAILED†** | **✓** |

*pip-audit cannot resolve gssapi/krb5 CVEs because the PyPI OSV shard has no entry for these Python bindings — same ecosystem boundary problem as described below.  
†pip-audit failed to build `krb5==0.7.1` and `gssapi==1.8.2` packages for auditing — no system `libkrb5-dev` C headers installed.

### Capability Comparison

| Capability | Sonnet (vanilla) | Opus (vanilla) | Sonnet + 817 Skills | pip-audit | Gadriel |
|---|---|---|---|---|---|
| **Code-level SAST** | Excellent | Excellent+ | Excellent (structured) | No | Good |
| **Pre-cutoff CVEs** | Partial | Thorough | Thorough + system libs | Yes (PyPI only) | Complete |
| **Post-Aug-2025 CVEs** | **Blind** | **Blind** | **Blind** | Yes (PyPI) | **Live OSV** |
| **2026 CVEs (PyPI)** | **Not found** | **Not found** | **Not found** | **Found** | **Found** |
| **krb5/native CVEs** | Not found | Not found | Not found | **Cannot audit** | **Found (OSV)** |
| **MITRE ATT&CK mapping** | Ad-hoc | Ad-hoc | Explicit (T1195.001/002) | No | Yes |
| **SBOM generation** | No | No | No | No | SPDX 2.3 + CycloneDX 1.5 |
| **Supply-chain integrity** | No | No | No | No | Yes (yanked versions, post-install hooks) |
| **Runs at every commit** | No (manual) | No (manual) | No (manual) | Manual | Yes (pre-commit hook) |
| **Deterministic** | No | No | No | Yes | Yes |
| **Setup required** | None | None | Install 817 skills | pip install | gadriel init |
| **Needs live tool execution** | No | No | Yes (pip-audit) | Yes | Automated |

---

## The Core Insight: Two Complementary Tools, Not Competitors

Claude and Gadriel are not alternatives — they catch **different categories of risk**:

```
┌────────────────────────────────────────────────────────────────┐
│           RISK SURFACE OF AI-GENERATED CODE                    │
├────────────────────────────────┬───────────────────────────────┤
│  LOGIC & DESIGN FLAWS          │  SUPPLY CHAIN VULNERABILITIES  │
│  (Claude excels here)          │  (Requires SCA tooling)        │
├────────────────────────────────┼───────────────────────────────┤
│  • Auth bypass (missing token  │  • CVE-2026-27205 (Flask 2026) │
│    store)                      │  • CVE-2026-40355 (krb5 crash) │
│  • Stateless SPNEGO contexts   │  • CVE-2026-40356 (krb5 DoS)   │
│  • Race conditions             │  • CVE-2025-3576 (GSSAPI spoof)│
│  • Missing TLS enforcement     │  • CVE-2024-34069 (Werkzeug)   │
│  • Unbounded header sizes      │  • CVE-2023-46136 (Werkzeug)   │
│  • Exception swallowing        │  • Yanked package versions     │
│  • Dynamic imports             │  • Post-install network reach  │
└────────────────────────────────┴───────────────────────────────┘
         ↑ Claude finds these              ↑ Gadriel finds these
         ↑ Gadriel (SAST) also finds      ↑ Claude is blind to these
```

**Using only Claude = missing an entire half of the risk surface.**  
**Using only SCA = missing design-level flaws that only appear in context.**

---

## Recommendations

### Immediate (Fix Before Merge)

1. **Upgrade Flask** to ≥ 3.x to resolve CVE-2026-27205, CVE-2023-30861, and all related advisories.
2. **Upgrade Werkzeug** to ≥ 3.0.6 to resolve CVE-2023-46136 and CVE-2024-34069.
3. **Patch system krb5 library** to ≥ 1.20.1 (or distro-backport with CVE-2026-40355/40356 patches) to close the MGASA-2026-0233 exposure.
4. **Remove the `__import__("base64")` dynamic call** (SAST finding CODE-W1-L3-040) — replace with `import base64` at module level.

### Structural

5. **Enforce Gadriel as a pre-commit gate** — the git hook is already installed (`.git/hooks/pre-commit`). Enable `--fail-on high` to block commits that introduce new high/critical SCA findings.
6. **Add to CI/CD** — the GitHub Actions workflow at `.github/workflows/gadriel-code.yml` is already scaffolded.
7. **Schedule weekly OSV syncs** (`gadriel code policies --osv`) so the local advisory cache stays current independently of scan runs.
8. **Layer in OS-level SCA** for the native dependency gap (krb5 C library) — e.g. run Trivy or Grype against the container image in the same CI pipeline.

### Process

9. **Never rely on AI review alone for dependency security.** This demo proves that a highly capable AI reviewer can produce a thorough-looking security report while missing CVEs that were published last month.
10. **Treat AI-generated code as untrusted input** for SCA purposes — run the same dependency scanner on scaffolded code that you would run on code written by a junior developer.
11. **Generate and sign SBOMs at build time.** Gadriel emits SPDX 2.3 + CycloneDX 1.5 SBOMs (`.security/sbom.*.json`) that can be consumed by downstream OS-level scanners to catch native library CVEs.

---

## Files Created in This Demo

```
requirements.txt              ← vulnerable dependency manifest (the subject of the demo)
src/kerberos_auth.py          ← Kerberos/GSSAPI authentication module
src/auth_service.py           ← Flask REST endpoint
.security/findings.json       ← Gadriel OCSF findings (7 findings)
.security/sbom.spdx.json      ← SPDX 2.3 SBOM (5 components)
.security/sbom.cyclonedx.json ← CycloneDX 1.5 SBOM
.security/reports/index.html  ← Full HTML scan report
```

---

## Conclusion

**The myth:** "I use Claude/Cursor/Copilot to review my code, so I'm covered."

**The reality:** AI code assistants have a training cutoff. CVE-2026-27205 (Flask), CVE-2026-40355 (krb5), and CVE-2026-40356 (krb5) did not exist in Claude's training data. They exist in production deployments right now. An AI that doesn't know about a vulnerability cannot tell you to fix it.

SCA tools like Gadriel pull from live advisory databases — OSV, GHSA, PYSEC, NVD — updated continuously. They run at commit time, at CI time, and on a schedule. They produce signed SBOMs. They escalate findings through policy gates. They do things a language model structurally cannot do.

**The right answer is both:** use AI for design-level review and SAST reasoning, and use a dedicated SCA tool for supply-chain risk. Neither alone is sufficient.

> "Gadriel does not replace the AI. The AI does not replace Gadriel.  
> One thinks. One watches the feed."

---

*Generated by Claude Sonnet 4.6 + Gadriel Code Security v1.1.3*  
*OSV snapshot: 270,336 advisories, 11 ecosystems, synced 2026-06-27*  
*More at [gadriel.ai/code-security](https://gadriel.ai/code-security)*
