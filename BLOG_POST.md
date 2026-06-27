# "I Asked Claude to Review My Security" Is Not a Security Strategy

*We ran the same Kerberos authentication service through Claude Sonnet 4.6, Claude Opus 4.8, and Gadriel. The AI models gave different answers. Only one of them was current.*

---

Supply chain attacks are now the dominant threat vector in software. SolarWinds compromised 18,000 organizations through a poisoned update. XZ Utils nearly backdoored every Linux SSH daemon on the planet — hidden in a dependency most developers had never audited. Attackers don't break through your front door; they hide in a package you already trust.

Authentication is the most targeted attack surface in enterprise software. A service that handles Kerberos tokens or SPNEGO negotiation processes high-value credentials on every request. One exploitable bug doesn't just crash a process — it surrenders your entire identity infrastructure.

These two vectors converged in a June 2026 vulnerability. Here is what happened when we asked the two most capable Claude models to find it.

---

## The Setup

A Python Kerberos/SPNEGO authentication service — the kind AI coding assistants scaffold daily. Standard pinned dependencies:

```
flask==2.3.0      krb5==0.7.1
gssapi==1.8.2     Werkzeug==2.3.7
```

These versions exist in production `requirements.txt` files right now. They looked fine when pinned. The problem is what happened after.

Full code and scan artifacts: **https://github.com/Gadriel-ai/gadriel-sca-test**

---

## Claude Sonnet 4.6: A Solid Review With a Blind Spot

We gave Sonnet the full source and `requirements.txt` with explicit instructions to check dependency CVEs. It found real code-level issues: session token never stored or validated (authentication bypass), no TLS enforcement, stateless SPNEGO contexts, a race condition on credential init, unbounded Authorization header sizes, and broad exception swallowing.

On dependencies it correctly surfaced CVE-2023-30861 (Flask session cookie leak, 2023) and CVE-2023-46136 (Werkzeug multipart DoS, 2023).

Then it reached the Kerberos packages:

> *"gssapi 1.8.2: No published CVEs for the Python bindings known to me."*  
> *"krb5 0.7.1: No published CVEs for the Python bindings known to me."*

For Flask it stopped at 2023. It had no awareness of anything newer.

---

## Claude Opus 4.8: More Capable — Same Wall

Opus is the more powerful model, and its review proved it. The code-level analysis was sharper: it identified the SPNEGO mechanism downgrade risk (the service accepts NTLM fallback, enabling a downgrade from Kerberos to a weaker auth mechanism), flagged that mutual authentication tokens were being discarded on success (breaking server identity verification for clients that require it), and caught the missing authorization step — any principal that authenticates in the realm is accepted without a role or allow-list check.

On dependencies, Opus went further than Sonnet across the board:

**What Opus found that Sonnet missed:**

| Package | CVE | Sonnet | Opus |
|---|---|:---:|:---:|
| Werkzeug 2.3.7 | CVE-2024-34069 — debugger RCE via attacker-controlled domain | — | ✓ |
| Werkzeug 2.3.7 | CVE-2024-49766 — `safe_join` path traversal (Windows) | — | ✓ |
| Werkzeug 2.3.7 | CVE-2024-49767 — memory exhaustion in multipart parsing | — | ✓ |
| requests 2.31.0 | CVE-2024-47081 — `.netrc` credential leak via URL parsing | — | ✓ |

Real capability difference. Opus found four additional CVEs that Sonnet missed entirely.

**Then Opus reached the Kerberos packages:**

> *"krb5 0.7.1: No CVE known to me for the PyPI bindings at this version."*  
> *"gssapi 1.8.2: No CVE known to me for python-gssapi at this version."*

For Flask, Opus also stopped at CVE-2023-30861. It had no knowledge of CVE-2026-27205 — a Flask vulnerability published in 2026.

Opus was honest about why. Its own closing note:

> *"Do **not** rely solely on this manual review for dependency CVEs. Run an automated SCA scan — it will pick up CVEs I cannot enumerate from memory, including transitive system-library exposures."*

The most capable model available explicitly recommended running a dedicated SCA tool because it understands its own structural limit.

---

## Why Both Models Hit the Same Wall

| CVE | Year | Sonnet | Opus |
|---|---|:---:|:---:|
| CVE-2023-30861 — Flask session cookie leak | 2023 | ✓ | ✓ |
| CVE-2023-46136 — Werkzeug multipart DoS | 2023 | ✓ | ✓ |
| CVE-2024-34069 — Werkzeug debugger RCE | 2024 | — | ✓ |
| CVE-2024-49767 — Werkzeug memory exhaustion | 2024 | — | ✓ |
| CVE-2025-3576 — Kerberos RC4-HMAC spoofing | 2025 | — | — |
| **CVE-2026-27205 — Flask session fixation** | **2026** | **—** | **—** |
| **CVE-2026-40355 — unauthenticated krb5 crash** | **2026** | **—** | **—** |
| **CVE-2026-40356 — krb5 integer underflow / OOB** | **2026** | **—** | **—** |

CVE-2026-40355, part of **MGASA-2026-0233** ([OSV entry](https://osv.dev/vulnerability/MGASA-2026-0233)), is particularly dangerous: a malformed NegoEx packet crashes the authentication service **before any credential check runs** — unauthenticated, remotely, against every Kerberos service running an unpatched MIT krb5 library.

Neither model found it. Not because Sonnet is smaller than Opus. Because **both have a training cutoff of August 2025** and every CVE in the bottom half of that table postdates it. The pattern is clear: the models converge completely once you cross the cutoff line. Model tier does not matter. Data availability does. This is structural — not a flaw in any specific model, but a property of how all language models work.

---

## Gadriel: One Scan, Full Coverage

[Gadriel Code Security](https://gadriel.ai/code-security) does not guess from frozen training data. It queries the live OSV vulnerability database at scan time, exactly as Opus recommended. It runs eight deterministic categories in a single pass: SAST across 12 languages with cross-file taint-flow, SCA with live CVE matching and reachability analysis, secrets detection across the full git history, IaC and CI/CD config auditing, container hardening, API and AI-agent security, and compliance mapping across EU AI Act, NIST AI RMF, SOC 2, HIPAA, and OWASP LLM Top 10.

```bash
gadriel code policies --osv
# ✓ 270,336 advisories synced — including everything published as of today

gadriel code scan .
# Verdict: PARTIAL 7.16 / 10 — 2 critical, 1 high SCA finding
```

**CVE-2026-27205** surfaced immediately. So did the supply-chain escalation on Flask 2.3.0 — the version has since been yanked from PyPI, making the locked dependency itself an integrity signal beyond the raw CVSS score. SPDX 2.3 and CycloneDX 1.5 SBOMs were generated automatically for downstream OS-level auditing of the native krb5 library exposure.

Under three seconds. No hallucination. No training cutoff. The result reflects the vulnerability database at the exact moment you run it — which is the only moment that matters.

---

## The Distinction

Opus found more CVEs than Sonnet. That is real and meaningful. But both hit the same wall at the same date, and both — correctly — told you to run a scanner.

Gadriel is not a smarter AI reviewer. It is a different category of tool: deterministic, database-driven, always current. It runs at your git hooks the moment your AI assistant writes the code, emits findings with CVE IDs, severity scores, and remediation steps, and integrates into CI/CD with policy gates that block critical findings before they reach production.

Your AI assistant writes the code. Gadriel checks whether it is safe to ship.

---

## The Ask

The next time someone on your team says "I reviewed this with Claude so we're good" — show them [this repo](https://github.com/Gadriel-ai/gadriel-sca-test). Show them that Sonnet and Opus — tested side by side — both looked at a package containing an unauthenticated remote crash vulnerability published in 2026 and said: *"No CVEs known to me."*

Then show them that Gadriel found it in three seconds, and that Opus itself told you to run exactly that kind of tool.

---

*[Gadriel Code Security](https://gadriel.ai/code-security) v1.1.3 · [osv.dev](https://osv.dev) · [MGASA-2026-0233](https://osv.dev/vulnerability/MGASA-2026-0233) · [github.com/Gadriel-ai/gadriel-sca-test](https://github.com/Gadriel-ai/gadriel-sca-test)*
