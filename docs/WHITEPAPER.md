# The Gates We Closed

## Why Two-Factor Authentication Keeps Failing, How It Is Broken in Practice, and What a Library-Level Defense Actually Looks Like

**A Sentinel TOTP White Paper**
Dynamic Data Solutions LV (DDSLV)
December 2026 · Version 1.0

*Prepared under the direction of Mark Nations, CTO, Dynamic Data Solutions LV. Security review and verification: Shyne Mercer, Director of Software Engineering, Quality Assurance & Verification, DDSLV.*

---

## Abstract

Two-factor authentication is the most widely deployed account-security control in the world, and it keeps losing. Not because the underlying cryptography is weak — HOTP (RFC 4226) and TOTP (RFC 6238) have survived two decades of cryptanalysis — but because the *system around the code* is full of open gates: provisioning secrets leaked to third-party QR services, codes that can be replayed, enrollment flows that activate before they verify, recovery codes stored as plaintext, secrets sitting unencrypted in production databases, challenge endpoints with no lockout, and setup experiences so hostile that users and help desks route around them. Attackers do not break TOTP. They walk around it.

This paper catalogs the bypass techniques in active use, maps each one to the specific gate it exploits, and describes — with an auditable evidence trail — how Sentinel TOTP, an open-source, zero-dependency Python 2FA library, closes those gates at the layer a library can actually control, and states plainly the gates it cannot.

---

## 1. The Why: MFA Is On, and Accounts Still Fall

The industry's breach post-mortems have developed a depressing refrain: *the account had MFA enabled.* Consider the pattern, drawn from publicly reported incidents:

- **Uber (2022).** An attacker with a contractor's credentials spammed push approvals until one was accepted — MFA fatigue — then moved inside.
- **Twilio (2022).** Employees were phished by SMS into entering credentials and one-time codes on a lookalike page, in real time. The codes were genuine. So was the compromise.
- **MGM Resorts (2023).** Right here in Las Vegas, attackers researched an employee on LinkedIn, called the help desk, and talked their way into a reset. No code was ever "broken." The process around the code was the vulnerability, and the cost ran to roughly nine figures.
- **Snowflake customer accounts (2024).** Credential-stuffing against accounts that lacked MFA entirely or enforced it weakly, leading to large-scale data theft.
- **Change Healthcare (2024).** Attackers entered through a remote-access portal that, by the company's own congressional testimony, did not have MFA on it.

The lesson is not that 2FA is useless — it stops the overwhelming majority of credential attacks. The lesson is that **"MFA enabled" is a checkbox, and a checkbox is not a security posture.** Every deployment is a chain of small decisions — how the secret is delivered, how enrollment is confirmed, how codes are checked, how recovery works, where secrets sleep at night — and attackers audit those decisions more carefully than most builders do.

Sentinel TOTP exists because we kept finding those small decisions made badly, including in tutorials and libraries that developers copy into production. This paper is about making them correctly, on purpose, with evidence.

---

## 2. The How: A Field Guide to Breaking 2FA

The techniques below are the ones in active circulation. Each is stated the way an attacker would describe it.

### 2.1 Phishing and adversary-in-the-middle (AiTM) relay
Modern phishing kits (Evilginx-class) proxy the real login page. The victim enters a genuine TOTP code; the proxy relays it within its 30-second window and harvests the resulting session cookie. The code was valid. The *session* is what got stolen.

### 2.2 MFA fatigue and social engineering
Where push is used, spam the approval until the user taps yes to make it stop. Where a help desk can reset MFA, become someone worth resetting: a phone call, a LinkedIn profile, and confidence. The reset path is the softest target in most organizations.

### 2.3 SIM swap and SMS interception
SMS codes ride a channel the phone company controls. A ported number, an SS7-level intercept, or a carrier insider turns "something you have" into "something an attacker rented."

### 2.4 Provisioning leakage — the QR code nobody thinks about
Enrollment is the moment of maximum exposure: the raw TOTP secret exists, once, in a provisioning URI. A remarkable number of implementations generate the QR image by sending that URI to a third-party web QR service or a CDN-hosted library. At that moment the crown jewel — the permanent secret, not a 30-second code — has been transmitted to, and often logged by, a stranger's server. Whoever holds the secret generates valid codes forever, silently.

### 2.5 Replay
A code intercepted, logged, or shoulder-surfed inside its validity window is just a password with a short life — unless the verifier remembers it was already used. Many implementations check "is this code valid for this window?" and never ask "has this code already been accepted?" Worse, in multi-process deployments, two servers can accept the same code simultaneously if the check-and-record step is not atomic.

### 2.6 Online brute force and window abuse
Six digits is a million possibilities. With a generous drift window (±2 steps = five live codes), no rate limiting, and no lockout, an online guessing attack is a math problem an attacker can afford. Timing side channels and user-enumeration oracles (different behavior for "no such user" vs. "wrong code") make it cheaper.

### 2.7 Recovery-code attacks
Recovery codes are the deliberate back door, and they are routinely the weakest part of the system: stored in plaintext or fast hashes, accepted more than once, generated with low entropy, or displayed again on demand. An attacker who cannot touch the authenticator goes for the door the designers installed.

### 2.8 Secret theft at rest
TOTP secrets are symmetric — the server stores the same secret the phone holds. A database read (SQL injection, a leaked backup, an over-permitted service account) is therefore a total, silent, permanent compromise of every enrolled account, unless secrets are encrypted at rest with keys held elsewhere. Plaintext TOTP columns are a breach waiting for a date.

### 2.9 Supply-chain compromise
Every dependency is code you did not audit running with your privileges. A 2FA library that drags in a framework, an image stack, and a QR package has imported every one of their future CVEs into the most security-sensitive path in the application.

### 2.10 Downgrade and sloppy-parameter attacks
Weak KDF iteration counts accepted silently, short secrets, algorithms negotiated down, work factors an attacker can lower by tampering with stored parameters — the quiet failures that only show up after the database is already stolen.

### 2.11 The human gate: hostile setup
The least technical bypass of all. If enrolling takes eleven confusing steps, users postpone it, screenshot the secret "for later," or beg the help desk for an exception. Every unenrolled user is a one-factor account. Security that humans route around is not security.

### 2.12 The quantum question, stated honestly
TOTP/HOTP is symmetric cryptography (HMAC). Shor's algorithm — the one that breaks RSA and elliptic curves — does not apply. Grover's algorithm gives a quadratic speedup against symmetric keys and offline hashes: an *n*-bit secret retains roughly *n*/2 bits of quantum-era margin. The correct response is margin (256-bit secrets, SHA-256), not marketing. Any vendor who sells you a "post-quantum TOTP" is selling you a label.

---

## 3. Design Principles

Sentinel TOTP was built under five rules, each of which is a refusal:

1. **Zero required dependencies.** The core is the Python standard library and nothing else. The supply-chain gate is closed by not having a supply chain.
2. **Nothing leaves the machine.** QR codes are generated locally, as inline SVG, by a from-spec ISO/IEC 18004 encoder. No QR web services. No CDN. Ever.
3. **Verify before enable.** A secret is inert until its owner proves possession with a live code.
4. **A used code is a dead code.** Replay protection is monotonic and atomic, not best-effort.
5. **Honesty is a security control.** The documentation states what the library does not do. Overclaiming is how vendors lose the room — and how users get hurt trusting a control past its limits.

---

## 4. The Gates We Closed

Each gate below names the attack, the closure, and the evidence. Evidence matters: every claim in this section was verified by an independent audit that *reproduced* the result — running the tests, rebuilding the artifacts, and exercising the installed package — rather than accepting a build report. The audit trail is public, in the project's GitHub Issues, because in security work the trail is the proof.

| # | Gate | Attack it closes | Closure |
|---|------|------------------|---------|
| 1 | Provisioning leakage | §2.4 secret exfiltration via QR services | Offline, pure-stdlib QR encoder renders inline SVG locally; generated pages contain zero external references (auditor-verified) |
| 2 | Replay | §2.5 reuse of intercepted codes, incl. concurrent double-accept | Monotonic last-used-step tracking; confirmation *consumes* its time-step; atomic compare-and-swap stores (SQLite `BEGIN IMMEDIATE`) block cross-process replay and recovery-code double-spend; 12-thread race tests |
| 3 | Brute force | §2.6 online guessing, enumeration | Drift window capped (default ±1); persistent per-subject lockout (5 failures → 300s, stored, not in-memory); constant-time comparison everywhere; constant-work responses for unknown/pending/locked subjects to deny enumeration oracles |
| 4 | Enrollment hijack | Activating a secret the enroller doesn't hold | Verify-before-enable lifecycle: pending secrets cannot authenticate; confirmation requires a live code; pending enrollments expire (15-minute TTL) so abandoned setups die on their own |
| 5 | Recovery codes | §2.7 back-door attacks | Only hashes are stored — PBKDF2-HMAC-SHA256 (≥200,000 iterations, per-code salt) or memory-hard scrypt; each code works exactly once, consumed atomically; regeneration exists for self-service and admin, and old codes die when new ones are issued |
| 6 | Secrets at rest | §2.8 database-read = total compromise | Optional encrypting store: AES-256-GCM with the subject ID bound as authenticated data (a ciphertext stolen from one account cannot be replayed into another), online key rotation with old-key retirement, POSIX `0600` SQLite files, and redacted representations so secrets do not leak into logs via `repr()` |
| 7 | Supply chain | §2.9 dependency CVEs in the auth path | Zero required dependencies in core; the only extras are optional (`[png]`, `[crypto]`) with version floors chosen against known-vulnerable releases; releases built and published via OIDC trusted publishing with attestations — no long-lived PyPI tokens |
| 8 | Injection through the enrollment UX | XSS/control-character attacks via issuer, account names, colors, URLs | Strict output escaping (auditor-tested with hostile markup in issuer and account fields), color allowlists, control-character rejection in provisioning URIs, relative-path validation on form actions — an absolute external form target is rejected outright |
| 9 | Timing side channels | §2.6 oracle attacks on comparison | `hmac.compare_digest` for every code and recovery-hash check; full-scan verification of recovery sets so position leaks nothing |
| 10 | Downgrade | §2.10 silent weakening of stored parameters | Work-factor floors enforced in code (weak iteration counts are refused, not warned about); input-length and work-factor caps deny KDF denial-of-service |
| 11 | Quantum margin | §2.12 Grover-class speedup | `HARDENED_256` profile: 256-bit secrets, SHA-256, 8-digit codes, 120-bit recovery codes, scrypt — roughly 128-bit retained margin. Named for what it is. The words "quantum-proof" appear in the README exactly once: in the sentence that says Sentinel is not one |
| 12 | The human gate | §2.11 setup so hostile users skip it | A guided, fully offline three-step enrollment page (scan or type the grouped manual key, enter one live code, save recovery codes once on a printable page) ships with the library — because the best cryptography in the world protects nobody who never enrolls |

### Verification methodology
Claims without reproduction are marketing. Sentinel's release process requires: the complete RFC 4226 Appendix D and RFC 6238 Appendix B test vectors passing exactly; all 55 installed-package tests (56/56 in-tree) passing from the *installed wheel* in a fresh virtual environment with the tests copied outside the source tree — a package that only works in its own repository is not a package; `twine check` on both distribution artifacts; and a scrub of the public tree for internal references. An independent auditor (the second author of this paper) reproduces each result before any issue on the public board is closed. Two of the findings in Sentinel's own audit history are instructive: a test that silently measured the source tree instead of the installed package, and a profile originally named with a quantum claim the evidence didn't support. Both were found by the audit, fixed in the open, and left in the record. That is what the record is for.

---

## 5. The Gates We Did Not Close — and Won't Pretend To

A white paper that only lists victories is a brochure. TOTP has real limits, and Sentinel inherits them:

- **AiTM phishing (§2.1) still works against any TOTP system.** A relayed live code plus a stolen session cookie defeats the second factor. The durable answer is phishing-resistant authentication — FIDO2/passkeys with origin binding — with TOTP as a widely compatible layer, not a replacement. Deployments that face targeted phishing should treat passkeys as the primary factor and TOTP as fallback.
- **Endpoint compromise is out of scope.** Malware on the user's device or the server sees what the user sees. No library fixes an owned machine.
- **The help-desk problem is a process, not a library.** Sentinel's `reset()` is deliberately an admin power, and audit events exist so resets are visible — but *who may authorize a reset, and how their identity is verified,* is organizational policy. MGM did not fall to broken math. Neither will you; you'll fall to a convincing phone call, unless the process is hardened to match the code.
- **The host application owns its layer.** TLS, endpoint rate limiting (Sentinel ships lockout and documents endpoint throttling, but the endpoint is yours), secret-store selection, and backup hygiene belong to the deploying application. Sentinel's documentation says so, in the security notes, in plain language.

Stating these limits is not humility theater. It is the difference between a control and a false sense of one.

---

## 6. Conclusion

2FA keeps failing for boring reasons: a secret emailed to a QR website, a code accepted twice, a recovery file in plaintext, a reset granted to a good story, a setup flow nobody finished. None of those require breaking cryptography, so none of them are fixed by stronger cryptography alone. They are fixed gate by gate, decision by decision, by builders who treat the whole path — provisioning, verification, recovery, storage, setup, and the audit trail itself — as the security boundary.

That is the standard Sentinel TOTP was built to, and the standard its public record can be checked against: an open-source library, zero dependencies, every gate we knew about closed in code and proven in tests, every limit stated in writing, and an audit trail that shows the work — including the parts where the work had to be done twice.

MFA on is not identity secured. But MFA built like this is a great deal closer.

---

## References and Standards

- RFC 4226 — *HOTP: An HMAC-Based One-Time Password Algorithm*
- RFC 6238 — *TOTP: Time-Based One-Time Password Algorithm*
- NIST SP 800-63B — *Digital Identity Guidelines: Authentication and Lifecycle Management*
- OWASP — *Multifactor Authentication Cheat Sheet*; OWASP ASVS v4, §2.8 (one-time verifier)
- CISA — *Implementing Phishing-Resistant MFA* (fact sheet, 2022)
- ISO/IEC 18004 — *QR Code bar code symbology specification*
- Public incident reporting: Uber security incident (2022); Twilio incident report (2022); MGM Resorts SEC filings and contemporaneous reporting (2023); Snowflake customer-account investigations (2024); U.S. House Oversight testimony on the Change Healthcare attack (2024)

## About

**Sentinel TOTP** is an open-source (MIT) Python library by Dynamic Data Solutions LV — `pip install sentinel-totp` — generalizing patterns proven in production healthcare software. Source, issues, and the complete audit record live at `https://github.com/ddslv/sentinel-totp` (the DDSLV GitHub account). Security disclosures: see `SECURITY.md` in the repository — please report vulnerabilities privately, never in public issues.

*© 2026 Dynamic Data Solutions LV. This paper may be shared in full, with attribution.*
