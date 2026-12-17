# www-security

> 🌐 [日本語](README.md) · [한국어](README.ko.md) · [English](README.en.md)

A collection of projects for web-security and penetration-testing (web pentest)
training.

> ⚠️ **These are intentionally vulnerable educational projects.** Some endpoints
> (`/api/lab/**`) are reachable without authentication and are built so that
> real attacks — SQL injection, XSS, SSRF, command injection, SSTI, and more —
> actually work. **Run them only in a local or otherwise controlled training
> environment, and never deploy them to the public internet or a shared
> server.**

## Projects

### [api-security-lab](api-security-lab/)

A Spring Boot 3.4.1 / Spring Security 6.4 / Spring Authorization Server demo
project based on the book *"Advanced API Security: Securing APIs with OAuth 2.0,
OpenID Connect, JWS, and JWE"*. Each chapter is implemented as an independently
testable group of REST endpoints.

Topics covered:

- HTTP Basic / Digest authentication
- Mutual TLS authentication (mTLS)
- WebAuthn / FIDO2 passkeys (phishing-resistant login)
- LLM / GenAI application security (OWASP LLM Top 10: prompt injection, etc., reproduced offline)
- OAuth 2.0 Authorization Code (PKCE) / Client Credentials flows
- Sender-constrained tokens (DPoP, RFC 9449)
- OAuth 2.0 profiles (token introspection/revocation, JWT Bearer grant)
- User-Managed Access (UMA) 2.0
- Federation via external IdP integration

For detailed run instructions and the chapter-by-chapter endpoint map, see the
[project README](api-security-lab/README.md).

For the vulnerability scenarios prepared for pentest practice (reproduction
steps, root causes, and mitigations), see
[VULNERABILITY-SCENARIOS.md](api-security-lab/VULNERABILITY-SCENARIOS.md).

For a detailed chapter-by-chapter summary (in Korean) of *Advanced API
Security*, the book this demo is based on, see
[BOOK-SUMMARY.md](api-security-lab/BOOK-SUMMARY.md).

For a hands-on guide that reproduces the 10 API security patterns from Chapter
14 of the book using the demo endpoints, see
[PATTERNS.md](api-security-lab/PATTERNS.md).

For a real-world usage guide describing how each mechanism/vulnerability is used
in practice ("situation → how it applies → common mistakes," including in-depth
IDOR and mTLS sections), see [USE-CASES.md](api-security-lab/USE-CASES.md).

## LLM / GenAI security lab (`claude/llm-security-lab` branch)

A development branch that adds an **OWASP Top 10 for LLM Applications** lab to
`api-security-lab` (not yet merged into `main`). Under `/api/lab/llm/**` you can
try prompt injection (direct and indirect/RAG), insecure output handling, and
excessive agency — each as a **vulnerable + safe pair**. It defaults to a
deterministic, offline mock model so the attacks reproduce with no GPU, network
or API key, and `APP_LAB_LLM_PROVIDER=ollama` switches it to a real local model
(Ollama). See the "LLM / GenAI security lab" section of the
[project README](api-security-lab/README.md) for details.

```bash
git checkout claude/llm-security-lab
cd api-security-lab && mvn spring-boot:run
```

## Vulnerability scenarios demonstrated (17)

Each scenario records the **reproduction steps, the root cause, and the production-grade mitigation**
together. Scenarios **1–7** were derived by **reading the actual implementation code** of each
chapter in this project; **8–17** are deliberately vulnerable training endpoints
(`/api/lab/**`) added to practise the fundamentals of web / API attacks, and each is
provided **alongside a safe version**.

| # | Chapter | Scenario | OWASP API Security Top 10 (2023) |
|---|---|---|---|
| 1 | Ch2 | Rate-limit bypass via `X-Forwarded-For` spoofing | API4: Unrestricted Resource Consumption |
| 2 | Ch3 | HTTP Digest authentication replay | API2: Broken Authentication |
| 3 | Ch3 | HTTP Basic credentials exposed in cleartext (sniffing) | API8: Security Misconfiguration |
| 4 | Ch4 | mTLS — blanket `ROLE_ADMIN` for any CN | API5: Broken Function Level Authorization |
| 5 | Ch5 | Unrestricted audience in brokered token exchange (Confused Deputy) | API5: Broken Function Level Authorization |
| 6 | Ch9/11 | Identity spoofing via arbitrary external-IdP assertions + missing audience validation | API2: Broken Authentication |
| 7 | Ch10 | UMA permission ticket with no effective authorization check (rubber-stamp RPT) | API1: Broken Object Level Authorization |
| 8 | Lab | SQL injection (concatenated query → data exfiltration via OR / UNION) | A03: Injection |
| 9 | Lab | XSS — reflected & stored (no output encoding) | A03: Injection (XSS) |
| 10 | Lab | IDOR / BOLA (no object-ownership check) | API1: Broken Object Level Authorization |
| 11 | Lab | Mass assignment (request body overwrites a privilege field) | API3/API6: Property Level Authorization |
| 12 | Lab | SSRF (server fetches an arbitrary URL → internal resources) | API7: SSRF |
| 13 | Lab | Path traversal (arbitrary file read via `../`) | A01/A05 |
| 14 | Lab | OS command injection (input concatenated into a shell string) | A03: Injection |
| 15 | Lab | JWT attacks (`alg:none` forgery, weak HMAC key brute force) | API2: Broken Authentication |
| 16 | Lab | SSTI / expression injection (SpEL evaluation → RCE) | A03: Injection |
| 17 | Lab | NoSQL injection (MongoDB operator injection → auth bypass) | A03: Injection |

### Behaviour actually reproduced (excerpt)

- **Digest replay**: replaying a captured `Authorization` header verbatim returns `200 OK`
  with no credentials, as long as the nonce is still within its 5-minute lifetime
- **mTLS — trust is not authorization**: a certificate whose CN is completely different still
  authenticates as `ROLE_ADMIN` as long as it chains to the truststore. The response reads
  `"authenticatedAs": "totally-untrusted-intern"` while carrying administrator privileges
- **SQL injection**: `UNION SELECT` exfiltrates the `password` column of another table
  (`lab_users`) in the `name` position. **The same payload against the safe version is treated
  as a literal and returns zero rows**
- **UMA rubber-stamp**: a ticket obtained while fully unauthenticated could be exchanged
  directly for an RPT, reaching the resource with no resource-owner consent step

The training lab deliberately introduces **a real SQL database (H2 / PostgreSQL / MySQL),
MongoDB, HTML rendering and expression evaluation** in order to create these attack surfaces.
The rest of the project is in-memory plus JSON APIs, so it would not otherwise have them.

### Deliberate simplification vs. real defects

This repository is teaching material, and some parts — in-memory stores, a single-instance
assumption — are **simplified on purpose to make a concept visible**. Each scenario therefore
states the *root cause* and the *production mitigation* as separate items, so a reader can tell
"simplified for teaching" apart from "a defect that must be closed in production".

The defensive side is implemented as a counterpart: WebAuthn / FIDO2 passkeys for
phishing-resistant login, DPoP (RFC 9449) for sender-constrained tokens, and mTLS for mutual
authentication — all runnable against the attack scenarios above.

## License

The **source code** in this repository is distributed under the
[MIT License](LICENSE).

Note, however, that summary documents such as `BOOK-SUMMARY.md` are study notes
summarizing the content of the original book *"Advanced API Security: Securing
APIs with OAuth 2.0, OpenID Connect, JWS, and JWE"* (Prabath Siriwardena,
Apress); **the copyright of the original book belongs to its author/publisher.**
The MIT License applies only to the code written for this project and does not
affect the copyright of the original work summarized in those documents.
