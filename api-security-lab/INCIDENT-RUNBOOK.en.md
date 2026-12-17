# Incident Response Runbook

> 🌐 [한국어](INCIDENT-RUNBOOK.md) · [English](INCIDENT-RUNBOOK.en.md) · [日本語](INCIDENT-RUNBOOK.ja.md)

This document collects **diagnosis and recovery procedures for common failure
scenarios** you are likely to hit when running `api-security-lab` in a local or
training environment. Each entry follows the order *Symptom → Cause → Diagnosis →
Recovery → Prevention*. Most of the failures listed here actually happened in this
project, and each entry also notes "how you would handle it in production."

> The app itself is an educational demo. Even so, elements such as ports,
> certificates, databases and tokens fail in the same ways they do in real services,
> so this runbook can also serve as a scaled-down version of real-world incident response.

---

## 0. Common diagnostics (check these first)

```bash
# Is the app alive / which port is it on?
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:${APP_PORT:-19080}/api/ch2/public
ss -ltnp | grep -E "19080|8443|15432|13306|17017"     # check listening ports
# Key lines in the startup log
#   "Started ApiSecurityApplication"       -> started normally
#   "APPLICATION FAILED TO START"          -> startup failed (check the block below it)
#   "Tomcat started on port(s)"            -> listening port(s)/protocol
```

Core principle: **the first `Caused by:` in the log** is the root cause. Start reading from that line.

---

## 1. Port conflict — "Port NNNN was already in use"

- **Symptom**: Startup fails, and the log shows `Web server failed to start. Port 19080 was already in use.`
- **Cause**: Another process is holding 19080 (the app) or 8443 (mTLS).
- **Diagnosis**:
  ```bash
  ss -ltnp | grep -E "19080|8443"
  ```
- **Recovery**: Start on a different port (issuer-uri automatically follows `APP_PORT`):
  ```bash
  APP_PORT=29080 mvn spring-boot:run
  MTLS_ENABLED=true MTLS_PORT=18443 mvn spring-boot:run
  ```
  Or terminate the process holding the port.
- **Prevention**: Include a pre-start port check in CI/scripts. In production, use
  fixed ports plus a process manager (systemd, etc.) to prevent duplicate launches.

---

## 2. mTLS startup failure — missing keystore file / path issues

- **Symptom**: Startup fails with `MTLS_ENABLED=true`, with a `FileNotFoundException` or
  log lines showing the keystore being looked up in a temp directory.
- **Cause**: (a) `certs/*.p12` has not been generated yet, or (b) Tomcat resolves the
  relative path against its own working directory (a temp folder). (This project
  already avoids (b) by converting the keystore path to an absolute path — see
  `MtlsSecurityConfig`.)
- **Diagnosis**:
  ```bash
  ls -l certs/server-keystore.p12 certs/server-truststore.p12
  ```
- **Recovery**:
  ```bash
  ./certs/generate-certs.sh          # generate keystore/truststore
  MTLS_ENABLED=true mvn spring-boot:run
  ```
- **Prevention**: mTLS is disabled by default (`MTLS_ENABLED:false`), so the app starts
  even without certificates. In production, inject keystores via a secrets manager or
  volume and specify them with absolute paths.

---

## 3. Every OAuth token request fails — `invalid_client`

- **Symptom**: Every `/oauth2/token` request returns `{"error":"invalid_client"}`.
- **Cause**: Client secret matching fails. If the registered client secret is `{noop}...`
  but the `PasswordEncoder` is plain BCrypt, it cannot interpret the `{noop}` prefix.
  (This project solves it by using `DelegatingPasswordEncoder` — see
  `DefaultSecurityConfig`.)
- **Diagnosis**:
  ```bash
  curl -s -u demo-service-client:service-secret -X POST http://localhost:19080/oauth2/token \
    -d grant_type=client_credentials -d scope=ch7.read
  # invalid_client means a secret/encoder problem; 200 means it's working
  ```
- **Recovery**: Confirm that `PasswordEncoderFactories.createDelegatingPasswordEncoder()`
  is used. Check the credentials for typos (the client_id/secret in the table above).
- **Prevention**: Always keep the encoder the AS uses to verify client secrets consistent
  with the `{id}` prefix of the stored secrets.

---

## 4. Lab POST returns 403 — CSRF

- **Symptom**: JSON POSTs to `/api/...` return `403 Forbidden`.
- **Cause**: CSRF protection is applied to state-changing requests. (This project
  exempts `/api/**` from CSRF and keeps CSRF only on browser paths (`/login`,
  `/webauthn/**`) — see `DefaultCatchAllSecurityConfig`.)
- **Diagnosis**: Try the same request as a GET, or try a different `/api/**` POST, to see
  whether the 403 is common to all of them.
- **Recovery**: Confirm that the `/api/**` path is included in `csrf.ignoringRequestMatchers("/api/**")`.
- **Prevention**: Separate the two: stateless REST endpoints that receive tokens/credentials
  in the body are exempt from CSRF, while session-based browser forms keep CSRF.

---

## 5. Database connection failure (postgres / mysql / mongo)

- **Symptom**: When starting with the corresponding profile, you get `Connection refused`,
  a Hikari pool timeout, or a Mongo connection error.
- **Cause**: The DB container is not running, or the host port does not match.
- **Diagnosis**:
  ```bash
  docker compose ps
  ss -ltn | grep -E "15432|13306|17017"
  ```
- **Recovery**:
  ```bash
  docker compose up -d postgres   # or mysql / mongo
  SPRING_PROFILES_ACTIVE=postgres mvn spring-boot:run
  # If you changed the port, inject the same value into both the container and the app
  PG_PORT=25432 docker compose up -d postgres
  PG_PORT=25432 SPRING_PROFILES_ACTIVE=postgres mvn spring-boot:run
  ```
- **Prevention**: Start the app only after the compose health check reports `healthy`.
  Keep a single environment variable determining the port on both the container and app side.

---

## 6. NoSQL endpoints return 404 — mongo profile not active

- **Symptom**: `/api/lab/nosqli/**` returns 404.
- **Cause**: `NoSqlInjectionLabController` is annotated `@Profile("mongo")`, so it is only
  loaded under the mongo profile. It does not exist in a default (H2) startup.
- **Diagnosis**: Check the active profiles in the startup log (`The following profiles are active: mongo`).
- **Recovery**:
  ```bash
  docker compose up -d mongo
  SPRING_PROFILES_ACTIVE=mongo mvn spring-boot:run
  ```
- **Prevention**: Test Mongo-only features only under the mongo profile. (In an environment
  without a Docker daemon, scenario 17 cannot be reproduced — this is an environment
  constraint, not a bug.)

---

## 7. Token validation/redirect failures after changing `APP_PORT`

- **Symptom**: After changing the port, you see a JWT `iss` (issuer) mismatch, a DPoP `htu`
  mismatch, a ch7 redirect URI mismatch, and so on.
- **Cause**: `app.issuer-uri` follows `http://localhost:${APP_PORT}`, so the token's iss/aud,
  the DPoP htu, and redirect URLs all switch to the new port.
- **Diagnosis**: Check that the port in the request URL matches the port used in the
  token/proof/redirect.
- **Recovery**: Use **the same port** in every call (browser URL, curl, code_challenge flow).
- **Prevention**: Change the port in one place only — `APP_PORT` — and never hard-code it on the client side.

---

## 8. mTLS certificate expiry

- **Symptom**: mTLS calls that worked until yesterday fail at the TLS handshake stage.
- **Cause**: The client/server certificate validity period has expired. (A classic cause
  of major outages in real services.)
- **Diagnosis**:
  ```bash
  openssl x509 -in certs/client-cert.pem -noout -enddate
  ```
- **Recovery**: Reissue with `./certs/generate-certs.sh` and restart. (The demo certificates
  are configured with a long validity period.)
- **Prevention**: In production, **expiry monitoring/alerting + automatic renewal**
  (ACME / internal CA automation) is a must. Certificate expiry creeps up "silently," so
  surface the remaining days on a dashboard.

---

## 9. LLM lab: Ollama connection failure

- **Symptom**: When started with `APP_LAB_LLM_PROVIDER=ollama`, `/api/lab/llm/*` responds with
  `[ollama unavailable at http://localhost:11434 ...]`.
- **Cause**: The Ollama server is not running, or the model has not been downloaded.
- **Diagnosis**:
  ```bash
  curl -s http://localhost:11434/api/tags      # is Ollama alive?
  ```
- **Recovery**:
  ```bash
  ollama serve
  ollama pull llama3.2
  # Or simply revert to the offline mock:
  APP_LAB_LLM_PROVIDER=mock mvn spring-boot:run   # default
  ```
- **Prevention**: Use the default mock for reproductions/demos (zero external dependencies).
  Real models are optional.

---

## 10. Out of disk space / memory

- **Symptom**: `No space left on device`, or the process suddenly dies during startup (OOM).
- **Cause**: Accumulated `target/`, Maven cache and logs, or insufficient memory.
- **Diagnosis**:
  ```bash
  df -h . ; du -sh target ~/.m2 2>/dev/null
  ```
- **Recovery**:
  ```bash
  mvn clean           # or: rm -rf target
  ```
  Delete unnecessary caches/build artifacts. If memory is short, clean up other JVMs/containers.
- **Prevention**: `target/` is listed in `.gitignore` (already applied). Clean up artifacts after builds in CI.

---

## Appendix — Quick recovery cheat sheet

| Symptom | Most common first action |
|---|---|
| Port in use | `APP_PORT=29080 mvn spring-boot:run` |
| mTLS startup failure | Run `./certs/generate-certs.sh`, then restart |
| `invalid_client` | Check client credentials / Delegating encoder |
| Lab POST 403 | Check the `/api/**` CSRF exemption |
| DB connection failure | `docker compose up -d <db>` + same port env |
| NoSQL 404 | `SPRING_PROFILES_ACTIVE=mongo` |
| Ollama failure | `APP_LAB_LLM_PROVIDER=mock` (default) |
| Disk full | `mvn clean` / `rm -rf target` |

For run/reproduction procedures see [RUNBOOK.en.md](RUNBOOK.en.md); for vulnerability
root causes and mitigations see [VULNERABILITY-SCENARIOS.en.md](VULNERABILITY-SCENARIOS.en.md).
