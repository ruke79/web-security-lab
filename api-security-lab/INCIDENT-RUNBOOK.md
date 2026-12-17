# 운영 장애대응 런북 (Incident Response Runbook)

> 🌐 [한국어](INCIDENT-RUNBOOK.md) · [English](INCIDENT-RUNBOOK.en.md) · [日本語](INCIDENT-RUNBOOK.ja.md)

이 문서는 `api-security-lab`을 로컬/훈련 환경에서 운영할 때 자주 마주치는 **장애
상황별 진단·복구 절차**를 정리한 것입니다. 각 항목은 *증상 → 원인 → 진단 → 복구 →
예방* 순서입니다. 여기 실린 장애는 대부분 이 프로젝트에서 실제로 발생했던 것들이며,
"운영 환경에서는 어떻게 하는가"도 함께 적었습니다.

> 이 앱 자체는 교육용 데모입니다. 그래도 포트/인증서/DB/토큰 같은 요소는 실제 서비스와
> 동일한 실패 양상을 보이므로, 이 런북은 실전 사고 대응의 축소판으로도 쓸 수 있습니다.

---

## 0. 공통 진단 (먼저 확인)

```bash
# 앱이 살아 있나 / 어떤 포트인가
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:${APP_PORT:-19080}/api/ch2/public
ss -ltnp | grep -E "19080|8443|15432|13306|17017"     # 리스닝 포트 확인
# 기동 로그에서 결정적 라인
#   "Started ApiSecurityApplication"       -> 정상 기동
#   "APPLICATION FAILED TO START"          -> 기동 실패 (아래 블록 확인)
#   "Tomcat started on port(s)"            -> 리스닝 포트/프로토콜
```

핵심 원칙: **로그의 첫 번째 `Caused by:`** 가 근본 원인입니다. 그 줄부터 읽으세요.

---

## 1. 포트 충돌 — "Port NNNN was already in use"

- **증상**: 기동 실패, 로그에 `Web server failed to start. Port 19080 was already in use.`
- **원인**: 19080(앱) 또는 8443(mTLS)을 다른 프로세스가 점유.
- **진단**:
  ```bash
  ss -ltnp | grep -E "19080|8443"
  ```
- **복구**: 다른 포트로 기동 (issuer-uri는 `APP_PORT`를 자동으로 따라감):
  ```bash
  APP_PORT=29080 mvn spring-boot:run
  MTLS_ENABLED=true MTLS_PORT=18443 mvn spring-boot:run
  ```
  또는 점유 프로세스를 종료.
- **예방**: 기동 전 포트 확인을 CI/스크립트에 포함. 운영에서는 고정 포트 + 프로세스
  관리자(systemd 등)로 중복 기동 방지.

---

## 2. mTLS 기동 실패 — 키스토어 파일 없음 / 경로 문제

- **증상**: `MTLS_ENABLED=true`로 기동 시 실패, `FileNotFoundException` 또는 키스토어를
  temp 디렉터리에서 찾는 로그.
- **원인**: (a) `certs/*.p12`가 아직 생성되지 않음, 또는 (b) Tomcat이 상대 경로를 자신의
  작업 디렉터리(임시 폴더) 기준으로 해석. (이 프로젝트는 키스토어 경로를 절대경로로
  변환해 (b)를 이미 회피합니다 — `MtlsSecurityConfig` 참고.)
- **진단**:
  ```bash
  ls -l certs/server-keystore.p12 certs/server-truststore.p12
  ```
- **복구**:
  ```bash
  ./certs/generate-certs.sh          # 키스토어/트러스트스토어 생성
  MTLS_ENABLED=true mvn spring-boot:run
  ```
- **예방**: mTLS는 기본 비활성(`MTLS_ENABLED:false`)이라 인증서 없이도 앱은 뜹니다.
  운영에서는 키스토어를 시크릿 매니저/볼륨으로 주입하고 절대경로로 지정.

---

## 3. OAuth 토큰 발급이 전부 실패 — `invalid_client`

- **증상**: `/oauth2/token` 요청이 모두 `{"error":"invalid_client"}`.
- **원인**: 클라이언트 시크릿 매칭 실패. 등록 클라이언트 시크릿이 `{noop}...`인데
  `PasswordEncoder`가 평문 BCrypt면 `{noop}` 접두어를 해석 못 함. (이 프로젝트는
  `DelegatingPasswordEncoder`를 사용해 해결 — `DefaultSecurityConfig` 참고.)
- **진단**:
  ```bash
  curl -s -u demo-service-client:service-secret -X POST http://localhost:19080/oauth2/token \
    -d grant_type=client_credentials -d scope=ch7.read
  # invalid_client 이면 시크릿/인코더 문제, 200 이면 정상
  ```
- **복구**: `PasswordEncoderFactories.createDelegatingPasswordEncoder()` 사용 확인. 자격증명
  오타 여부(위 표의 client_id/secret) 확인.
- **예방**: AS가 클라이언트 시크릿 검증에 쓰는 인코더와 저장된 시크릿의 `{id}` 접두어를
  항상 일치시킬 것.

---

## 4. Lab POST가 403 — CSRF

- **증상**: `/api/...` JSON POST가 `403 Forbidden`.
- **원인**: 상태 변경 요청에 CSRF 보호가 걸림. (이 프로젝트는 `/api/**`를 CSRF 예외로
  두고, 브라우저 경로(`/login`, `/webauthn/**`)에만 CSRF를 유지합니다 —
  `DefaultCatchAllSecurityConfig` 참고.)
- **진단**: 같은 요청을 GET으로 또는 다른 `/api/**` POST로 시도해 403이 공통인지 확인.
- **복구**: `/api/**` 경로가 `csrf.ignoringRequestMatchers("/api/**")`에 포함되는지 확인.
- **예방**: 토큰/자격증명을 바디로 받는 무상태 REST 엔드포인트는 CSRF 예외, 세션 기반
  브라우저 폼은 CSRF 유지로 분리.

---

## 5. DB 연결 실패 (postgres / mysql / mongo)

- **증상**: 해당 프로파일로 기동 시 `Connection refused`, Hikari 풀 타임아웃, 또는 Mongo
  연결 오류.
- **원인**: DB 컨테이너 미기동 또는 호스트 포트 불일치.
- **진단**:
  ```bash
  docker compose ps
  ss -ltn | grep -E "15432|13306|17017"
  ```
- **복구**:
  ```bash
  docker compose up -d postgres   # 또는 mysql / mongo
  SPRING_PROFILES_ACTIVE=postgres mvn spring-boot:run
  # 포트를 바꿨다면 컨테이너와 앱에 같은 값을 주입
  PG_PORT=25432 docker compose up -d postgres
  PG_PORT=25432 SPRING_PROFILES_ACTIVE=postgres mvn spring-boot:run
  ```
- **예방**: compose 헬스체크가 `healthy`가 된 뒤 앱 기동. 하나의 환경변수가 컨테이너와
  앱 양쪽 포트를 동시에 결정하도록 유지.

---

## 6. NoSQL 엔드포인트가 404 — mongo 프로파일 미활성

- **증상**: `/api/lab/nosqli/**`가 404.
- **원인**: `NoSqlInjectionLabController`는 `@Profile("mongo")`라 mongo 프로파일에서만
  로드됨. 기본(H2) 기동에는 존재하지 않음.
- **진단**: 기동 로그에 활성 프로파일 확인(`The following profiles are active: mongo`).
- **복구**:
  ```bash
  docker compose up -d mongo
  SPRING_PROFILES_ACTIVE=mongo mvn spring-boot:run
  ```
- **예방**: Mongo 전용 기능은 mongo 프로파일에서만 테스트. (Docker 데몬이 없는 환경에서는
  시나리오 17 재현 불가 — 이는 환경 제약이지 버그가 아님.)

---

## 7. `APP_PORT` 변경 후 토큰 검증/리다이렉트 실패

- **증상**: 포트를 바꾼 뒤 JWT `iss`(issuer) 불일치, DPoP `htu` 불일치, ch7 리다이렉트 URI
  불일치 등.
- **원인**: `app.issuer-uri`가 `http://localhost:${APP_PORT}`를 따르므로 토큰의 iss/aud,
  DPoP htu, 리다이렉트 URL이 모두 새 포트 기준으로 바뀜.
- **진단**: 요청 URL의 포트와 토큰/프루프/리다이렉트에 쓴 포트가 동일한지 확인.
- **복구**: 모든 호출(브라우저 URL, curl, code_challenge 흐름)에서 **같은 포트**를 사용.
- **예방**: 포트는 `APP_PORT` 한 곳에서만 바꾸고, 클라이언트 쪽 하드코딩 금지.

---

## 8. mTLS 인증서 만료

- **증상**: 어제까지 되던 mTLS 호출이 TLS 핸드셰이크 단계에서 실패.
- **원인**: 클라이언트/서버 인증서 유효기간 만료. (실서비스 대형 장애의 단골 원인.)
- **진단**:
  ```bash
  openssl x509 -in certs/client-cert.pem -noout -enddate
  ```
- **복구**: `./certs/generate-certs.sh`로 재발급 후 재기동. (데모 인증서는 유효기간이 길게
  설정돼 있음.)
- **예방**: 운영에서는 **만료 모니터링/알림 + 자동 갱신**(ACME/사내 CA 자동화)을 필수로.
  인증서 만료는 "조용히" 다가오므로 대시보드에 남은 일수를 노출.

---

## 9. LLM 랩: Ollama 연결 실패

- **증상**: `APP_LAB_LLM_PROVIDER=ollama`로 띄웠을 때 `/api/lab/llm/*` 응답이
  `[ollama unavailable at http://localhost:11434 ...]`.
- **원인**: Ollama 서버 미기동 또는 모델 미다운로드.
- **진단**:
  ```bash
  curl -s http://localhost:11434/api/tags      # Ollama 살아있는지
  ```
- **복구**:
  ```bash
  ollama serve
  ollama pull llama3.2
  # 또는 그냥 오프라인 mock으로 되돌리기:
  APP_LAB_LLM_PROVIDER=mock mvn spring-boot:run   # 기본값
  ```
- **예방**: 재현/시연에는 기본값인 mock 사용(외부 의존성 0). 실제 모델은 선택적으로.

---

## 10. 디스크/메모리 부족

- **증상**: `No space left on device`, 또는 기동 중 프로세스가 갑자기 종료(OOM).
- **원인**: `target/`·Maven 캐시·로그 누적, 또는 메모리 부족.
- **진단**:
  ```bash
  df -h . ; du -sh target ~/.m2 2>/dev/null
  ```
- **복구**:
  ```bash
  mvn clean           # 또는: rm -rf target
  ```
  불필요한 캐시/빌드 산출물 삭제. 메모리가 부족하면 다른 JVM/컨테이너를 정리.
- **예방**: `target/`는 `.gitignore` 처리(이미 적용). CI에서 빌드 후 산출물 정리.

---

## 부록 — 빠른 복구 치트시트

| 증상 | 가장 흔한 1차 조치 |
|---|---|
| 포트 사용 중 | `APP_PORT=29080 mvn spring-boot:run` |
| mTLS 기동 실패 | `./certs/generate-certs.sh` 후 재기동 |
| `invalid_client` | 클라이언트 자격증명/Delegating 인코더 확인 |
| Lab POST 403 | `/api/**` CSRF 예외 확인 |
| DB 연결 실패 | `docker compose up -d <db>` + 같은 포트 env |
| NoSQL 404 | `SPRING_PROFILES_ACTIVE=mongo` |
| Ollama 실패 | `APP_LAB_LLM_PROVIDER=mock` (기본) |
| 디스크 꽉 참 | `mvn clean` / `rm -rf target` |

실행/재현 절차는 [RUNBOOK.md](RUNBOOK.md), 취약점 원인·대응은
[VULNERABILITY-SCENARIOS.md](VULNERABILITY-SCENARIOS.md)를 참고하세요.
