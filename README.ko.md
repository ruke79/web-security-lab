# www-security

> 🌐 [日本語](README.md) · [한국어](README.ko.md) · [English](README.en.md)

웹 보안 및 모의 해킹(Web Pentest) 훈련을 위한 프로젝트 모음 레포지토리입니다.

> ⚠️ **의도적으로 취약한 교육용 프로젝트입니다.** 일부 엔드포인트(`/api/lab/**`)는
> 인증 없이 접근 가능하며 SQL 인젝션·XSS·SSRF·명령 주입·SSTI 등 실제 공격이
> 동작하도록 만들어졌습니다. **오직 로컬/통제된 훈련 환경에서만 실행하고, 공개
> 인터넷이나 공유 서버에 절대 배포하지 마세요.**

## 프로젝트 목록

### [api-security-lab](api-security-lab/)

*"Advanced API Security: Securing APIs with OAuth 2.0, OpenID Connect, JWS, and
JWE"* 도서를 기반으로 한 Spring Boot 3.4.1 / Spring Security 6.4 / Spring
Authorization Server 데모 프로젝트입니다. 각 챕터를 독립적으로 테스트 가능한
REST 엔드포인트 그룹으로 구현했습니다.

다루는 주제:

- HTTP Basic / Digest 인증
- 상호 TLS 인증(mTLS)
- WebAuthn / FIDO2 패스키(피싱 저항 로그인)
- LLM / GenAI 앱 보안(OWASP LLM Top 10: 프롬프트 인젝션 등, 오프라인 재현)
- OAuth 2.0 인가 코드(PKCE) / 클라이언트 크리덴셜 플로우
- 발신자 제한 토큰 (DPoP, RFC 9449)
- OAuth 2.0 프로필 (토큰 introspection/revocation, JWT Bearer 그랜트)
- User-Managed Access(UMA) 2.0
- 외부 IdP 연동을 통한 페더레이션

자세한 실행 방법과 챕터별 엔드포인트 매핑은 [해당 프로젝트의
README](api-security-lab/README.md)를 참고하세요.

모의 해킹 실습용으로 정리한 취약점 시나리오(재현 절차, 근본 원인, 대응 방안)는
[VULNERABILITY-SCENARIOS.md](api-security-lab/VULNERABILITY-SCENARIOS.md)를
참고하세요.

이 데모의 기반이 된 책 『Advanced API Security』의 장별 상세 요약(한글)은
[BOOK-SUMMARY.md](api-security-lab/BOOK-SUMMARY.md)를 참고하세요.

책 14장의 10가지 API 보안 패턴을 데모 엔드포인트로 재현하는 실행 가이드(한글)는
[PATTERNS.md](api-security-lab/PATTERNS.md)를 참고하세요.

각 메커니즘·취약점이 실무에서 어떻게 활용되는지("상황 → 적용 → 흔한 실수", IDOR·mTLS
심화 포함) 정리한 실무 활용 가이드(한글)는
[USE-CASES.md](api-security-lab/USE-CASES.md)를 참고하세요.

## LLM / GenAI 보안 랩(`claude/llm-security-lab` 브랜치)

**OWASP Top 10 for LLM Applications**를 재현하는 랩을 `api-security-lab`에 추가한
개발 브랜치입니다(아직 `main`에는 병합되지 않았습니다). `/api/lab/llm/**`에서 프롬프트
인젝션(직접·간접/RAG), 안전하지 않은 출력 처리, 과도한 에이전시(Excessive Agency)를
각각 **취약 버전과 안전 버전 쌍**으로 시험할 수 있습니다. 기본값은 결정론적 오프라인
mock 모델이라 GPU·네트워크·API 키 없이 공격이 재현되며, `APP_LAB_LLM_PROVIDER=ollama`로
실제 로컬 모델(Ollama)로 바꿀 수도 있습니다. 자세한 실행법은
[프로젝트 README](api-security-lab/README.md)의 "LLM / GenAI security lab" 섹션을
참고하세요.

```bash
git checkout claude/llm-security-lab
cd api-security-lab && mvn spring-boot:run
```

## 실증한 취약점 시나리오 (17건)

각 시나리오는 **공격 재현 절차 · 근본 원인 · 실제 운영 환경에서의 대응**을 세트로 기록합니다.
**1~7** 은 이 책 각 장의 구현을 **실제 코드에 당겨 분석해 도출한 것**,
**8~17** 은 웹 / API 공격의 기본기를 실습하기 위해 추가한
의도적으로 취약한 훈련용 엔드포인트(`/api/lab/**`)이며, **취약 버전과 안전 버전을 나란히** 제공합니다.

| # | 챕터 | 시나리오 | OWASP API Security Top 10 (2023) |
|---|---|---|---|
| 1 | Ch2 | `X-Forwarded-For` 헤더 스푸핑을 통한 Rate Limit 우회 | API4: Unrestricted Resource Consumption |
| 2 | Ch3 | HTTP Digest 인증 재전송(Replay) 공격 | API2: Broken Authentication |
| 3 | Ch3 | HTTP Basic 자격증명 평문 노출 (네트워크 스니핑) | API8: Security Misconfiguration |
| 4 | Ch4 | mTLS — 임의 CN에 대한 일률적 `ROLE_ADMIN` 부여 | API5: Broken Function Level Authorization |
| 5 | Ch5 | 브로커드 토큰 교환 시 audience 무제한 지정 (Confused Deputy) | API5: Broken Function Level Authorization |
| 6 | Ch9/11 | 외부 IdP 어설션 임의 발급 + audience 미검증을 통한 신원 사칭 | API2: Broken Authentication |
| 7 | Ch10 | UMA 권한 티켓의 실질적 인가 검증 부재 (Rubber-stamp RPT) | API1: Broken Object Level Authorization |
| 8 | Lab | SQL 인젝션 (문자열 연결 쿼리 → OR / UNION으로 데이터 유출) | A03: Injection |
| 9 | Lab | XSS — Reflected & Stored (출력 인코딩 부재) | A03: Injection (XSS) |
| 10 | Lab | IDOR / BOLA (객체 소유권 검증 부재) | API1: Broken Object Level Authorization |
| 11 | Lab | Mass Assignment (요청 바디로 권한 필드 덮어쓰기) | API3/API6: Property Level Authorization |
| 12 | Lab | SSRF (서버가 임의 URL 요청 → 내부 자원 접근) | API7: SSRF |
| 13 | Lab | Path Traversal (`../` 로 임의 파일 읽기) | A01/A05 |
| 14 | Lab | OS 커맨드 인젝션 (셸 문자열에 입력 연결) | A03: Injection |
| 15 | Lab | JWT 공격 (`alg:none` 위조 · 약한 HMAC 키 무차별 대입) | API2: Broken Authentication |
| 16 | Lab | SSTI / 표현식 인젝션 (SpEL 평가 → RCE) | A03: Injection |
| 17 | Lab | NoSQL 인젝션 (MongoDB 연산자 주입 → 인증 우회) | A03: Injection |

### 재현해서 확인한 동작 (발췌)

- **Digest 인증 재전송**: 캡처한 `Authorization` 헤더를 그대로 재사용하면
  자격증명 없이 `200 OK`. nonce 유효기간(5분) 내라면 성립합니다
- **mTLS의 "신뢰 ≠ 인가"**: truststore에 들어 있으면 CN이 전혀 다른 인증서여도 `ROLE_ADMIN`으로 통과합니다.
  응답에는 `"authenticatedAs": "totally-untrusted-intern"` 이라고 찍히는데 실질은 관리자 권한이었습니다
- **SQL 인젝션**: `UNION SELECT`로 다른 테이블(`lab_users`)의 `password` 컬럼이
  `name` 자리에 실려 유출. **같은 페이로드를 안전 버전에 던지면 리터럴로 취급되어 0건**입니다
- **UMA 러버스탬프**: 인증되지 않은 상태로 요청해 받은 티켓을
  그대로 RPT로 교환할 수 있었습니다 (소유자 승인 절차 없이 리소스 접근)

훈련용 lab은 이런 공격 표면을 만들기 위해 **실제 SQL DB(H2 / PostgreSQL / MySQL) · MongoDB ·
HTML 렌더링 · 표현식 평가를 의도적으로 도입**했습니다.
프로젝트의 나머지 부분은 인메모리 + JSON API라 원래는 이 표면이 없습니다.

### "의도적 단순화"와 "실제 결함"을 구분합니다

이 저장소는 교육용이며, 인메모리 저장소나 단일 인스턴스 가정처럼
**개념을 보여주기 위해 의도적으로 단순화한 부분**이 있습니다.
각 시나리오에서는 *근본 원인* 과 *실제 환경에서의 대응* 을 별도 항목으로 기술해,
"교재로서 단순화한 점"과 "운영이라면 반드시 막아야 하는 결함"을 가려 읽을 수 있게 했습니다.

방어 측 구현도 짝으로 두었습니다 — WebAuthn / FIDO2 패스키는 피싱 저항 로그인,
DPoP(RFC 9449)는 발신자 제약 토큰, mTLS는 상호 인증으로,
위 공격 시나리오에 대응하는 형태로 동작시킬 수 있습니다.

## 라이선스

이 레포지토리의 **소스 코드**는 [MIT 라이선스](LICENSE)로 배포됩니다.

단, `BOOK-SUMMARY.md`를 비롯한 요약 문서는 원서 *"Advanced API Security:
Securing APIs with OAuth 2.0, OpenID Connect, JWS, and JWE"* (Prabath
Siriwardena, Apress)의 내용을 학습용으로 요약·정리한 것으로, **원서의 저작권은
원저작자/출판사에 있습니다.** MIT 라이선스는 이 프로젝트가 작성한 코드에만
적용되며, 요약 문서의 원저작물 저작권에는 영향을 주지 않습니다.
