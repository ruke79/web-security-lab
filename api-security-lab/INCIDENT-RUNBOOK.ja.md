# 運用障害対応ランブック (Incident Response Runbook)

> 🌐 [한국어](INCIDENT-RUNBOOK.md) · [English](INCIDENT-RUNBOOK.en.md) · [日本語](INCIDENT-RUNBOOK.ja.md)

このドキュメントは、`api-security-lab` をローカル／訓練環境で運用する際によく遭遇する
**障害状況別の診断・復旧手順**をまとめたものです。各項目は *症状 → 原因 → 診断 → 復旧 →
予防* の順に記載しています。ここに掲載した障害の多くはこのプロジェクトで実際に発生した
ものであり、「本番環境ではどう対応するか」も併せて記載しました。

> このアプリ自体は教育用のデモです。それでも、ポート／証明書／DB／トークンといった要素は
> 実際のサービスと同じ失敗パターンを示すため、このランブックは実際のインシデント対応の
> 縮小版としても活用できます。

---

## 0. 共通診断（まず確認）

```bash
# アプリは生きているか / どのポートか
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:${APP_PORT:-19080}/api/ch2/public
ss -ltnp | grep -E "19080|8443|15432|13306|17017"     # リッスンポートの確認
# 起動ログ中の決定的な行
#   "Started ApiSecurityApplication"       -> 正常起動
#   "APPLICATION FAILED TO START"          -> 起動失敗（以下のブロックを確認）
#   "Tomcat started on port(s)"            -> リッスンポート／プロトコル
```

基本原則: **ログ中の最初の `Caused by:`** が根本原因です。その行から読んでください。

---

## 1. ポート競合 — "Port NNNN was already in use"

- **症状**: 起動に失敗し、ログに `Web server failed to start. Port 19080 was already in use.` が出力されます。
- **原因**: 19080（アプリ）または 8443（mTLS）を別のプロセスが占有しています。
- **診断**:
  ```bash
  ss -ltnp | grep -E "19080|8443"
  ```
- **復旧**: 別のポートで起動します（issuer-uri は `APP_PORT` に自動的に追従します）:
  ```bash
  APP_PORT=29080 mvn spring-boot:run
  MTLS_ENABLED=true MTLS_PORT=18443 mvn spring-boot:run
  ```
  または、占有しているプロセスを終了します。
- **予防**: 起動前のポート確認を CI／スクリプトに組み込みます。本番環境では固定ポート +
  プロセスマネージャー（systemd など）で多重起動を防止します。

---

## 2. mTLS 起動失敗 — キーストアファイルがない／パスの問題

- **症状**: `MTLS_ENABLED=true` で起動すると失敗し、`FileNotFoundException`、またはキーストアを
  temp ディレクトリで探しているログが出力されます。
- **原因**: (a) `certs/*.p12` がまだ生成されていない、または (b) Tomcat が相対パスを自身の
  作業ディレクトリ（一時フォルダー）基準で解釈している。（このプロジェクトではキーストアの
  パスを絶対パスに変換することで (b) をすでに回避しています — `MtlsSecurityConfig` を参照。）
- **診断**:
  ```bash
  ls -l certs/server-keystore.p12 certs/server-truststore.p12
  ```
- **復旧**:
  ```bash
  ./certs/generate-certs.sh          # キーストア／トラストストアを生成
  MTLS_ENABLED=true mvn spring-boot:run
  ```
- **予防**: mTLS はデフォルトで無効（`MTLS_ENABLED:false`）のため、証明書がなくてもアプリは
  起動します。本番環境ではキーストアをシークレットマネージャー／ボリュームで注入し、
  絶対パスで指定します。

---

## 3. OAuth トークン発行がすべて失敗 — `invalid_client`

- **症状**: `/oauth2/token` へのリクエストがすべて `{"error":"invalid_client"}` になります。
- **原因**: クライアントシークレットの照合に失敗しています。登録クライアントのシークレットが
  `{noop}...` なのに `PasswordEncoder` が素の BCrypt だと、`{noop}` プレフィックスを解釈
  できません。（このプロジェクトでは `DelegatingPasswordEncoder` を使用して解決しています —
  `DefaultSecurityConfig` を参照。）
- **診断**:
  ```bash
  curl -s -u demo-service-client:service-secret -X POST http://localhost:19080/oauth2/token \
    -d grant_type=client_credentials -d scope=ch7.read
  # invalid_client ならシークレット／エンコーダーの問題、200 なら正常
  ```
- **復旧**: `PasswordEncoderFactories.createDelegatingPasswordEncoder()` が使われているか確認します。
  資格情報のタイプミス（上記の表の client_id/secret）がないか確認します。
- **予防**: AS がクライアントシークレットの検証に使うエンコーダーと、保存されたシークレットの
  `{id}` プレフィックスを常に一致させてください。

---

## 4. Lab の POST が 403 — CSRF

- **症状**: `/api/...` への JSON POST が `403 Forbidden` になります。
- **原因**: 状態変更リクエストに CSRF 保護が適用されています。（このプロジェクトでは
  `/api/**` を CSRF の対象外とし、ブラウザ用のパス（`/login`、`/webauthn/**`）にのみ CSRF を
  維持しています — `DefaultCatchAllSecurityConfig` を参照。）
- **診断**: 同じリクエストを GET で、あるいは別の `/api/**` への POST で試し、403 が共通して
  発生するか確認します。
- **復旧**: `/api/**` のパスが `csrf.ignoringRequestMatchers("/api/**")` に含まれているか確認します。
- **予防**: トークン／資格情報をボディで受け取るステートレスな REST エンドポイントは CSRF の
  対象外、セッションベースのブラウザフォームは CSRF を維持、というように分離します。

---

## 5. DB 接続失敗（postgres / mysql / mongo）

- **症状**: 該当プロファイルで起動すると `Connection refused`、Hikari プールのタイムアウト、
  または Mongo の接続エラーが発生します。
- **原因**: DB コンテナが起動していない、またはホストポートが一致していません。
- **診断**:
  ```bash
  docker compose ps
  ss -ltn | grep -E "15432|13306|17017"
  ```
- **復旧**:
  ```bash
  docker compose up -d postgres   # または mysql / mongo
  SPRING_PROFILES_ACTIVE=postgres mvn spring-boot:run
  # ポートを変更した場合は、コンテナとアプリに同じ値を注入
  PG_PORT=25432 docker compose up -d postgres
  PG_PORT=25432 SPRING_PROFILES_ACTIVE=postgres mvn spring-boot:run
  ```
- **予防**: compose のヘルスチェックが `healthy` になってからアプリを起動します。1 つの環境変数が
  コンテナとアプリ双方のポートを同時に決定するように保ちます。

---

## 6. NoSQL エンドポイントが 404 — mongo プロファイルが無効

- **症状**: `/api/lab/nosqli/**` が 404 になります。
- **原因**: `NoSqlInjectionLabController` は `@Profile("mongo")` のため、mongo プロファイルでのみ
  ロードされます。デフォルト（H2）の起動では存在しません。
- **診断**: 起動ログでアクティブなプロファイルを確認します（`The following profiles are active: mongo`）。
- **復旧**:
  ```bash
  docker compose up -d mongo
  SPRING_PROFILES_ACTIVE=mongo mvn spring-boot:run
  ```
- **予防**: Mongo 専用の機能は mongo プロファイルでのみテストします。（Docker デーモンがない
  環境ではシナリオ 17 は再現できません — これは環境上の制約であり、バグではありません。）

---

## 7. `APP_PORT` 変更後のトークン検証／リダイレクト失敗

- **症状**: ポートを変更した後、JWT の `iss`（issuer）不一致、DPoP の `htu` 不一致、ch7 の
  リダイレクト URI 不一致などが発生します。
- **原因**: `app.issuer-uri` が `http://localhost:${APP_PORT}` に追従するため、トークンの iss/aud、
  DPoP の htu、リダイレクト URL がすべて新しいポート基準に変わります。
- **診断**: リクエスト URL のポートと、トークン／プルーフ／リダイレクトで使用したポートが
  同じか確認します。
- **復旧**: すべての呼び出し（ブラウザの URL、curl、code_challenge フロー）で**同じポート**を使用します。
- **予防**: ポートは `APP_PORT` の 1 か所だけで変更し、クライアント側でのハードコーディングは禁止します。

---

## 8. mTLS 証明書の期限切れ

- **症状**: 昨日まで動いていた mTLS 呼び出しが TLS ハンドシェイクの段階で失敗します。
- **原因**: クライアント／サーバー証明書の有効期限切れです。（実サービスにおける大規模障害の
  定番の原因です。）
- **診断**:
  ```bash
  openssl x509 -in certs/client-cert.pem -noout -enddate
  ```
- **復旧**: `./certs/generate-certs.sh` で再発行してから再起動します。（デモ用の証明書は有効期限が
  長く設定されています。）
- **予防**: 本番環境では **期限監視／アラート + 自動更新**（ACME／社内 CA の自動化）が必須です。
  証明書の期限切れは「静かに」近づいてくるため、残り日数をダッシュボードに表示します。

---

## 9. LLM ラボ: Ollama 接続失敗

- **症状**: `APP_LAB_LLM_PROVIDER=ollama` で起動した際、`/api/lab/llm/*` のレスポンスが
  `[ollama unavailable at http://localhost:11434 ...]` になります。
- **原因**: Ollama サーバーが起動していない、またはモデルがダウンロードされていません。
- **診断**:
  ```bash
  curl -s http://localhost:11434/api/tags      # Ollama は生きているか
  ```
- **復旧**:
  ```bash
  ollama serve
  ollama pull llama3.2
  # または単純にオフラインの mock に戻す:
  APP_LAB_LLM_PROVIDER=mock mvn spring-boot:run   # デフォルト
  ```
- **予防**: 再現／デモにはデフォルトの mock を使用します（外部依存ゼロ）。実際のモデルは任意で使用します。

---

## 10. ディスク／メモリ不足

- **症状**: `No space left on device`、または起動中にプロセスが突然終了します（OOM）。
- **原因**: `target/`・Maven キャッシュ・ログの蓄積、またはメモリ不足です。
- **診断**:
  ```bash
  df -h . ; du -sh target ~/.m2 2>/dev/null
  ```
- **復旧**:
  ```bash
  mvn clean           # または: rm -rf target
  ```
  不要なキャッシュ／ビルド成果物を削除します。メモリが不足している場合は、他の JVM／コンテナを整理します。
- **予防**: `target/` は `.gitignore` で除外しています（適用済み）。CI ではビルド後に成果物を整理します。

---

## 付録 — クイック復旧チートシート

| 症状 | 最も一般的な一次対応 |
|---|---|
| ポート使用中 | `APP_PORT=29080 mvn spring-boot:run` |
| mTLS 起動失敗 | `./certs/generate-certs.sh` を実行後に再起動 |
| `invalid_client` | クライアント資格情報／Delegating エンコーダーを確認 |
| Lab POST 403 | `/api/**` の CSRF 除外を確認 |
| DB 接続失敗 | `docker compose up -d <db>` + 同じポートの env |
| NoSQL 404 | `SPRING_PROFILES_ACTIVE=mongo` |
| Ollama 失敗 | `APP_LAB_LLM_PROVIDER=mock`（デフォルト） |
| ディスク満杯 | `mvn clean` / `rm -rf target` |

実行／再現手順は [RUNBOOK.ja.md](RUNBOOK.ja.md)、脆弱性の原因と対応は
[VULNERABILITY-SCENARIOS.ja.md](VULNERABILITY-SCENARIOS.ja.md) を参照してください。
