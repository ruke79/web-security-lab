# www-security

> 🌐 [日本語](README.md) · [한국어](README.ko.md) · [English](README.en.md)

Web セキュリティおよびペネトレーションテスト(Web Pentest)のトレーニングを目的と
したプロジェクト集のリポジトリです。

> ⚠️ **意図的に脆弱に作られた教育用プロジェクトです。** 一部のエンドポイント
> (`/api/lab/**`)は認証なしでアクセスでき、SQL インジェクション・XSS・SSRF・
> コマンドインジェクション・SSTI などの実際の攻撃が動作するように作られています。
> **必ずローカルまたは統制されたトレーニング環境でのみ実行し、公開インターネットや
> 共有サーバーには絶対にデプロイしないでください。**

## プロジェクト一覧

### [api-security-lab](api-security-lab/)

書籍 *"Advanced API Security: Securing APIs with OAuth 2.0, OpenID Connect, JWS,
and JWE"* をベースにした Spring Boot 3.4.1 / Spring Security 6.4 / Spring
Authorization Server のデモプロジェクトです。各章を独立してテスト可能な REST
エンドポイントのグループとして実装しています。

扱うトピック:

- HTTP Basic / Digest 認証
- 相互 TLS 認証(mTLS)
- WebAuthn / FIDO2 パスキー(フィッシング耐性のあるログイン)
- LLM / GenAI アプリのセキュリティ(OWASP LLM Top 10: プロンプトインジェクション等、オフライン再現)
- OAuth 2.0 認可コード(PKCE) / クライアントクレデンシャルフロー
- 送信者制約トークン (DPoP, RFC 9449)
- OAuth 2.0 プロファイル (トークンの introspection/revocation、JWT Bearer グラント)
- User-Managed Access(UMA) 2.0
- 外部 IdP 連携によるフェデレーション

詳細な実行方法と章ごとのエンドポイントマッピングは、[プロジェクトの
README](api-security-lab/README.md) を参照してください。

ペネトレーションテスト実習用にまとめた脆弱性シナリオ(再現手順、根本原因、対策)は
[VULNERABILITY-SCENARIOS.md](api-security-lab/VULNERABILITY-SCENARIOS.md) を
参照してください。

このデモのベースとなった書籍『Advanced API Security』の章ごとの詳細な要約(韓国語)は
[BOOK-SUMMARY.md](api-security-lab/BOOK-SUMMARY.md) を参照してください。

書籍第 14 章の 10 個の API セキュリティパターンをデモエンドポイントで再現する実行
ガイドは [PATTERNS.md](api-security-lab/PATTERNS.md) を参照してください。

各メカニズム・脆弱性が実務でどのように活用されるか(「状況 → 適用 → よくある
ミス」、IDOR・mTLS の掘り下げを含む)をまとめた実務活用ガイドは
[USE-CASES.md](api-security-lab/USE-CASES.md) を参照してください。

## LLM / GenAI セキュリティラボ(`claude/llm-security-lab` ブランチ)

**OWASP Top 10 for LLM Applications** を再現するラボを `api-security-lab` に追加した
開発ブランチです(まだ `main` には統合していません)。`/api/lab/llm/**` で、プロンプト
インジェクション(直接・間接/RAG)、安全でない出力処理、過剰なエージェンシー
(Excessive Agency)を、それぞれ**脆弱版と安全版のペア**で試せます。既定は決定論的な
オフラインのモックモデルなので、GPU・ネットワーク・API キーなしで攻撃を再現でき、
`APP_LAB_LLM_PROVIDER=ollama` で実際のローカルモデル(Ollama)にも切り替えられます。
詳細は[プロジェクトの README](api-security-lab/README.md) の「LLM / GenAI security lab」
セクションを参照してください。

```bash
git checkout claude/llm-security-lab
cd api-security-lab && mvn spring-boot:run
```

## 実証した脆弱性シナリオ（17件）

各シナリオは**攻撃の再現手順・根本原因・実運用での対応**をセットで記録しています。
**1〜7** は本書の各章の実装を**実際のコードに当たって導いたもの**、
**8〜17** は Web / API 攻撃の基礎を実習するために追加した
意図的に脆弱な訓練用エンドポイント（`/api/lab/**`）で、**脆弱版と安全版を並べて**提供しています。

| # | 章 | シナリオ | OWASP API Security Top 10 (2023) |
|---|---|---|---|
| 1 | Ch2 | `X-Forwarded-For` ヘッダ偽装による Rate Limit 回避 | API4: Unrestricted Resource Consumption |
| 2 | Ch3 | HTTP Digest 認証の再送（Replay）攻撃 | API2: Broken Authentication |
| 3 | Ch3 | HTTP Basic 資格情報の平文露出（ネットワーク盗聴） | API8: Security Misconfiguration |
| 4 | Ch4 | mTLS — 任意の CN に対する一律 `ROLE_ADMIN` 付与 | API5: Broken Function Level Authorization |
| 5 | Ch5 | ブローカードトークン交換での audience 無制限指定（Confused Deputy） | API5: Broken Function Level Authorization |
| 6 | Ch9/11 | 外部 IdP アサーションの任意発行 + audience 未検証による身元偽装 | API2: Broken Authentication |
| 7 | Ch10 | UMA 許可チケットの実質的な認可検証の不在（Rubber-stamp RPT） | API1: Broken Object Level Authorization |
| 8 | Lab | SQL インジェクション（文字列連結クエリ → OR / UNION でデータ流出） | A03: Injection |
| 9 | Lab | XSS — Reflected & Stored（出力エンコーディングの不在） | A03: Injection (XSS) |
| 10 | Lab | IDOR / BOLA（オブジェクト所有権の検証不在） | API1: Broken Object Level Authorization |
| 11 | Lab | Mass Assignment（リクエストボディで権限フィールドを上書き） | API3/API6: Property Level Authorization |
| 12 | Lab | SSRF（サーバが任意 URL を要求 → 内部資源へ到達） | API7: SSRF |
| 13 | Lab | Path Traversal（`../` で任意ファイル読み取り） | A01/A05 |
| 14 | Lab | OS コマンドインジェクション（シェル文字列への入力連結） | A03: Injection |
| 15 | Lab | JWT 攻撃（`alg:none` 偽造・弱い HMAC 鍵の総当たり） | API2: Broken Authentication |
| 16 | Lab | SSTI / 式インジェクション（SpEL 評価 → RCE） | A03: Injection |
| 17 | Lab | NoSQL インジェクション（MongoDB 演算子注入 → 認証回避） | A03: Injection |

### 再現して確認した挙動（抜粋）

- **Digest 認証の再送**: キャプチャした `Authorization` ヘッダをそのまま再利用すると、
  資格情報なしで `200 OK`。nonce の有効期間（5分）内であれば成立します
- **mTLS の「信頼 ≠ 認可」**: truststore に入っていれば CN が全く別の証明書でも `ROLE_ADMIN` として通ります。
  応答には `"authenticatedAs": "totally-untrusted-intern"` と出ているのに、実質は管理者権限でした
- **SQL インジェクション**: `UNION SELECT` で別テーブル（`lab_users`）の `password` 列が
  `name` の位置に載って流出。**同じペイロードを安全版に投げるとリテラルとして扱われ 0件**です
- **UMA のラバースタンプ**: 未認証のまま要求して受け取ったチケットを、
  そのまま RPT に交換できました（所有者の承認手続きを経ずにリソースへ到達）

訓練用 lab は、この種の攻撃面を作るために**実際の SQL DB（H2 / PostgreSQL / MySQL）・MongoDB・
HTML レンダリング・式評価を意図的に導入**しています。
プロジェクトの他の部分はインメモリ + JSON API のため、本来はこれらの表面を持ちません。

### 「意図的な単純化」と「実際の欠陥」を分けています

このリポジトリは教材であり、インメモリストアや単一インスタンス前提など、
**概念を示すために意図的に単純化した箇所**があります。
各シナリオでは *根本原因* と *実運用での対応* を別項目として記述し、
「教材として単純化した点」と「本番なら塞がなければならない欠陥」を読み分けられるようにしています。

防御側の実装も対にしています — WebAuthn / FIDO2 パスキーはフィッシング耐性のあるログイン、
DPoP（RFC 9449）は送信者制約トークン、mTLS は相互認証として、
上の攻撃シナリオに対応する形で動かせます。

## ライセンス

このリポジトリの**ソースコード**は [MIT ライセンス](LICENSE)で配布されます。

ただし、`BOOK-SUMMARY.md` をはじめとする要約文書は、原書 *"Advanced API Security:
Securing APIs with OAuth 2.0, OpenID Connect, JWS, and JWE"* (Prabath
Siriwardena, Apress)の内容を学習用に要約・整理したものであり、**原書の著作権は
原著者/出版社に帰属します。** MIT ライセンスはこのプロジェクトが作成したコードに
のみ適用され、要約文書における原著作物の著作権には影響しません。
