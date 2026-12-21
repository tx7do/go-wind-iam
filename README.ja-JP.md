<div align="center">

<img src="docs/brand/vortex-tile.svg" width="120" alt="GoWind IAM" />

# GoWind IAM

**go-wind ファミリーの独立した統合 ID プロバイダー：標準 OIDC / OAuth 2.0 · ゼロ改修での接続 · 完全オープンソース**

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://go.dev/)
[![OIDC](https://img.shields.io/badge/OIDC-Certified%20Flow-4B8BBE)](./docs/project_structure.md)
[![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen)](./backend)
[![Last Commit](https://img.shields.io/github/last-commit/tx7do/go-wind-iam?style=flat-square)](https://github.com/tx7do/go-wind-iam/commits/main)
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-brightgreen?style=flat-square)](https://makeapullrequest.com)

[English](./README.en-US.md) | [中文](./README.md) | **日本語**

</div>

---

`go-wind-iam` は [go-wind](https://github.com/tx7do/go-wind) エコシステムの統合 ID
プロバイダー（SSO）です。プロトコル準拠を最優先し、認可コード + PKCE フローを OIDC
仕様に厳密に沿って実装しています。ファミリー内のシステムに提供するだけでなく、
Grafana / GitLab / Jenkins などのサードパーティが改修なしでシングルサインオンに
参加できるようにします。

**完全オープンソース**（2026-12-17 以降）：クローズドソース版は存在せず、全機能を
本リポジトリに入れます。旧 Open-Core の接縫（`pkg/{license,protocol,directory,risk,branding}`）
は**モジュール式の拡張ポイント**として残り、必要に応じて実装を差し替えます。

## プロジェクトの特長

- **プロトコルそのものが製品**：認可コード + PKCE、Discovery / JWKS / UserInfo、
  リフレッシュローテーション、バックチャネルログアウト——エンドポイントは仕様パスに
  手書き実装され、サードパーティは Discovery だけで接続でき、連携コードは不要
- **IdP に求められるセキュリティ意味論**：TOTP 二段階ログイン、セッションの集中管理、
  オープンリダイレクト防御、リフレッシュトークンの使い切りローテーション。不確定な
  状態はすべて拒否（fail-closed）
- **認可を内蔵**：テナント / 組織 / ユーザー / ロール / 権限 / クライアントアプリの
  ドメインモデル一式、OPA エンジンが (path, method) ポリシースナップショットで認可し、
  ロール変更時にホットリロード、API 面とも同期
- **2 サービスは分離も統合も可能**：`core`（プロトコルエンドポイント + アイデンティティ
  ドメインコア、認証ドメインで単独稼働）と `admin`（コンソール BFF、低頻度の社内
  ネットワーク配置が可能）。単体検証は docker compose で一括起動
- **SDK ファースト**：`sdk/go/iam`（OIDC クライアント + Kratos ミドルウェア、サーバー側接続）と
  `sdk/web/iam`（PKCE SPA 接続）。いずれも契約ゴールデンテストでフィールドの逸脱を検知
- **go-wind-admin と疎結合**：admin はローカル認証を保持し、本システムへ切り替え可能（分離も統合も可）

## はじめに

- **とりあえず動かす**：[クイックスタート](#クイックスタート)へ。docker compose で依存
  一式が立ち上がり、Discovery ドキュメントが即座に応答します。
- **自社アプリを接続する**：[SDK 連携](#sdk-連携)へ。Go サーバーと SPA の両方に
  クライアントを用意しています。
- **設計の判断を知る**：[docs/iam_products_analysis.md](./docs/iam_products_analysis.md) と
  [docs/project_structure.md](./docs/project_structure.md)——ドメインモデル、認可意味論、
  接縫設計はすべてそこにあります。

## リポジトリ

| プラットフォーム | URL |
|----------|-----|
| GitHub | <https://github.com/tx7do/go-wind-iam> |
| Gitee | 同期中 |
| AtomGit | 同期中 |

## クイックスタート

### 動作環境

| ツール | バージョン |
|------|---------|
| Go | 1.26+ |
| PostgreSQL | 12+ |
| Redis | 7+ |
| Docker + Compose | 単体検証モードのみ |

### バックエンドの起動

```bash
cd backend
make build                                      # buf 生成 + ビルド
docker compose -f docker-compose.libs.yaml up -d # PostgreSQL / Redis などを起動

cd app/core/service  && go run ./cmd/server -c ./configs   # プロトコル端点 :7790
cd app/admin/service && go run ./cmd/server -c ./configs   # コンソール API :5600
```

テーブルは Ent の自動マイグレーションで作成され、既定データ（管理者 `admin` /
`Abcd@1234` を含む）は空のデータベースの初回起動時に投入されます。

確認：

```bash
curl http://localhost:7790/.well-known/openid-configuration
```

### コンソールフロントエンドの起動

```bash
cd frontend/admin
pnpm install && pnpm dev:antd    # :5888、:5600 へプロキシ
```

### SDK 連携

サーバー側（Go）：

```go
conf := iam.Config{
	Issuer:       "https://auth.example.com",
	ClientID:     "my-app",
	ClientSecret: "your-secret",
	RedirectURI:  "https://my-app.example.com/callback",
	Scopes:       []string{"openid", "profile", "email"},
}
c, err := iam.New(ctx, conf)          // 自動 Discovery + JWKS 事前取得
url, state := c.AuthURL(state)        // ログインへリダイレクト
tokens, err := c.Exchange(ctx, code, verifier)
claims, err := c.VerifyIDToken(ctx, tokens.IDToken) // ローカル JWKS 検証、再問い合わせなし
```

SPA は `@go-wind-iam/iam-sdk`（認可コード + PKCE、サイレント更新）を使用。詳細は
[sdk/README.md](./sdk/README.md)。

## アーキテクチャ概観

```
┌──────────────────────────────────────────────────────────────┐
│  接続側：ファミリー内システム（SDK 経由）・サードパーティ       │
│         （Grafana / GitLab / Jenkins）                        │
└──────┬───────────────────────────────┬───────────────────────┘
       │ OIDC プロトコル端点            │ 管理面 REST（コンソール）
┌──────▼───────────────────────────────┴───────────────────────┐
│  core（プロトコル端点 + アイデンティティドメインコア、専用ドメイン）│
│  /oauth2/v2/authorize · /token · /userinfo · /logout          │
│  /.well-known/openid-configuration · /jwks.json · ログインページ │
│  oidc_service · authn_service · identity_service              │
│  pkg/oidc（純ライブラリ）· OPA ポリシー · 監査 · Asynq          │
└──────▲───────────────────────────────────────────────────────┘
       │ gRPC（サービスディスカバリ）
┌──────┴───────────────────────────────────────────────────────┐
│  admin（コンソール BFF：テナント/ユーザー/組織/ロール/権限/アプリ）│
└──────────────────────────────────────────────────────────────┘
```

## 機能一覧

> コンソールの各リストページは、現在の絞り込み条件のまま XLSX / CSV でエクスポートできます。

### 認証プロトコルとシングルサインオン

| 機能 | 説明 |
|------|-----|
| OIDC プロバイダー | 認可コード + PKCE、Discovery / JWKS / UserInfo は仕様パスに手書き実装、ログインページ内蔵。サードパーティ（Grafana / GitLab / Jenkins）は Discovery だけで接続でき、連携コードは不要 |
| トークン端点の強化 | リフレッシュトークンの使い切りローテーション（再生でチェーン全体を失効）、DPoP-Nonce チャレンジ、mTLS 直接接続へのフォールバック |
| トークン交換 | RFC 8693 Token Exchange：検証済みの access_token を対象 audience のトークンと交換。refresh_token 交換にも対応 |
| バックチャネルログアウト | ログアウトはバックチャネル経由で全接続アプリへ通知され、集中セッションも同時に失効 |
| フェデレーションログイン | 上流 IdP：OIDC / OAuth2（GitHub / GitLab / Google などのソーシャルログイン）/ SAML 2.0 SP。コールバック検証後、アカウント照合または自動作成 |
| M2M / トークンイントロスペクション | client_credentials によるマシンツーマシントークン（sub=client_id）。RFC 7662 イントロスペクション（access/refresh 両対応）。アプリ単位のカスタムクレームを id_token / access_token に注入（プロトコル予約キーは上書きしない） |
| デバイスフロー | RFC 8628 デバイス認可フロー（スマート TV / CLI / 入力制約デバイス）：デバイスがコード取得 → 内蔵検証ページで承認 → ポーリングでトークン交換。slow_down 制御付き |
| SAML IdP（対外） | SP-Initiated SSO：アプリの saml_config_json 設定で SP 登録。AuthnRequest 検証と ACS 在冊チェック（混同防止）、RSA-SHA256 署名アサーションを自動 POST で返却。IdP メタデータは /saml/v2/metadata。IdP-Initiated（unsolicited：RelayState = SP EntityID、SPRelayState 透過）と SAML SLO 受け側（セッション無効化 + 参加者伝播、Redis 共有）に対応 |
| 動的クライアント登録 | RFC 7591 /oauth2/v2/register によるセルフサービス登録（初期アクセストークンによる門限は任意）。RFC 7592 の registration_access_token で参照 / 更新 / 削除 |
| CAS サーバー | Apereo CAS 3.0：/cas/login（内蔵ログインページのループバック）/ validate / serviceValidate / p3/serviceValidate（属性：uid、tenant_id、roles）/ proxyValidate / logout。service 許可リストは登録済みアプリを流用し、ST は 10 秒の使い切り方式 |
| ソーシャルログイン設定 + HRD | 主要 IdP（GitHub / Google / Gitee / Casdoor / Keycloak / Entra ID）のエンドポイントとマッピングをワンクリック投入。メールドメイン一致で自動ルーティング |
| プッシュ認可リクエスト | RFC 9126 PAR：クライアント認証付きで認可パラメータを先に POST し、一回限りの request_uri を取得。ブラウザは /authorize?request_uri= で継続（uri 指定時は他の query を無視し走私防止） |
| CIBA バックチャネル認可 | OpenID CIBA Core（poll 配信）：bc-authorize（login_hint でメール/電話/ユーザー名を解決）→ auth_req_id → 対象ユーザーがログイン済み確認ページで承認/拒否 → トークンエンドポイントでポーリング（pending/slow_down/expired、発行は一回限り消費でリプレイ防止） |
| シングルログアウト | OIDC Front-Channel Logout（承認済み RP へ iframe iss/sid 通知）+ Back-Channel Logout（logout_token POST）；discovery 宣言完備 |
| 署名鍵ローテーション | JWKS デュアル kid スムーズローテーション（新鍵で署名、旧鍵は検証のみ）— 旧鍵ファイル設定で有効化 |
| API トークン | Scoped 管理 API トークン：at_ プレフィックスの一回限り平文（SHA-256 保存）、scope は API path パターン（完全一致 / /* 前方一致 / * 全許可）、停止で即失効；管理画面で作成/停止/削除 |
| RADIUS サーバー | VPN / NAS / ネットワーク機器の PAP 接続：Access-Request → ローカル資格情報検証 → Access-Accept/Reject（authenticator.yaml の radius セクション、デフォルト無効、共有シークレット必須） |
| LDAP サーバー | レガシーシステムのディレクトリ接続（glauth 同型ライブラリ）：bind（uid=<username>,ou=users,<base_dn> または素ユーザー名＋プラットフォーム パスワード、匿名 browse 可）＋ search（uid/cn/mail エントリ、等値フィルタ）；書き込み操作は拒否（ldap セクション、デフォルト無効） |
| OTP 検証コードログイン | メール / 携帯番号の検証コードログイン。完全なログインステートマシン（リスク / MFA / ネットワークポリシー同一経路）。コードキャッシュの失敗カウントで総当たりを抑制 |

### ログインと本人認証

| 機能 | 説明 |
|------|-----|
| アカウント認証 | アカウント + パスワードログイン。トランザクションメールの検証コード（パスワードリセット、メール再設定など） |
| TOTP MFA | 二段階ログインチャレンジ。不確定な状態はすべて拒否（fail-closed） |
| WebAuthn / Passkey | 登録とアサーション ceremony によるパスワードレスログイン |
| ログインポリシー | 対象ユーザーの制限種別・方式・値・理由を設定するログイン制限ポリシーの管理 |
| セッション管理 | セッション集中管理。オンラインセッション一覧とセッション単位の強制ログアウトに対応 |
| ログインリスク評価 | スコア型リスクポリシー（管理画面から変更可、ホットリロード）。リスクイベント台帳を照会可能。地理速度シグナル（観測窓内の国変更）を含む |
| デバイスフィンガープリント | 永続化デバイス ID をログイン時に送信し、リスク判定の「未知デバイス」チェックはフィンガープリント優先（UA はフォールバック）。信頼デバイストークンと連動（一致時は MFA 免除） |
| 特権有効化 | JIT / PIM 方式の特権ロール必要時有効化。期限で自動失効、期限前にリマインド |
| Passkey ファーストログイン | ログインページのユーザー名不要エントリ（discoverable credential でユーザー逆引き）。署名カウンタによるクローン防止 |
| パスワードポリシー | 強度ポリシーのホットリロード。HIBP 流出パスワード検査（k-anonymity、通信失敗時は通過）。テナント単位の上書き設定 |
| IP ネットワークポリシー | ログイン入口の allow / deny CIDR（deny 一致または allow 不一致で拒否、設定読取失敗時は通過） |
| SMS MFA ファクター | SMS 認証コード二段階認証：電話番号をバインド（コード検証で登録）→ ログイン挑戦時にバインド番号へ送信 → 検証成功でトークン発行。TOTP と併用可能、SMS のみのユーザーの解除はパスワード step-up で行う |
| ログイン CAPTCHA | Cloudflare Turnstile / hCaptcha siteverify（設定駆動、有効時はパスワードログインで強制検証）；site_key はブランディング端点から配信してウィジェット描画；siteverify のネットワーク失敗は fail-open（可用性優先、総当たりはログイン制限で防御） |
| 同時セッション上限 | session.max_per_user で設定可能（ホットリロード）；上限超過時は最後にアクティブなセッションから追い出し — 拒否ではなく追い出しで、ログイン体験を優先 |
| セッションアイドルタイムアウト | session.idle_timeout で設定可能（レイジー除去、バックグラウンドスキャナ不要）；固定 TTL も絶対上限として独立に有効 |
| パスワード変更強制 | 管理者リセット（または初期パスワード）後の次回ログインで変更を強制（must_change_password フラグ + グローバルルートガード）；本人変更またはメールコード回収で解除 |
| MFA 強制ポリシー | mfa_enforcement でテナント/ロール単位に第二要素の登録を要求：未登録ユーザーのログイン応答に登録誘導フラグを付与し、グローバルルートガードが登録ページへ誘導；登録後は通常の二段階チャレンジに戻る |
| RT リプレイ検知 | リフレッシュトークンローテーション + 消費済みフィンガープリント記録：ローテーション済み RT の再提出は漏えいと判定しファミリ全体を失効（攻撃者と正規クライアントが共に再認証） |
| OIDC セッション管理 | check_session_iframe（discovery 宣言）+ セッション状態ミラークッキー：RP が隠し iframe postMessage でセッション状態をポーリング；ミラーが読めない場合は保守的に changed を返す（fail-safe） |

### 組織と認可

| 機能 | 説明 |
|------|-----|
| テナント / 組織 / ユーザー | テナント管理、組織ツリー、ユーザーと職位管理。メンバー招待（招待メール直送） |
| ロール / 権限 | ロール階層、権限グループ / 権限ポイント、メニュー、API 管理 |
| RBAC + OPA | OPA エンジンが (path, method) ポリシースナップショットで認可。ロール変更でホットリロード、API 面とも同期収束 |
| ABAC 条件絞り込み | 権限ポイントごとの条件式ポリシー（eval_order 順にマージ）。OPA への絞り込みに反映、cache_ttl による結果キャッシュ |
| ReBAC 関係タプル | 関係タプル管理。一括インポート / エクスポート、オブジェクト単位の逆引き照会 |
| 動的グループ | ルールエンジン駆動のユーザーグループ。ルール評価に応じてメンバーが自動的に出入り |
| 接続アプリ | OIDC / OAuth2 クライアント（接続アプリ）の登録と管理 |
| ユーザー拡張属性 | sys_users の JSON 属性カラム。管理画面 / API で読み書きし、アプリは必要に応じて参照（Auth0 user_metadata 相当） |
| 自分の認可アプリ | ユーザーがサードパーティアプリへの認可を自己照会・取り消し（consent 基盤） |
| ソフトデリートごみ箱 | ユーザー / ロール / テナント / アプリを集中ごみ箱で復元・完全削除。部分ユニーク索引で同名再構築の衝突を防止 |

### ディレクトリと同期

| 機能 | 説明 |
|------|-----|
| SCIM 2.0 インバウンド | RFC 7644 のユーザー / グループ端点。下流システムが SCIM 経由で ID を生成・更新・削除・照会 |
| SCIM アウトバウンド供給 | Provision Target へのプッシュ：ユーザー / グループの変更を照合付きで下流アプリへ反映（存在すれば PUT、なければ POST） |
| LDAP / AD 同期 | ディレクトリ Connector が組織とユーザーを取り込み、増分ウォーターマークで中断再開可能。同期結果は操作監査ログに記録 |
| SaaS ディレクトリ Connector | Feishu / DingTalk / 企業微信の住所録取得（テナントトークン、部署ツリー再帰、ユーザー paginating、退職・無効マッピング）。ID ソース config に `"connector":"feishu"/"dingtalk"/"wecom"` を指定するだけで接続 |

### 通知とメッセージ

| 機能 | 説明 |
|------|-----|
| 通知ドメイン | チャネル / ルーティングルール / テンプレート / ユーザー設定の 4 階層管理。イベントルールに応じて配信 |
| サイト内メッセージ | メッセージ分類、送信、受信者の既読トラッキング |
| トランザクションメール | 検証コードや招待などのシーン用メール（テンプレート描画して直送） |

### 監査とログ

| 機能 | 説明 |
|------|-----|
| 6 種類の監査ログ | ログイン / 操作 / API / データアクセス / 権限変更 / ポリシー評価を網羅。ポリシー評価ログは trace_id で障害調査に紐付け可能 |
| 監査エクスポート | 各監査リストを現在の絞り込み条件で XLSX / CSV エクスポート |

### プラットフォームとシステム

| 機能 | 説明 |
|------|-----|
| ホワイトラベル | ログインページとブランド情報のカスタマイズ。テナント単位で有効 |
| フックイベント | ドメインイベントを HTTP アクションとして外部送信。ディスパッチ履歴を永続化し、イベント種別で絞り込み照会 |
| タスクスケジューリング | Asynq 非同期タスクと周期タスク（周期ゲート）。実行ログを照会可能 |
| 辞書 / 言語 / API | データ辞書（大分類 + 小分類）、多言語管理、API 台帳管理 |
| 個人センター | 個人プロフィールと認証情報管理、パスワード変更 |
| コンソールポータル | ナビゲーションメニュー、権限コード、初期コンテキストの一括配信 |
| Terraform プロバイダー | terraform-provider-gowind：gowind_application リソースとデータソース（client_id はサーバー発行、secret は一度だけ state に保存、client_id で import） |
| 監視アラート | 指標アラートルール（定期スキャン）をメール / SMS / Webhook / サイト内メッセージの 4 チャネルへ配信。配信台帳を照会可能 |
| OIDC 統合デバッガー | アプリ単位のデバッグドロワー：サーバーが実プロトコルチェーン（コード発行 → トークン交換 → userinfo → クレーム デコード）をタイムライン表示 |

---

## GoWind ファミリーでの位置づけ

| プロジェクト | 関係 |
|------|------|
| [go-wind](https://github.com/tx7do/go-wind) | マイクロサービスカーネル：本システムはその「積み木箱」設計思想を受け継ぐ |
| [go-wind-admin](https://github.com/tx7do/go-wind-admin) | 管理画面スキャフォールド：既定はローカル認証、本システムへ切替可能（`auth.mode: external-iam`） |

## ドキュメント

索引：[docs/README.md](./docs/README.md)

| ドキュメント | 内容 |
|------|------|
| [iam_products_analysis.md](./docs/iam_products_analysis.md) | 競合分析：主要 IAM 製品のドメインモデル・認可意味論・プロトコル要点と 10 の設計示唆 |
| [project_structure.md](./docs/project_structure.md) | プロジェクト構造：位置づけ、接縫境界、リポジトリ構成、データモデル、ロードマップ |
| [backend/AGENTS.md](./backend/AGENTS.md) | バックエンド規約：レイヤリング、契約パイプライン、CRUD 手順、コミット前チェック |
| [sdk/README.md](./sdk/README.md) | SDK 規約：各言語の選定、共通契約、接続の概観 |
| [terraform-provider-gowind/README.md](./terraform-provider-gowind/README.md) | Terraform プロバイダー：GoWind 接続アプリのコード化（リソース / データソース / 使用例） |

## スクリーンショット

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/login.png" alt="ログイン" /><br/><sub>内蔵ログイン：パスワード + 連携ログイン + 信頼デバイス（30 日間）</sub></td>
    <td width="50%"><img src="docs/screenshots/mfa-challenge.png" alt="二段階認証" /><br/><sub>TOTP 二段階認証：動的コード / バックアップコード / Passkey</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/dashboard.png" alt="コンソール概覧" /><br/><sub>コンソール概覧：リソース / 直近 7 日のログイントレンドと結果分布 / 最近のログインとリスクイベント</sub></td>
    <td><img src="docs/screenshots/users.png" alt="ユーザー管理" /><br/><sub>ユーザー管理：マルチテナント組織ツリー + 作成 / 一括インポート / 招待</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/roles.png" alt="ロール管理" /><br/><sub>ロールと権限：RBAC ロール、ABAC 条件ポリシー / ReBAC タプル / 動的グループ / JIT 特権昇格</sub></td>
    <td><img src="docs/screenshots/login-audit.png" alt="ログイン監査" /><br/><sub>ログイン監査：リスクレベル / 地理・デバイス指紋 / 全量エクスポート</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/oidc-debug.png" alt="OIDC 統合デバッガー" /><br/><sub>OIDC 統合デバッガー（アプリ管理ページ）：認可コードフローをワンクリックでシミュレート（コード発行 → トークン交換 → userinfo → id_token claims）、各ステップの所要時間とプロトコルエラーを表示</sub></td>
    <td></td>
  </tr>
</table>

> その他のコンソール画面（条件ポリシー / 関係タプル / 動的グループ / JIT 特権昇格 /
> イベントフック / リスクポリシー / 定期タスク / SCIM プロビジョニング等）は
> [docs/screenshots/](./docs/screenshots/) と [docs/gap_analysis.md](./docs/gap_analysis.md) を参照。

## ロードマップ

P0–P8 は提供済み（2 サービス骨格、RBAC + OPA、OIDC プロバイダー、リフレッシュ
ローテーション + TOTP、両 SDK、バックチャネルログアウト、コンソールおよび通知・
監査ドメイン）。その後、WebAuthn/Passkey（ユーザー名不要の Passkey ファーストログインを
含む）、SAML 2.0 SP / OAuth2 フェデレーションログイン（ソーシャル設定 + HRD）、SCIM 2.0
インバウンドとアウトバウンド供給、LDAP ディレクトリ同期、ABAC 条件絞り込み / ReBAC タプル、
ログインリスク評価、ホワイトラベル、JIT 特権有効化、ソフトデリートごみ箱、監視アラート、
OTP 検証コードログイン（メール / 携帯）、M2M トークン / イントロスペクション / カスタム
クレーム、デバイスフロー（RFC 8628）、SAML IdP（対外）、動的クライアント登録
（RFC 7591/7592）、Terraform プロバイダー（terraform-provider-gowind）、CAS 3.0 サーバー、
Feishu / DingTalk / 企業微信ディレクトリ Connector、デバイスフィンガープリント（リスク判定の
未知デバイス検知）を追加。以降の候補（未定）も既存の拡張ポイント上に実装します。
詳細は [docs/README.md](./docs/README.md)。

## ライセンス

[MIT](./LICENSE)
