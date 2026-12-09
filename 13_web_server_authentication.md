# 13. Webサーバーへのログイン認証管理とセキュリティ強度・突破シナリオ

[← 前へ: 12. ファイルストレージの保護と固有の評価観点](12_file_storage_security.md) | [目次](README.md) | [次へ: 14. アプリ→DB 接続情報管理パターン比較 →](14_app_to_db_credential_management.md)

「Webサーバーへのログイン」は、実務上 **① 運用者がサーバーOS・インフラへログインする経路（SSH / Session Manager 等）** と **② ユーザー・管理者がWebアプリケーション／管理画面へログインする経路（HTTPS / フォーム / SSO / Passkey / mTLS 等）** の2つに分かれる。さらに、認証そのものが強固でも **③ ログイン後のセッション管理やアカウント復旧経路** が弱ければ容易に突破される。

本章では、それぞれの認証管理方式を網羅的に整理し、**セキュリティ強度・Pros / Cons・具体的な突破シナリオ（どう破られるか）**、および実務向けの推奨構成と評価チェックリストをまとめる。

---

## 13.1 全体像：3つの認証境界と攻撃の狙いどころ

```mermaid
flowchart TB
    OPS["運用者 / 開発者"] -->|"A. インフラ / OSログイン<br/>(SSH / SSH CA / SSM / IAP)"| OS["Webサーバー OS / コンテナ<br/>(狙い: 鍵窃取・退職者鍵残存・踏み台侵害)"]
    USR["一般ユーザー / 管理者"] -->|"B. Webアプリ / 管理画面ログイン<br/>(PW / TOTP / SSO / Passkey / mTLS)"| APP["Webサーバー / アプリ層<br/>(狙い: AiTMフィッシング・ダウングレード・復旧悪用)"]
    APP -->|"C. ログイン後のセッション維持<br/>(Cookie / JWT / Refresh Token)"| SESS["認証済みセッション<br/>(狙い: XSS・Infostealer・Pass-the-Cookie)"]
```

---

## 13.2 Part A：Webサーバー（OS / インフラ）への運用者ログイン認証

### 強度比較マトリクス

| 方式 | 強度 | フィッシング耐性 | 鍵/認証情報の漏洩耐性 | 退職者・失効管理 | 操作監査のしやすさ |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 1. SSH パスワード認証 | ★☆☆☆☆ | 低 | 極低 | 低 | 低 |
| 2. SSH 静的公開鍵（`authorized_keys`） | ★★☆☆☆ | 中 | 低〜中 | 低（放置されやすい） | 低〜中 |
| 3. SSH 公開鍵 ＋ 踏み台 ＋ MFA（TOTP） | ★★★☆☆ | 中 | 中 | 中 | 中 |
| 4. SSH 証明書認証（CA発行・短寿命） | ★★★★☆ | 高（IdP依存） | 高（数時間で失効） | 高（中央管理） | 高 |
| 5. ハードウェアキー SSH（FIDO2 `ed25519-sk`） | ★★★★☆ | 高 | 極高（物理抽出不可） | 中（鍵自体は静的） | 中 |
| 6. クラウド Session Manager（SSM / IAP）＋ IdP SSO ＋ JIT | ★★★★★ | 極高（Passkey併用） | 極高（SSHポート不要） | 極高（即時剥奪） | 極高（自動録画/記録） |

---

### A-1. SSH パスワード認証（強度: ★☆☆☆☆）
- **仕組み**: OSのユーザー名とパスワードでSSHログインする。
- **Pros**:
  - 追加基盤やクライアント側の鍵準備が一切不要で、初期設定が最も簡単。
- **Cons**:
  - インターネット公開時は秒単位で総当たり攻撃の標的になる。本番サーバーでは原則禁止。
- **破られてしまうシナリオ**:
  - SSHポート（22番）が公開されており、辞書攻撃・クレデンシャルスタッフィングで突破される。
  - パスワードの使い回しや、ドキュメント・チャット・IaCコードへの平文記載から漏洩する。

### A-2. SSH 静的公開鍵認証（`authorized_keys` 管理）（強度: ★★☆☆☆）
- **仕組み**: 運用者端末の秘密鍵と、サーバー側の `~/.ssh/authorized_keys` に登録した公開鍵で認証する。
- **Pros**:
  - パスワード総当たりを完全に無効化できる。OpenSSH標準機能のみで動作する。
- **Cons**:
  - 鍵に有効期限がなく、サーバー台数が増えると「誰の鍵がどのサーバーに残っているか」の棚卸しが破綻（Key Sprawl）しやすい。
- **破られてしまうシナリオ**:
  - 運用者PCがマルウェア感染し、パスフレーズなし（または弱いパスフレーズ）の `~/.ssh/id_ed25519` をそのまま窃取される。
  - 退職者・業務委託終了者の公開鍵が一部サーバーの `authorized_keys` に残り続け、後から不正ログインされる。
  - `ssh -A`（Agent Forwarding）で踏み台経由ログインした際、侵害された踏み台の `root` に SSH エージェントソケットを悪用され、本番Webサーバーへ横展開される（代わりに `ProxyJump` / `-J` を使うべき）。

### A-3. SSH 公開鍵 ＋ 踏み台サーバー（Bastion）＋ MFA（TOTP等）（強度: ★★★☆☆）
- **仕組み**: Webサーバーをプライベートサブネットに閉じ、踏み台サーバー経由の接続のみ許可する。踏み台側で PAM モジュール等により公開鍵＋TOTP（認証アプリ）を要求する。
- **Pros**:
  - 秘密鍵が漏洩してもMFAの壁が残る。インターネットからの攻撃面を踏み台に集約できる。
- **Cons**:
  - 踏み台自体が単一障害点かつ最優先の攻撃対象になる。操作ログの改ざん不能な記録には別途セッション記録基盤が必要。
- **破られてしまうシナリオ**:
  - 踏み台サーバーのOS・OpenSSH脆弱性を突かれて踏み台が乗っ取られ、内部ネットワークへ横展開される。
  - OpenSSH の `AuthenticationMethods` 設定不備により、非対話コマンド実行やポートフォワーディングで PAM の MFA がバイパスされる。

### A-4. SSH 証明書認証（SSH CA による短寿命証明書）（強度: ★★★★☆）
- **仕組み**: HashiCorp Vault、Teleport、Smallstep、Tailscale SSH 等を使い、IdP（SSO＋MFA）で認証した運用者に対して有効期限が数十分〜数時間の**短寿命 SSH 証明書**を発行する。
- **Pros**:
  - サーバー側は `TrustedUserCAKeys` に CA 公開鍵を1つ置くだけで済み、`authorized_keys` の配布・削除運用が不要。
  - 証明書が短時間で自動失効するため、退職者や鍵漏洩時の被害ウィンドウを極小化できる。
- **Cons**:
  - CA・認証ブローカー基盤の構築と高可用性運用が必要。
- **破られてしまうシナリオ**:
  - 証明書発行元の IdP アカウントが AiTM フィッシング等で乗っ取られ、攻撃者が正規フローで短寿命証明書を発行する。
  - CA の署名用秘密鍵自体が漏洩し、任意のプリンシパル（`root` 等）の証明書を攻撃者が自由に偽造できる状態になる。

### A-5. ハードウェアセキュリティキー SSH（FIDO2 / YubiKey `ed25519-sk`）（強度: ★★★★☆）
- **仕組み**: OpenSSH 8.2以降の FIDO2 対応鍵（`ed25519-sk` / `ecdsa-sk`）を使用し、秘密鍵をハードウェアトークン内に閉じ込め、ログイン時に物理タッチ（＋PIN）を必須にする。
- **Pros**:
  - PCがマルウェア感染しても秘密鍵そのものをファイルとして抽出できない。物理的プレゼンス確認によりバックグラウンドでの無断ログインを防げる。
- **Cons**:
  - 物理デバイスの配布・予備キー管理・紛失時リカバリの運用コストがかかる。公開鍵自体は静的なため、失効管理には SSH CA との併用が望ましい。
- **破られてしまうシナリオ**:
  - 運用者PCが RAT（遠隔操作マルウェア）に感染しており、運用者が物理タッチして確立した既存の SSH セッション（`ControlMaster` 多重化ソケット等）に便乗して悪意あるコマンドを注入される。

### A-6. クラウド Session Manager（AWS SSM / GCP IAP / Azure Bastion）＋ IdP SSO ＋ JIT承認（強度: ★★★★★）
- **仕組み**: Webサーバーの SSH ポート（22番）を完全に閉じ、クラウドのエージェント／プロキシ経由で IAM＋IdP（Passkey/MFA強制）＋一時的権限昇格（JIT）を通して接続する。すべての入出力ログはクラウド側の不変ログ基盤へ自動記録される。
- **Pros**:
  - インバウンドポートゼロ（外部からのSSH攻撃面を消滅）、SSH鍵管理不要、セッション録画・コマンド監査が標準で可能、退職時はIdP停止で即時遮断。
- **Cons**:
  - クラウドベンダー固有機能への依存。エージェント障害やネットワーク分断時の緊急アクセス手順（Break-Glass）の設計が必要。
- **破られてしまうシナリオ**:
  - `ssm:StartSession` 等の接続権限が広範な IAM ロールや開発者全員に常時付与されており、開発者PCから漏洩したクラウド一時認証情報（STSトークン等）を使って直接ログインされる。

> **最強の運用原則（ログインレス設計）**: 現代のWebサーバー運用では、そもそも**「人間が本番Webサーバーにログインする必要をなくす（Immutable Infrastructure：コンテナ再デプロイ、設定のIaC化、ログ・メトリクスの外部集約）」**ことが最も強固な防御となる。

### 具体例1：OpenSSH サーバー（`sshd_config`）の堅牢化設定例

```ini
# /etc/ssh/sshd_config.d/99-hardening.conf
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2

# SSH CA を使う場合（静的 authorized_keys を廃止して短寿命証明書のみ許可）
TrustedUserCAKeys /etc/ssh/ca_user_key.pub
AuthorizedKeysFile none
```

---

## 13.3 Part B：Webサーバー（Webアプリ / 管理画面）へのログイン認証

### 強度比較マトリクス

| 方式 | 強度 | フィッシング耐性 | 実装・運用負荷 | 主な適用先 |
| :--- | :---: | :---: | :---: | :--- |
| 1. ID + パスワード単体 | ★☆☆☆☆ | なし | 低 | 機微性の低い一般サイト（単独利用は非推奨） |
| 2. メールマジックリンク / メールOTP | ★★☆☆☆ | なし | 低〜中 | 一般ユーザー向けパスワードレス |
| 3. パスワード ＋ SMS / 音声 OTP | ★★☆☆☆ | なし | 中 | レガシー2FA（金融・管理画面は非推奨） |
| 4. パスワード ＋ TOTP（認証アプリ） | ★★★☆☆ | **なし（AiTMに弱い）** | 中 | 一般サービス標準の2FA |
| 5. パスワード ＋ Push MFA（Number Matching） | ★★★☆☆〜★★★★☆ | 低〜中（AiTMに弱い） | 高 | 企業向けIdP（Entra ID / Okta 等） |
| 6. SSO（OIDC / OAuth 2.0 / SAML） | ★★★★☆ | IdP側の方式に依存 | 中 | 社内アプリ・B2B SaaS・ソーシャルログイン |
| 7. Passkey（FIDO2 / WebAuthn） | ★★★★★ | **極めて高い（オリジン結合）** | 中〜高 | 一般ユーザー〜高機微管理画面まで推奨 |
| 8. クライアント証明書（mTLS） | ★★★★☆〜★★★★★ | **極めて高い** | 高（PKI運用） | 社内管理画面・B2B API・会社支給端末限定 |

---

### B-1. ID + パスワード単体（Basic認証 / フォーム認証）（強度: ★☆☆☆☆）
- **仕組み**: ユーザーIDとパスワードを送信し、サーバー側のソルト付き強ハッシュ（Argon2id / scrypt / bcrypt）と照合する。
- **Pros**: 端末やアプリを問わず誰でも利用でき、実装が単純。
- **Cons**: ユーザーによる弱いパスワード設定・他サイトとの使い回しを根本的に防げない。
- **破られてしまうシナリオ**:
  - **クレデンシャルスタッフィング**: 他サービスから流出したID/パスワードリストを自動試行される。
  - **フィッシング**: 偽ログインページに入力させてそのまま奪取される。
  - **パスワードスプレー**: 多数のアカウントに対し定番パスワードを1〜2回ずつ試し、アカウントロックを回避して突破される。

### B-2. パスワードレス：メールマジックリンク / メールOTP（強度: ★★☆☆☆）
- **仕組み**: 登録メールアドレスにワンタイムURLまたは6桁コードを送信し、クリック／入力で認証する。
- **Pros**: アプリ側でパスワードを保持しないため、使い回しやDB流出時のパスワード悪用リスクが消える。
- **Cons**: 強度が**ユーザーのメールアカウントのセキュリティに100%依存**する。企業メールのリンク事前スキャン機能（Safe Links等）がワンタイムURLを自動消費してしまう運用トラブルも起きやすい。
- **破られてしまうシナリオ**:
  - ユーザーのメールアカウント自体が乗っ取られ、任意の連携サービスへログインされる。
  - ロック画面のメール通知プレビューにOTPが表示され、物理的に覗き見られる。
  - フィッシングサイトにメールOTPを入力させられる（AiTM）。

### B-3. ID + パスワード ＋ SMS / 音声 OTP（強度: ★★☆☆☆）
- **仕組み**: パスワード認証後、携帯電話番号宛にSMSでワンタイムコードを送信して入力させる。
- **Pros**: 専用アプリ不要で一般ユーザーへの導入ハードルが低い。
- **Cons**: 通信キャリア依存の攻撃面が増え、NIST SP 800-63B 等でも高保証レベルでは非推奨。
- **破られてしまうシナリオ**:
  - **SIMスワップ攻撃**: 攻撃者が通信キャリアを騙して被害者の電話番号を自分のSIMへ移行し、SMSを横取りする。
  - **AiTM フィッシング**: リバースプロキシ型の偽サイト（Evilginx等）が本物サイトへリアルタイム中継し、パスワード＋SMSコードを通過させてセッションCookieを奪う。
  - 国際通信網（SS7）の悪用や、スマホのSMS転送機能悪用による傍受。

### B-4. ID + パスワード ＋ TOTP（認証アプリ：Google Authenticator 等）（強度: ★★★☆☆）
- **仕組み**: 事前共有したシークレットと現在時刻から30秒ごとに生成される6桁コード（RFC 6238）を照合する。
- **Pros**: SIMスワップの影響を受けずオフラインで動作し、標準仕様で導入しやすい。
- **Cons**: **フィッシング耐性がない**。端末故障・機種変更時のリカバリコード管理が弱点になりやすい。
- **破られてしまうシナリオ**:
  - **AiTM（中間者）フィッシング**: 偽サイトがパスワードと6桁TOTPをリアルタイムで本物サイトへ転送し、認証完了後の**セッションCookieを奪取**する（現在最も多発しているMFA突破手口）。
  - 登録時のQRコード（シークレット）のスクリーンショットがクラウドストレージ等から漏洩し、攻撃者が同じTOTPを生成できるようになる。
  - 端末紛失を装ったサポート窓口へのソーシャルエンジニアリングでMFAを解除される。

### B-5. ID + パスワード ＋ プッシュ通知 MFA（Number Matching あり）（強度: ★★★☆☆〜★★★★☆）
- **仕組み**: ログイン時にスマホアプリへプッシュ通知を送り、画面に表示された2桁の数字をスマホ側で入力（Number Matching）して承認する。
- **Pros**: コード手入力よりUXが良く、Number Matching により「癖で承認を押してしまう」誤操作を大幅に減らせる。
- **Cons**: 専用アプリ・IdP基盤が必要。攻撃者が画面の数字をリアルタイム中継すれば突破される。
- **破られてしまうシナリオ**:
  - **MFA疲労攻撃（MFA Fatigue / Bombing）**: （Number Matching なしの場合）深夜等に大量の承認通知を送り続け、根負けしたユーザーに承認を押させる。
  - **AiTM フィッシング**: 偽サイトが本物から得た2桁の数字を被害者画面にそのまま表示し、スマホで承認させてセッションを奪う。

### B-6. SSO（OIDC / OAuth 2.0 / SAML）による外部 IdP 連携（強度: ★★★★☆ ※IdP依存）
- **仕組み**: 認証を外部 IdP（Microsoft Entra ID、Okta、Google Workspace 等）に委譲し、署名済みIDトークン／SAMLアサーションを検証する。
- **Pros**: アプリ側からパスワード管理を排除でき、退職時はIdP側で全アプリ一括遮断が可能。条件付きアクセス（端末準拠・IP・リスクベース認証）を統一適用できる。
- **Cons**: **IdPが単一障害点かつ最大標的**になる。OIDC / SAML の検証実装ミスが全ユーザー乗っ取りに直結する。
- **破られてしまうシナリオ**:
  - **プロトコル実装不備**: SAML の XML Signature Wrapping、OIDC の `state` / `nonce` / `iss` / `aud` 検証漏れ、Open Redirect 経由の認可コード窃取。
  - **IdP側の認証強度不足**: IdP側がパスワード＋TOTP止まりだと、AiTMでIdPを突破されて連携全アプリへ侵入される。

### B-7. Passkey（FIDO2 / WebAuthn：生体認証・ハードウェアキー）（強度: ★★★★★）
- **仕組み**: 公開鍵暗号を用い、サーバーのチャレンジを端末内の安全領域（Secure Enclave / TPM / YubiKey）の秘密鍵で署名する。署名対象に**TLSオリジン（RP ID / ドメイン）が強制的に含まれる**。
- **Pros**:
  - **真のフィッシング耐性**: 偽ドメインではブラウザが署名を拒否するため、AiTMプロキシでも突破不能。
  - サーバー側に秘密情報を持たないため、DBが流出しても攻撃者がログインに悪用できない。UXも高速。
- **Cons**: 複数プラットフォーム間の同期パスキー管理や、全端末紛失時の安全なアカウント復旧フローの設計が難しい。
- **破られてしまうシナリオ**:
  - **ダウングレード攻撃（最も現実的）**: Passkey を登録しているのに、同じアカウントで「パスワード＋SMS」や「メールリセット」などの弱い代替経路が残っており、攻撃者がそちらへ誘導して突破する。
  - **同期先クラウドアカウントの侵害**: Apple Account / Google アカウント同期型パスキーの場合、そのクラウドアカウント自体が乗っ取られるとパスキーごと複製される（高機微管理画面では YubiKey 等の**デバイスバウンド／ハードウェア固定キー**を強制することで防御可能）。
  - **ログイン後の端末侵害**: Passkey で正規ログインした後のブラウザから Infostealer がセッションCookieを抜き取る。

### B-8. クライアント証明書（mTLS：相互TLS認証）（強度: ★★★★☆〜★★★★★）
- **仕組み**: TLSハンドシェイク時にクライアント側もX.509証明書を提示し、Webサーバー／リバースプロキシ（Nginx、ALB、Cloudflare 等）で検証する。
- **Pros**: アプリ層へ到達する前にTLS層で不正リクエストを遮断できる（アプリの認証バグやフィッシングにも極めて強い）。MDM配布と組み合わせれば「会社管理端末のみ」に限定可能。
- **Cons**: プライベートCA・証明書配布・ローテーション・失効（CRL / OCSP）の運用負荷が非常に高い。一般コンシューマー向けには不向き。
- **破られてしまうシナリオ**:
  - クライアント証明書（`.p12` / `.pfx`）がエクスポート可能な形でPCに保存されており、マルウェアや内部不正で別端末へコピーされる（TPM / Secure Enclave にエクスポート不可で格納すれば防御可能）。
  - 紛失端末の証明書を失効させたのに、Webサーバー側の CRL 更新・OCSP 検証が機能しておらず、失効済み証明書でログインできてしまう。

### 具体例2：Nginx での mTLS（クライアント証明書検証）と安全な Cookie 属性

```nginx
server {
    listen 443 ssl;
    server_name admin.example.com;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate     /etc/nginx/certs/server.crt;
    ssl_certificate_key /etc/nginx/certs/server.key;

    # クライアント証明書（mTLS）の必須検証＋失効リスト（CRL）チェック
    ssl_client_certificate /etc/nginx/certs/internal-client-ca.crt;
    ssl_crl                /etc/nginx/certs/internal-client-ca.crl;
    ssl_verify_client      on;
    ssl_verify_depth       2;

    location / {
        proxy_pass http://admin-app:8080;
        proxy_set_header X-Client-Cert-DN $ssl_client_s_dn;
        # アプリが発行するCookieに安全属性を強制（アプリ側設定と二重化）
        proxy_cookie_flags ~ secure httponly samesite=lax;
    }
}
```

---

## 13.4 Zero Trust（ゼロトラスト）の観点と ZTNA / IAP 構成

従来の「社内ネットワークや VPN に入れば安全（境界防御）」という前提を捨て、**「ネットワーク位置を一切信用せず、すべてのログイン・リクエストごとに『誰が（Identity）』『どの端末から（Device Posture）』『どの文脈で（Context）』アクセスしているかを検証し、最小権限で接続させる」**のが Zero Trust Architecture（NIST SP 800-207）の考え方である。

### 従来の VPN 型と Zero Trust（ZTNA / IAP）型の違い

```mermaid
flowchart LR
    USER["ユーザー ＋ 端末<br/>(Passkey / MDM / EDR)"] -->|"HTTPS / Tunnel"| PEP["Zero Trust プロキシ (PEP)<br/>Cloudflare Access / GCP IAP<br/>AWS Verified Access / Teleport"]
    PEP <-->|"毎回検証<br/>(ユーザー + 端末状態 + リスク)"| PDP["ポリシーエンジン (PDP)<br/>IdP + MDM + EDR"]
    PEP -->|"オリジン保護<br/>(mTLS / Tunnel / 閉域)<br/>直接到達は完全遮断"| WEB["Webサーバー / 管理画面<br/>(単一リソースのみ許可)"]
```

| 観点 | 従来の境界防御（VPN / IP制限） | Zero Trust（ZTNA / Identity-Aware Proxy） |
| :--- | :--- | :--- |
| **暗黙の信頼** | VPN 接続後は社内ネットワーク内を広く信頼（横展開されやすい） | ネットワーク位置を信用しない。**アプリ・サーバー単位で都度認可** |
| **検証要素** | 主に「誰か（ID/PW/MFA）」＋「送信元IP」 | **Identity（フィッシング耐性MFA）＋ Device Posture（MDM・EDR・OS最新・暗号化）＋ 文脈（場所・異常検知）** |
| **検証タイミング** | ログイン時のみ（長寿命セッションになりやすい） | **継続的検証（Continuous Access Evaluation）**：端末状態劣化やリスク上昇で既存セッションを即時遮断 |
| **サーバー露出** | Webサーバーや踏み台のIPが外部公開されやすい | Outbound Tunnel や PrivateLink により**Webサーバーのインバウンドポートをゼロ化**可能 |

### Zero Trust（ZTNA / IAP）構成の Pros / Cons / 破られてしまうシナリオ
- **Pros**:
  - VPN 装置自体の脆弱性（近年多発しているエッジ機器のゼロデイ攻撃）による社内ネットワーク全体侵害を回避できる。
  - 攻撃者がフィッシングや認証情報窃取に成功しても、**会社管理端末（MDM/クライアント証明書/デバイスバインドキー）を満たさない限りログインできない**。
  - アプリ改修なしで既存Webサーバーの前に統一的な認証・認可・監査ログを挟める。
- **Cons**:
  - IdP・MDM・EDR・プロキシの統合設計が必要になり、初期導入と例外運用（社外パートナーやBYOD端末の扱い）の設計負荷が高い。
  - IdP や ZTNA 基盤の障害時に全管理画面・社内Webへアクセスできなくなるため、緊急アクセス（Break-Glass）設計が必須。
- **Zero Trust でも破られてしまうシナリオ**:
  - **オリジン直接到達（Origin Bypass）**: ZTNA / IAP の背後にいる Web サーバーのパブリックIPが閉じておらず、攻撃者がプロキシを迂回して直接アクセスできてしまう（**対策**: オリジン側で Tunnel 化、PrivateLink、またはプロキシとの mTLS / 署名JWT検証を必須化する）。
  - **正規の管理端末自体の乗っ取り**: 会社支給のMDM管理端末がゼロデイやブラウザ拡張・Infostealerに侵害された場合、「正規ユーザー × 正規端末」の条件をすべて満たした状態で操作・セッション窃取される（**対策**: EDR＋最小権限＋重要操作の Step-up 認証＋異常行動検知）。
  - **IdP / ポリシーエンジン（PDP）の侵害・設定不備**: 認証の中枢である IdP の特権管理者アカウントが奪われる、あるいは条件付きアクセスの「除外グループ」に運用アカウントが放置されており、そこから全Webサーバーへ突破される。
  - **端末ポスチャ評価の遅延（ラグ）**: 端末が非準拠（マルウェア検知・MDM解除）になってから IdP へ状態が同期されるまでの数分〜数十分の隙を突かれる。

---

## 13.5 Part C：認証「後」の盲点（セッション管理と復旧経路）

どれほど強固な認証（Passkey や mTLS）を導入しても、**ログイン後のセッション維持**や**アカウント復旧フロー**が弱ければ、そこが最小抵抗経路（最も破りやすい穴）になる。

### 1. セッション管理方式の比較（Cookie Session vs JWT）

| 方式 | Pros | Cons | 破られてしまうシナリオ |
| :--- | :--- | :--- | :--- |
| **サーバー側セッション（Cookie）** | ・サーバー側で**即時失効（強制ログアウト）**が可能<br/>・クライアントに機微情報を載せない | ・スケール時に Redis 等のセッションストア共有が必要 | ・`HttpOnly` 未設定 → **XSS** で `document.cookie` を窃取<br/>・`SameSite` 未設定 → **CSRF** で不正操作<br/>・ログイン後にセッションIDを再生成しない → **セッション固定攻撃**<br/>・**Infostealer** がブラウザの Cookie DB を丸ごと窃取（Pass-the-Cookie） |
| **JWT（Stateless Access Token）** | ・サーバー側で状態を持たず、マイクロサービス間で検証しやすい | ・**有効期限が切れるまで原則失効できない**<br/>・ペイロードは暗号化ではなく Base64（誰でも読める） | ・`localStorage` 保存 → **XSS** で即座に盗まれ期限切れまで悪用される<br/>・署名アルゴリズム検証ミス（`alg: none` や RS256→HS256 混同）によるトークン偽造<br/>・長寿命 Refresh Token にローテーション＋再利用検知（Reuse Detection）がなく漏洩に気づけない |

### 2. 認証を迂回して破られる2大盲点
- **アカウント復旧・ダウングレード経路**:
  - Passkey や MFA を設定しているアカウントでも、「パスワードを忘れた方はこちら（メール1通でリセット）」や「サポート窓口への電話・チャットでの本人確認」が弱いと、攻撃者はそこを突いて MFA を無効化する。
  - **対策**: 高機微アカウントでは弱い認証方式を無効化し、復旧時にも複数要素の確認・待機期間・既存端末への即時通知を組み合わせる。
- **端末侵害（Infostealer / Pass-the-Cookie）**:
  - ユーザーが正規にログインした後のブラウザからセッションCookieを丸ごと盗まれると、Passkey であっても乗っ取られる。
  - **対策**: 管理画面のセッション有効期限を短く（絶対期限＋アイドル期限）設定し、重要操作（権限変更・エクスポート・鍵作成）では**再認証（Step-up Authentication）**を必須化する。あわせて EDR 導入や、ブラウザのデバイスバインドセッション（DBSC 等）の活用を検討する。

---

## 13.6 環境別（オンプレミス / AWS / Google Cloud / Azure）の実現方法

同じ認証方式でも、オンプレミスかクラウド（AWS / Google Cloud / Azure）かによって採用すべきネイティブ機能・OSSの組み合わせが異なる。以下に **OSログイン・Webアプリログイン・Zero Trust（ZTNA/IAP）** ごとの具体的な実現方法を整理する。

### 1. Webサーバー（OS / インフラ）への運用者ログイン

| 認証方式 | オンプレミス | AWS | Google Cloud | Microsoft Azure |
| :--- | :--- | :--- | :--- | :--- |
| **SSH パスワード / 静的公開鍵（レガシー）** | OpenSSH（`sshd_config` でパスワード禁止、Ansible等で鍵配布） | EC2 Key Pair（**本番では廃止推奨**、作成時にキーペア無し指定） | メタデータSSH鍵（**OS Login 有効化で無効化推奨**） | VMローカルSSH鍵 / パスワード（**Entra ID ログイン移行推奨**） |
| **踏み台（Bastion）＋ MFA** | 専用Bastionホスト＋`libpam-google-authenticator` / Duo Unix＋`ProxyJump` | 踏み台EC2＋MFA（ただし後述のSSMが上位互換） | 踏み台GCE＋OS Login 2FA | **Azure Bastion**（マネージド踏み台・ブラウザ/ネイティブクライアント経由） |
| **SSH 証明書認証（短寿命CA）** | **HashiCorp Vault SSH Secrets Engine** / **Smallstep (`step-ca`)** / **Teleport** / **FreeIPA** | **EC2 Instance Connect**（60秒使い捨て公開鍵をIAM認可で注入）/ Vault / Teleport | **OS Login**（IAM権限に紐づく短寿命SSH鍵管理＋2FA強制） | **Microsoft Entra ID login for Linux/Windows VMs**（AADSSHLogin拡張＋短寿命証明書） |
| **FIDO2 ハードウェアキー SSH** | OpenSSH 8.2+（`ed25519-sk`）＋上記CA基盤 / Teleport | OpenSSH `ed25519-sk` ＋ EC2 Instance Connect / Teleport | OS Login ＋ セキュリティキー（FIDO2） | Entra ID FIDO2 セキュリティキー認証 ＋ Entra ID VMログイン |
| **ポートレス Session Manager ＋ IdP SSO ＋ JIT** | **Teleport** / **HashiCorp Boundary** / **Tailscale SSH**（Outbound接続でポート22閉鎖＋セッション録画＋申請承認） | **AWS Systems Manager (SSM) Session Manager** ＋ **IAM Identity Center** ＋ JIT承認（S3/CloudWatchへ操作ログ自動保存） | **Identity-Aware Proxy (IAP) TCP Forwarding** ＋ **OS Login** ＋ **Privileged Access Manager (PAM)** でJIT付与 | **Azure Bastion** ＋ **Microsoft Entra ID** ＋ **Entra PIM（Privileged Identity Management）** で承認制JIT昇格 |

### 2. Webサーバー（Webアプリ / 管理画面）へのログイン認証

| 認証方式 | オンプレミス | AWS | Google Cloud | Microsoft Azure |
| :--- | :--- | :--- | :--- | :--- |
| **ID+PW / TOTP / Passkey（一般ユーザー向け）** | **Keycloak** / **Authentik** / **Authelia**（WebAuthn/Passkey・TOTP・OIDC対応のOSS IdP） | **Amazon Cognito**（Passkey/WebAuthn・TOTP・メールOTP・マネージドログイン対応） | **Identity Platform（Firebase Authentication）**（TOTP/SMS MFA・OIDC・SAML対応） | **Microsoft Entra External ID**（B2C向け・Passkey/MFA/条件付きアクセス対応） |
| **SSO（OIDC / SAML）＋ 社内IdP** | **Keycloak** / **Active Directory + AD FS**（または外部SaaS IdP：Okta / Entra ID 連携） | **IAM Identity Center** または **ALB ネイティブ OIDC/Cognito 認証**（アプリ前でSSO強制） | **Cloud Identity / Google Workspace** ＋ **IAP**（アプリ前でGoogle/外部IdP認証強制） | **Microsoft Entra ID**（App Service Easy Auth / Entra SSO でアプリ前認証） |
| **Push MFA（Number Matching）** | Okta / Entra ID / Duo / Keycloak＋外部Pushプロバイダ連携 | IAM Identity Center（外部IdP連携でPush/Passkey強制） | Google Workspace（Google Prompt / Passkey） | **Microsoft Entra ID + Microsoft Authenticator**（Number Matching 既定有効） |
| **クライアント証明書（mTLS）** | **Nginx / HAProxy / Envoy** ＋ 内部PKI（**EJBCA** / **AD CS** / `step-ca`）＋ CRL/OCSP | **ALB Mutual TLS（mTLS）** または **API Gateway mTLS** ＋ **AWS Private CA**（Trust Store で検証） | **Cloud Load Balancing Mutual TLS** ＋ **Certificate Authority Service (CAS)** | **Azure Application Gateway mTLS** / **API Management mTLS** ＋ **Azure Key Vault** / プライベートCA |

### 3. Zero Trust（ZTNA / IAP / 端末ポスチャ / オリジン保護）

| 要素 | オンプレミス | AWS | Google Cloud | Microsoft Azure |
| :--- | :--- | :--- | :--- | :--- |
| **ZTNA / IAP プロキシ（PEP）** | **Cloudflare Access** / **Teleport** / **Pomerium** / **Tailscale** | **AWS Verified Access**（アプリ単位のZero Trustプロキシ） | **Identity-Aware Proxy (IAP)**（HTTPS Load Balancer 前段で検証） | **Microsoft Entra Private Access** / **Entra Application Proxy** |
| **端末ポスチャ評価（PDP）** | MDM（Jamf / Intune / Kandji）＋ EDR（CrowdStrike等）を ZTNA プロキシへ連携 | Verified Access の **Device Trust プロバイダ**（CrowdStrike / Jamf / JumpCloud等）と Cedar ポリシーで評価 | **Chrome Enterprise Premium（旧 BeyondCorp Enterprise）** ＋ **Access Context Manager** ＋ Endpoint Verification | **Microsoft Entra Conditional Access** ＋ **Microsoft Intune**（準拠端末・Defender for Endpoint リスク評価） |
| **オリジン直接到達（Origin Bypass）の遮断** | **Cloudflare Tunnel (`cloudflared`)** 等の Outbound トンネルでファイアウォール着信ポートゼロ化 | Webサーバーをプライベートサブネット配置し、SGで **Verified Access / 内部ALB からのみ** 許可＋署名JWT検証 | VPC Firewall で IAP レンジ（`35.235.240.0/20`）または LB からのみ許可＋アプリ側で **IAP 署名JWTヘッダ** を検証 | **Entra Private Network Connector**（外向き443のみ）によりオンプレ／VNetへの着信ポートを完全閉鎖 |
| **セッションストア・鍵保護** | Redis Sentinel/Cluster（TLS＋ACL）＋ HSM / HashiCorp Vault | Amazon ElastiCache（暗号化＋RBAC）＋ **AWS KMS / Secrets Manager** | Memorystore for Redis（AUTH＋TLS）＋ **Cloud KMS / Secret Manager** | Azure Cache for Redis（Entra認証＋TLS）＋ **Azure Key Vault / Managed HSM** |

### 4. 環境選定時の実務ポイント
- **オンプレミス／ハイブリッド環境**: クラウド固有の SSM / IAP が使えないオンプレWebサーバーでも、**Outbound Tunnel 型（Cloudflare Tunnel / Teleport / Entra Private Network Connector / AWS SSM Hybrid Activations）**を採用すれば、ルーター・FWにインバウンドポートを一切開けずにクラウド同等の Zero Trust 構成を実現できる。
- **マルチクラウド環境**: クラウドごとに認証基盤をバラバラにせず、**1つの社内 IdP（Entra ID / Okta / Google Workspace 等）を信頼の基点（Single Source of Truth）**に統一し、AWS IAM Identity Center・GCP Cloud Identity・Azure Entra ID・オンプレ（Teleport/Keycloak）へフェデレーションするのが、退職者即時遮断と監査の一貫性の面で最も安全である。

---

## 13.7 用途別の推奨構成まとめ

| 対象 | 推奨する認証管理構成 | 避けるべきアンチパターン |
| :--- | :--- | :--- |
| **本番Webサーバー OSログイン** | 原則「ログイン不要（Immutable）」設計。必要時は **AWS SSM / GCP IAP / Azure Bastion（または SSH CA）＋ IdP SSO（Passkey/MFA強制）＋ 端末ポスチャ検証 ＋ JIT承認** | SSH ポート公開、SSH パスワード認証、期限なしの静的公開鍵の放置、`ssh -A` |
| **Webアプリ（一般ユーザー）** | **Passkey（WebAuthn）** を最優先提供＋従来方式は **強ハッシュパスワード＋TOTP以上**。セッションは `HttpOnly` / `Secure` / `SameSite=Lax` 以上の Cookie 管理 | パスワード単体、SMS OTP のみに依存、`localStorage` への JWT 保存、緩い復旧フロー |
| **Webアプリ（社内管理画面・高機微）** | **ZTNA / IAP（IdP SSO ＋ デバイスバウンド Passkey ＋ MDM/EDR端末ポスチャ検証 ＋ オリジン直接到達遮断）** ＋ 短寿命セッション ＋ 重要操作の再認証 | VPN前提の甘い認証、インターネット公開の管理画面、共有管理者アカウント、TOTPのみのMFA、プロキシ迂回可能なオリジン |

---

## 13.8 Webサーバーログイン認証 評価チェックリスト

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `WA-01` | 本番OSへのSSH直接公開・パスワード認証の禁止 | Critical | SSHパスワード認証・root直接ログインが無効で、22番ポートがインターネット非公開 | `sshd_config`、SG/FWルール一覧 |
| `WA-02` | OSログインの短寿命化・ポートレス化と監査 | High | SSM/IAP/Bastion または SSH CA＋JIT承認を利用し、静的公開鍵の放置がなく操作ログを外部保全 | SSM/IAP設定、CAポリシー、セッションログ |
| `WA-03` | 共有管理者アカウント禁止とフィッシング耐性MFA | Critical | 管理画面・IdPで個人認証＋フィッシング耐性MFA（Passkey / FIDO2 / mTLS）を強制 | IdPポリシー、認証ログ |
| `WA-04` | ダウングレード経路とアカウント復旧の統制 | High | 強い認証を登録済みアカウントで、弱い代替ログイン（SMS等）や緩い復旧フローへ迂回できない | 認証・復旧フロー設計書、検証テスト結果 |
| `WA-05` | パスワード保管とブルートフォース対策 | Critical | パスワードは Argon2id / scrypt / bcrypt 等でハッシュ化し、レート制限・スプレー検知を実装 | 認証コード、WAF/レート制限設定 |
| `WA-06` | SSO（OIDC / SAML）の厳格な検証実装 | High | `state`/`nonce`/`iss`/`aud` や XML 署名を標準ライブラリで厳格検証し、Open Redirect を防止 | SSO実装レビュー、脆弱性診断報告書 |
| `WA-07` | セッションCookieの保護属性と再生成 | Critical | `HttpOnly`・`Secure`・`SameSite` を付与し、ログイン・権限昇格時にセッションIDを再生成 | HTTPレスポンスヘッダ、認証コード |
| `WA-08` | JWT / Refresh Token の安全な運用 | High | トークンを `localStorage` に置かず、アルゴリズム固定・短TTL・Refresh Token ローテーション＋再利用検知あり | トークン発行・検証コード |
| `WA-09` | mTLS / 証明書失効（CRL/OCSP）の検証 | Medium | mTLS利用時に証明書がエクスポート不可で保護され、CRL/OCSPによる失効チェックが機能 | Nginx/LB設定、失効証明書での拒否テスト |
| `WA-10` | 短寿命セッションと重要操作時の再認証（Step-up） | High | 管理画面の絶対/アイドル期限が短く、権限変更や機微操作時に再認証を要求する | セッション設定、アプリ実装確認 |
| `WA-11` | Zero Trust 端末ポスチャ検証と継続的評価 | High | 管理画面・本番接続で「認証」に加え MDM/EDR 準拠（端末状態）を検証し、非準拠時は即時遮断 | 条件付きアクセスポリシー、ZTNA/IAP設定 |
| `WA-12` | オリジン直接到達（Origin Bypass）の遮断 | Critical | ZTNA/IAP 背後のWebサーバーへ直接アクセス不能（Tunnel・PrivateLink・mTLS/JWT検証を強制） | SG/FWルール、オリジン直接アクセス試行テスト |

---

[← 前へ: 12. ファイルストレージの保護と固有の評価観点](12_file_storage_security.md) | [目次](README.md) | [次へ: 14. アプリ→DB 接続情報管理パターン比較 →](14_app_to_db_credential_management.md)
