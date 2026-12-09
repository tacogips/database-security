# 14. アプリサーバーからDBへの接続情報（資格情報）管理パターン比較

[← 前へ: 13. Webサーバーへのログイン認証管理とセキュリティ強度・突破シナリオ](13_web_server_authentication.md) | [目次](README.md)

アプリケーションサーバー（VM・コンテナ・サーバーレス）からデータベースへ接続する際の認証情報（パスワード、トークン、証明書）の管理方式は、**「開発・運用の手軽さ」と「漏洩時の被害範囲（Blast Radius）」のトレードオフ**が最も顕著に出る領域である。

本章では、実務で採用される **8つの接続情報管理パターン** を弱い順から強い順に網羅し、それぞれの **Pros / Cons・Breach（侵害）シナリオ・AWS / Google Cloud / Azure / オンプレミスでの具体的な実現方法** を整理する。

---

## 14.1 全体像と8パターンの強度比較マトリクス

```mermaid
flowchart LR
    subgraph WEAK["静的・長寿命（漏洩すると長期悪用される）"]
        P1["1. コード直書き"]
        P2["2. 環境変数 / .env"]
        P3["3. 暗号化ファイル<br/>(SOPS / Sealed Secrets)"]
    end
    subgraph MID["中央管理・自動更新"]
        P4["4. Secrets Manager<br/>＋ メモリ保持＋自動ローテ"]
    end
    subgraph STRONG["短寿命・パスワードレス・ゼロトラスト志向"]
        P5["5. 動的シークレット<br/>(Vault Dynamic DB)"]
        P6["6. パスワードレス IAM認証<br/>(Workload Identity + 短寿命トークン)"]
        P7["7. 短寿命 mTLS 証明書<br/>(SPIFFE / SPIRE)"]
        P8["8. 認証プロキシ / サイドカー<br/>(RDS Proxy / Cloud SQL Proxy)"]
    end

    WEAK --> MID --> STRONG
```

| パターン | 強度 | 固定PWの有無 | 漏洩時の被害ウィンドウ | 導入・運用負荷 | 推奨度 |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **1. ソースコード・イメージ直書き** | ★☆☆☆☆ | あり | 無期限（Git履歴に永久残存） | 極低 | **禁止** |
| **2. 環境変数 / `.env` / 平文K8s Secret** | ★★☆☆☆ | あり | 長期（手動変更まで有効） | 低 | 非推奨（開発限定） |
| **3. 暗号化ファイル（SOPS / Sealed Secrets）** | ★★★☆☆ | あり | 長期（復号後の静的PW） | 中 | 条件付き可（静的PWの限界あり） |
| **4. シークレット管理基盤＋実行時取得＋自動ローテ** | ★★★★☆ | あり（自動更新） | ローテーション周期内（数日〜数週） | 中 | **標準推奨** |
| **5. 動的シークレット（Vault Dynamic DB）** | ★★★★★ | なし（都度生成） | 極短（数分〜数時間で自動削除） | 高 | 高機微・マルチクラウド推奨 |
| **6. パスワードレス IAM 認証（短寿命トークン）** | ★★★★★ | **完全廃止** | 極短（15分〜1時間） | 中 | **クラウド最推奨** |
| **7. 短寿命 mTLS クライアント証明書** | ★★★★★ | **完全廃止** | 極短（数分〜数時間） | 高 | オンプレ・Zero Trust 推奨 |
| **8. 認証プロキシ／サイドカー（資格情報隠蔽）** | ★★★★☆〜★★★★★ | 併用方式による | アプリ本体に資格情報を持たない | 中 | **4〜6との併用を強く推奨** |

---

## 14.2 各パターンの詳細（Pros / Cons / Breach シナリオ / 実現方法）

### パターン1：ソースコード・設定ファイル・コンテナイメージへの直書き（強度: ★☆☆☆☆）
- **仕組み**: `DATABASE_URL=postgres://app:secret@...` をソースコード、`application.yml`、`Dockerfile` に直接記載する。
- **Pros**: 仕組みがゼロで最小のコード量で動く。
- **Cons**: 開発者全員が本番パスワードを閲覧でき、パスワード変更のたびに再ビルド・再デプロイが必要。
- **Breach シナリオ**:
  - 誤って Git リポジトリを Public 化、または退職者・外注先・侵害された開発者端末のローカルクローンから Git 履歴ごと本番パスワードが流出する。
  - CI/CD のビルドログやコンテナレジストリのイメージレイヤー（`docker history`）から平文が抽出される。
- **クラウドでの扱い**: 全クラウドで禁止。GitHub Secret Scanning / Gitleaks / TruffleHog による CI ブロックで検出・排除する。

---

### パターン2：環境変数・`.env`・平文 K8s Secret での静的注入（強度: ★★☆☆☆）
- **仕組み**: コードからは分離し、サーバー上の `.env` ファイル、ECS Task Definition の `environment`、Kubernetes の Secret（Base64エンコードのみ）経由で環境変数としてアプリへ渡す。
- **Pros**: コードと設定を分離でき（12-Factor App）、フレームワーク標準で簡単に読み込める。
- **Cons**: **環境変数はデバッグ情報として露出する経路が非常に多い**。また固定パスワードのためローテーションが手動になりやすく放置される。
- **Breach シナリオ**:
  - アプリの例外発生時・クラッシュダンプ・デバッグエンドポイント（`/env`、`/debug`、PHP `phpinfo()`）・APMエージェントが環境変数一覧をそのままログや外部SaaSへ送信する。
  - サーバー侵入・コンテナ内 RCE・パストラバーサル脆弱性により、`/proc/self/environ` や `.env` ファイルを読み取られる。
  - IaC の state ファイル（`terraform.tfstate`）や Kubernetes の `etcd`（未暗号化）、クラウドコンソールの閲覧権限（`ecs:DescribeTaskDefinition` 等）から平文パスワードを読まれる。
- **クラウドでの実現（最低限の緩和策）**:
  - やむを得ず使う場合でも、平文環境変数ではなく後述の **パターン4（Secrets Manager 参照）** へ移行する。K8s の場合は `etcd` の KMS 暗号化（Envelope Encryption）を必須とする。

---

### パターン3：暗号化設定ファイル / GitOps 暗号化管理（SOPS / Sealed Secrets 等）（強度: ★★★☆☆）
- **仕組み**: Mozilla SOPS（＋AWS KMS / Cloud KMS / Azure Key Vault）や Bitnami Sealed Secrets を使い、暗号化した状態で Git に保存し、デプロイ時・起動時にワークロードの権限で復号する。
- **Pros**: GitOps ワークフローと相性が良く、リポジトリ自体が流出しても KMS 鍵がない限り復号できない。変更履歴（PRレビュー・監査）が残る。
- **Cons**: 結局は「静的パスワード」であり、自動ローテーションの仕組みが別途必要。復号後に環境変数へ展開するとパターン2と同じ実行時露出リスクが残る。
- **Breach シナリオ**:
  - 復号権限を持つ CI/CD ランナーや ArgoCD / Flux コントローラーが侵害され、全環境のシークレットを一括復号される。
  - ローテーションが行われないため、一度メモリ・ログから漏洩したパスワードが数ヶ月〜数年使い続けられる。
- **クラウドでの実現**:
  - **AWS / GCP / Azure 共通**: **SOPS** の暗号化バックエンドに AWS KMS / Google Cloud KMS / Azure Key Vault を指定し、デプロイ主体のみに `kms:Decrypt` 権限を付与する。

---

### パターン4：シークレット管理基盤 ＋ 実行時フェッチ（メモリ保持）＋ 自動ローテーション（強度: ★★★★☆）
- **仕組み**: 認証情報を専用のシークレット管理サービスに暗号化保管し、アプリ起動時（または認証エラー時の再取得）にワークロード自身の IAM 権限で API 取得して**メモリ上のみに保持**する。パスワードは定期的に自動ローテーション（2ユーザー交互切替方式等）する。
- **Pros**:
  - コード・Git・CIログ・ディスク・環境変数に一切パスワードが残らない。
  - 誰がいつシークレットを取得したか監査ログ（CloudTrail 等）に完全記録される。
  - 無停止で定期自動ローテーションでき、漏洩時の有効期間を短縮できる。
- **Cons**:
  - アプリ側に再取得・リトライ（ローテーション直後の接続エラー時に最新値を再フェッチする処理）の実装が必要。
  - シークレット管理基盤へのAPI制限・コスト・障害時キャッシュ設計を考慮する必要がある。
- **Breach シナリオ**:
  - アプリに **SSRF 脆弱性**があり、クラウドのメタデータサービス（IMDS）からワークロードの IAM 一時認証情報を奪取され、その権限で `GetSecretValue` を叩かれてパスワードを取得される。
  - シークレット管理基盤のアクセスポリシーが緩く（`*` 等）、別アプリのコンテナや開発者アカウントから本番DBシークレットを読まれる。
  - ローテーション機能が未設定（または壊れたまま放置）で、実態が長寿命固定パスワードになっている。
- **クラウド・オンプレでの実現**:
  - **AWS**: **AWS Secrets Manager**（RDS/Aurora ネイティブの自動ローテーション Lambda、2ユーザー交互切替対応）＋ ECS/EKS では **Secrets Store CSI Driver（tmpfsマウント）** または SDK 経由でメモリ取得。
  - **Google Cloud**: **Secret Manager** ＋ Workload Identity ＋ Pub/Sub トリガーによるローテーション Cloud Run/Functions。
  - **Azure**: **Azure Key Vault** ＋ Managed Identity ＋ Event Grid 連動ローテーション。
  - **オンプレミス / K8s**: **HashiCorp Vault（KV v2）** ＋ Vault Agent Injector（tmpfs 注入）または External Secrets Operator。

---

### パターン5：動的シークレット（Dynamic Credentials：インスタンス別・短寿命ユーザー生成）（強度: ★★★★★）
- **仕組み**: 固定の共有アプリユーザーを作らず、アプリが起動してリースを要求するたびに、シークレット基盤（HashiCorp Vault 等）が DB に対して **そのインスタンス専用のランダムなユーザー・パスワードを動的に `CREATE USER`** し、TTL（例: 1時間）経過後に自動で `DROP USER` する。
- **Pros**:
  - **各コンテナ／Podごとに異なるDBユーザー**が割り当てられるため、侵害発生時に「どのPodから抜かれたか」をDB監査ログで即座に特定でき、その1台の認証情報だけ即時 `REVOKE` できる。
  - 静的パスワードが存在しないため、ローテーション運用という概念自体が消滅する。
- **Cons**:
  - DB側で頻繁に `CREATE USER` / `DROP USER` が発生するため、接続数・ユーザー数が多い大規模環境では DB のシステムカタログ負荷やオブジェクト所有権（テーブル作成時の所有者問題）に注意が必要。
  - 認証基盤（Vault等）の高可用性がアプリ起動・再接続の生命線になる。
- **Breach シナリオ**:
  - 侵害されたアプリから Vault のトークン（または K8s ServiceAccount トークン）を奪われ、TTL 内で新しい動的ユーザーを発行される（ただし発行元Pod・期限・権限が極小化されているため封じ込めが容易）。
  - Vault の DB 管理者ルート資格情報（`CREATE USER` 権限を持つ親アカウント）自体が Vault 侵害により漏洩する。
- **クラウド・オンプレでの実現**:
  - **オンプレミス / マルチクラウド共通**: **HashiCorp Vault Database Secrets Engine**（PostgreSQL / MySQL / Oracle / MSSQL 等対応）＋ Vault Agent による自動リース更新。
  - **クラウド併用**: AWS IAM 認証・GCP IAM 認証・Azure Managed Identity（後述のパターン6）で Vault への認証を行い、オンプレDBやマネージド以外のDBへ動的資格情報を払い出す構成でもよく使われる。

---

### パターン6：パスワードレス IAM 認証（Workload Identity ＋ 短寿命トークン）（強度: ★★★★★）
- **仕組み**: DB のパスワード自体を廃止する。アプリに紐づくクラウドの ID（IAM Role / Service Account / Managed Identity）を使って、クラウドの認証基盤から **有効期限 15分〜1時間の署名付きトークン** を取得し、TLS 経由で DB に提示してログインする。
- **Pros**:
  - **パスワードが一切存在しない**（Secrets Manager の保管・ローテーションすら不要）。
  - トークンが漏洩しても 15分〜1時間で自動失効する。
  - クラウドの IAM ポリシーで「どのロールがどのDBユーザーとして接続できるか」を一元統制・監査できる。
- **Cons**:
  - クラウドベンダー固有の仕組みに依存する。
  - 新規接続（コネクションプールの補充）ごとにトークンを再生成する仕組み（コネクタ／プロキシ／ドライバプラグイン）が必要。
  - 一部サービスで毎秒の新規接続数レート上限（例: AWS RDS IAM認証の接続レート制限）があるため、高負荷環境では **RDS Proxy 等の接続プール併用** が推奨される。
- **Breach シナリオ**:
  - アプリの SSRF により **IMDSv1（`http://169.254.169.254/`）** から EC2/GCE の IAM 一時認証情報を盗まれ、攻撃者がトークンを生成してDB接続を試みる（**対策**: IMDSv2 必須化＋DBの閉域配置により外部からのDB到達を遮断）。
  - DB側でパスワード認証（ローカルユーザー）を無効化し忘れており、古い固定パスワード経由で侵入される。
- **クラウドでの実現**:
  - **AWS**: **IAM Database Authentication**（RDS / Aurora MySQL・PostgreSQL 対応、STS 署名の15分トークン）＋ EKS **Pod Identity / IRSA**・ECS **Task Role** ＋ **AWS Advanced JDBC/ODBC Wrapper** または **RDS Proxy**。
  - **Google Cloud**: **Cloud SQL IAM Database Authentication**（最大1時間 OAuth2 トークン）＋ GKE **Workload Identity Federation** ＋ **Cloud SQL Language Connectors**（Go/Java/Python/Node.js）または **Cloud SQL Auth Proxy（`--auto-iam-authn`）**。
  - **Azure**: **Microsoft Entra ID 認証（Managed Identity）** ＋ **Entra-only authentication**（SQLパスワード認証を完全無効化可能）。Azure SQL / Azure Database for PostgreSQL・MySQL でネイティブ対応。

---

### パターン7：短寿命 mTLS クライアント証明書認証（SPIFFE / SPIRE・PKI）（強度: ★★★★★）
- **仕組み**: パスワードの代わりに、アプリワークロードへ発行された **X.509 クライアント証明書（CN / SAN にワークロードIDを記載）** を TLS ハンドシェイク時に提示し、DB側で CA 署名とサブジェクトを検証してログインする（PostgreSQL `pg_hba.conf` の `cert` 認証、MySQL `REQUIRE X509` / `REQUIRE SUBJECT`）。
- **Pros**:
  - 通信暗号化（TLS）と認証を同時に強制でき、パスワード流出リスクがゼロ。
  - クラウドベンダーに依存しないため、**オンプレミス・マルチクラウド・ハイブリッド環境**で統一的に導入できる。
  - **SPIFFE / SPIRE** を使えば、証明書の有効期限を数分〜1時間にして完全自動ローテーション可能。
- **Cons**:
  - プライベート CA・証明書自動配布・ローテーション・失効（CRL/OCSP）の基盤構築と運用負荷が高い。
- **Breach シナリオ**:
  - 長寿命（1年など）のクライアント証明書と秘密鍵をディスクに静的配置しており、ファイル流出で長期悪用される（**対策**: SPIRE 等の短寿命自動ローテーション＋メモリ配置）。
  - DB側で `REQUIRE X509`（CAが署名していれば誰でも通す）だけを設定し、CN/SAN（どのアプリか）の検証を漏らしたため、別アプリの証明書でDBへログインできてしまう。
- **クラウド・オンプレでの実現**:
  - **オンプレミス / K8s**: **SPIFFE / SPIRE**（または cert-manager ＋ HashiCorp Vault PKI）で短寿命クライアント証明書を自動配布し、PostgreSQL / MySQL の証明書認証を有効化。
  - **AWS**: **AWS Private CA** ＋ SPIRE / cert-manager。
  - **Google Cloud**: **Certificate Authority Service (CAS)** ＋ Cloud SQL クライアント証明書必須モード（`TRUSTED_CLIENT_CERTIFICATE_REQUIRED`）。
  - **Azure**: **Azure Key Vault Certificates** ＋ Private CA。

---

### パターン8：認証プロキシ／サイドカー経由の資格情報隠蔽（強度: ★★★★☆〜★★★★★ ※併用パターン）
- **仕組み**: アプリケーションコンテナ本体には DB のパスワードもトークン取得ロジックも持たせず、同一 Pod 内のサイドカーまたはマネージドプロキシを経由して DB に接続する。プロキシ側が IAM 認証や Secrets Manager からの資格情報取得・接続プール・TLS 終端を代行する。
- **Pros**:
  - アプリのコードに秘密情報や認証ライブラリを組み込む必要がなく、**アプリ本体の脆弱性（メモリダンプ・ログ出力ミス等）から DB 資格情報を物理的に隔離**できる。
  - 接続プーリングにより、IAM 認証のレート制限や短寿命トークン更新時の接続断も吸収できる。
- **Cons**:
  - プロキシ／サイドカーのネットワークホップ・リソース消費・障害点が増える。
  - 同一 Pod 内のアプリが侵害された場合、ローカルホスト（`127.0.0.1`）経由でプロキシを使えてしまうため、DB側の最小権限（ロール分離・RLS）は依然として必須。
- **Breach シナリオ**:
  - サイドカー／プロキシが `0.0.0.0` で待ち受けてしまい、同一VPC・クラスター内の無関係なホストから認証なしでプロキシ経由DB接続される（**対策**: 必ず `127.0.0.1` または Unix ドメインソケット限定、マネージドプロキシでは IAM 認証＋SG限定）。
- **クラウド・オンプレでの実現**:
  - **AWS**: **Amazon RDS Proxy**（Secrets Manager 統合＋IAM認証強制＋TLS強制＋接続プール）。
  - **Google Cloud**: **Cloud SQL Auth Proxy**（サイドカー／デーモンとして配置。自動 mTLS ＋ `--auto-iam-authn` でアプリは `127.0.0.1` に繋ぐだけ）。
  - **Azure**: **PgBouncer（Azure PostgreSQL 内蔵）** ＋ Entra Managed Identity / サイドカー構成。
  - **オンプレミス / K8s**: **Envoy / PgBouncer / ProxySQL ＋ Vault Agent サイドカー**。

---

## 14.3 3大クラウド・オンプレ横断の実現方法サマリー

| 実現したいレベル | オンプレミス / K8s | AWS | Google Cloud | Microsoft Azure |
| :--- | :--- | :--- | :--- | :--- |
| **標準（自動ローテ付きシークレット）** | HashiCorp Vault (KV v2) ＋ Vault Agent (tmpfs) | **Secrets Manager** ＋ 自動ローテ Lambda ＋ CSI Driver | **Secret Manager** ＋ Workload Identity | **Azure Key Vault** ＋ Managed Identity |
| **高堅牢（パスワードレス IAM 認証）** | SPIFFE/SPIRE (mTLS) または Vault Dynamic DB | **IAM DB Authentication** ＋ ECS Task Role / EKS Pod Identity | **Cloud SQL IAM Auth** ＋ Workload Identity Federation | **Entra ID Managed Identity** ＋ **Entra-only Auth** |
| **プロキシ併用（資格情報隠蔽＋接続プール）** | Envoy / PgBouncer ＋ Vault Agent サイドカー | **Amazon RDS Proxy**（IAM強制＋TLS強制） | **Cloud SQL Auth Proxy**（`--auto-iam-authn` ＋ 自動mTLS） | Azure PostgreSQL 内蔵 PgBouncer / サイドカー |
| **メタデータ窃取（SSRF）防御** | K8s ServiceAccount Token の短寿命・Audience限定 | **IMDSv2 強制**（`HttpTokens=required`） | **Metadata Concealment** ＋ `Metadata-Flavor: Google` ヘッダ必須 | IMDS `Metadata: true` ヘッダ必須 ＋ Managed Identity 最小権限 |

---

## 14.4 パターンに関わらず破られる「4つの共通盲点」

どれほど強固な管理方式（IAM認証やVault）を選んでも、以下の設計ミスがあると突破される。

1. **SSRF によるクラウドメタデータ（IMDS）からの認証情報窃取**
   - アプリに SSRF 脆弱性があると、攻撃者が `http://169.254.169.254/...` を叩いてワークロードの IAM 一時認証情報を奪う。**AWS では IMDSv2 を必須化**し、さらに DB を閉域配置して「認証情報が漏れても外部からDBに届かない」多層防御にする。
2. **マイグレーション用（DDL権限）とアプリ用（DML権限）の資格情報混用**
   - アプリコンテナの接続情報に `CREATE/ALTER/DROP` やスーパーユーザー権限があると、SQLi や RCE 発生時にスキーマ破壊・拡張悪用まで許す。マイグレーションは **CI/CD の一時ジョブ専用ロール** に分離する。
3. **接続プール（Connection Pool）でのトークン期限切れ・再接続トラブル**
   - 短寿命トークン（15分〜1時間）や自動ローテーション導入時、アプリ側の接続プールが古いトークンをキャッシュし続けると認証エラーで障害になる。AWS Advanced JDBC Wrapper、Cloud SQL Language Connector、RDS Proxy、または接続失敗時の再取得フックを正しく組み込む。
4. **開発・CI/CD 用の長期サービスアカウント鍵（JSONキー / IAM Access Key）の放置**
   - 本番は Workload Identity なのに、CI/CD やバッチに「期限なしの IAM アクセスキー／GCP JSON キー」が残っていると、そこから本番DBシークレットへ到達される。CI/CD も **OIDC フェデレーション（GitHub Actions OIDC 等）** で鍵レス化する。

---

## 14.5 アプリ→DB 接続情報管理 評価チェックリスト

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `AC-01` | コード・イメージ・Git履歴への直書き排除 | Critical | ソースコード・コンテナイメージ・IaCに平文の接続文字列がなく、CIでシークレットスキャンが稼働 | Gitleaks/Secret Scanning設定、スキャン結果 |
| `AC-02` | 環境変数・ログ・APMへの平文露出防止 | Critical | 本番DBパスワードを平文環境変数で渡さず、例外ログ・APM・デバッグ出力に露出しない | タスク定義/マニフェスト、実ログ標本検査 |
| `AC-03` | パスワードレス（IAM/mTLS）または動的・自動ローテ採用 | High | クラウドIAM認証・mTLS・動的シークレット、または自動ローテーション付きシークレット基盤を採用 | DB認証設定、Secrets Manager/Vault設定 |
| `AC-04` | ローカルパスワード認証の無効化（IAM/Entra-only時） | High | パスワードレス認証を採用している場合、不要なローカル固定パスワードユーザーが無効化されている | DBユーザー一覧、Entra-only設定 |
| `AC-05` | ワークロード単位の最小権限とロール分離 | Critical | アプリ・マイグレーション・バッチ・分析でDB資格情報が分離され、他アプリのシークレットを読めない | IAM/KMSポリシー、DBロール権限一覧 |
| `AC-06` | IMDSv2 強制・SSRF 対策による一時認証情報保護 | Critical | AWS IMDSv2 必須化等により、SSRF 経由でワークロードの IAM 認証情報を奪取できない | EC2メタデータ設定、K8s NetworkPolicy |
| `AC-07` | 認証プロキシ／サイドカーの待ち受け範囲限定 | High | サイドカープロキシは `127.0.0.1` または Unix ソケット限定、マネージドプロキシは SG＋IAM で限定 | Pod定義、RDS Proxy / SG 設定 |
| `AC-08` | 資格情報取得の監査ログと異常検知 | High | シークレット取得（`GetSecretValue` 等）やトークン発行が監査ログに記録され、異常元を検知可能 | CloudTrail / Cloud Audit Logs / SIEMルール |
| `AC-09` | CI/CD・バッチの長期鍵廃止（OIDC 連携） | High | マイグレーションやデプロイで長期アクセスキー／JSONキーを使わず、OIDC 短寿命認証を使用 | CI/CDワークフロー定義、IAMロール信頼ポリシー |
| `AC-10` | ローテーション・トークン更新時の無停止検証 | Medium | 自動ローテーションや短寿命トークン更新時に接続プールがエラーなく切り替わることを検証済み | 結合テスト結果、障害切替訓練記録 |

---

[← 前へ: 13. Webサーバーへのログイン認証管理とセキュリティ強度・突破シナリオ](13_web_server_authentication.md) | [目次](README.md)
