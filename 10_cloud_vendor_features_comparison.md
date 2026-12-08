# 10. 3大クラウドマネージドDBのセキュリティ機能一覧と比較

[← 前へ: 9. 典型的なDB漏洩シナリオ分析と監査コマンド早見表](09_leakage_scenarios_and_command_cheatsheet.md) | [目次へ戻る](README.md) | [次へ: 11. 検索エンジン（Elasticsearch / OpenSearch 等）の保護 →](11_search_engine_security.md)

本章では、**Amazon Aurora（MySQL互換中心・PostgreSQL差分含む）**、**Google Cloud SQL for MySQL**、**Azure SQL（Azure SQL Database / Azure SQL Managed Instance）** の3サービスに絞り、各クラウドベンダーが標準・オプションで提供しているセキュリティ・機微情報保護・漏洩対策機能を洗い出して比較する。

各サービスで「クラウド機能を有効化するだけで守れる範囲」と「クラウド機能だけでは埋まらず、アプリケーションや運用側で補う必要がある範囲」を明確にすることが、実務の評価では極めて重要である。

---

## 10.1 3サービス横断比較マトリクス

| 評価領域 | Amazon Aurora（MySQL / PG） | Google Cloud SQL for MySQL | Azure SQL（Database / Managed Instance） |
| :--- | :--- | :--- | :--- |
| **データ分類・検出** | 標準機能なし（外部ツール・MacieはS3対象のため連携設計が必要） | 標準機能なし（Sensitive Data Protection との別途連携が必要） | **Data Discovery & Classification**（列の機微自動検出・ラベル付け・監査連携） |
| **動的マスキング / 行レベル制御** | MySQL互換はRLS/DDM標準なし（ビュー等で代替）。PG互換はRLS対応 | MySQL標準のためRLS/DDMなし（ビュー等で代替） | **Dynamic Data Masking (DDM)**・**Row-Level Security (RLS)** をネイティブ提供 |
| **閉域ネットワーク分離** | VPC プライベートサブネット、`PubliclyAccessible=false`、Security Group | Private IP（PSA）、**Private Service Connect (PSC)**、**VPC Service Controls** | **Azure Private Link (Private Endpoint)**、パブリックアクセス無効化 |
| **外向き通信の制御** | VPC ルートテーブル・SG の Egress 制御 | VPC ファイアウォール・VPC Service Controls | **Outbound Firewall Rules**（DBからの外向き接続先をFQDN単位で制限） |
| **安全な接続プロキシ** | **Amazon RDS Proxy**（接続プール＋IAM/Secrets統合） | **Cloud SQL Auth Proxy** / 言語コネクタ（自動mTLS＋IAM認証） | Azure Bastion / Private Endpoint 経由接続 |
| **通信暗号化（TLS）** | `require_secure_transport=ON`（MySQL）/ `rds.force_ssl=1`（PG） | `sslMode=ENCRYPTED_ONLY` / クライアント証明書必須（`TRUSTED_CLIENT_CERTIFICATE_REQUIRED`） | 既定でTLS暗号化強制、Minimum TLS Version（1.2以上）指定 |
| **パスワードレス・ID基盤認証** | **IAM Database Authentication**（15分短寿命トークン）、Managed AD | **IAM database authentication**（最大1時間OAuthトークン、Googleアカウント/SA/グループ） | **Microsoft Entra ID 認証**、**Entra-only authentication**（SQL認証の完全無効化）、Managed Identity |
| **秘密情報（パスワード）管理** | **Secrets Manager 統合**（`ManageMasterUserPassword` による自動管理・ローテーション） | Secret Manager 連携（アプリ側・IaC経由） | Azure Key Vault 連携 |
| **保存時暗号化・顧客管理鍵** | AWS KMS による暗号化（**CMK**対応、クラスター作成時指定） | 既定暗号化＋**CMEK**（Cloud KMS / HSM / EKM）、**Cloud KMS Autokey** | **TDE（透過的データ暗号化）** 既定有効＋**CMK**（Azure Key Vault / Managed HSM） |
| **項目単位暗号化（DBA隠蔽）** | 標準機能なし（アプリ側で AWS Encryption SDK + KMS 等を実装） | 標準機能なし（アプリ側で Cloud KMS + AEAD 等を実装） | **Always Encrypted** / **Always Encrypted with secure enclaves**（クライアント側暗号化＋暗号文のまま検索・比較） |
| **不変バックアップ（ランサムウェア対策）** | **AWS Backup + Backup Vault Lock**（WORM・別アカウントコピー） | **Enhanced backups**（Backup and DR Service の **Backup Vault**＋保持ロック＋別プロジェクト隔離） | 長期保持（LTR）＋不変ストレージ連携・削除ロック |
| **データベース監査ログ** | **Advanced Auditing**（CloudWatch Logs転送）、**Database Activity Streams**（Kinesisへ暗号化リアルタイム配信） | Cloud Audit Logs（Admin/Data Access）＋ **`cloudsql_mysql_audit`** プラグイン（Cloud Logging転送） | **Azure SQL Auditing**（Storage / Log Analytics / Event Hubs へ転送、不変ストレージ対応） |
| **脅威検知・異常クエリ検知** | **Amazon GuardDuty RDS Protection**（ログイン監視：MySQL/PG対応、クエリ/大量抽出監視：PG対象） | **Security Command Center**（構成不備・脅威検知） | **Microsoft Defender for SQL**（**脆弱性評価 VA** ＋ **高度な脅威保護 ATP**：SQLi・異常アクセス・大量抽出検知） |
| **改ざん証明（台帳）** | 標準機能なし | 標準機能なし | **Azure SQL Ledger**（暗号学的ダイジェストによるデータ改ざん検知・証明） |

---

## 10.2 Amazon Aurora（MySQL互換 / PostgreSQL互換）の提供機能

AWS では、DBエンジン単体の機能に加えて、**IAM・KMS・Secrets Manager・GuardDuty・AWS Backup・AWS Organizations** を組み合わせて多層防御を構成する。

### 1. ネットワーク・通信
- **VPC 閉域配置と Security Group**: `PubliclyAccessible = false` とし、インターネットゲートウェイへのルートを持たないプライベートサブネットに配置。接続元をアプリ層のセキュリティグループIDに限定する。
- **Amazon RDS Proxy**: アプリケーションとAuroraの間に挟むマネージドプロキシ。TLS強制、IAM認証の強制、Secrets Manager との連携を一元化できる。
- **TLS 強制**: パラメータグループで `require_secure_transport = ON`（Aurora MySQL）または `rds.force_ssl = 1`（Aurora PostgreSQL）を設定し、平文接続を拒否する。

### 2. 認証・認可・秘密情報管理
- **IAM Database Authentication**: 固定パスワードの代わりに、AWS STS で署名された有効期限15分のトークンでログイン可能。ロール単位で接続可否をIAMポリシーで統制できる。
- **AWS Secrets Manager ネイティブ統合（`ManageMasterUserPassword`）**: マスターユーザーのパスワードを人間が一度も見ることなく Secrets Manager で自動生成・暗号化保管・自動ローテーションできる。
- **Kerberos / AWS Managed Microsoft AD 認証**: 既存のActive Directory基盤との統合認証が可能。

### 3. 暗号化・鍵管理・バックアップ保護
- **AWS KMS による保存時暗号化（CMK）**: ストレージ、自動バックアップ、スナップショット、リードレプリカをカスタマー管理鍵（CMK）で暗号化。
- **AWS Backup + Backup Vault Lock**: WORM（書き込み後変更・削除不可）の保持ロック付きでバックアップを保護し、さらに別AWSアカウントへ自動コピーすることで本番アカウント侵害時にもバックアップを守れる。
- **AWS Organizations SCP**: 組織レベルで `rds:ModifyDBClusterSnapshotAttribute` によるスナップショットの公開・外部アカウント共有を禁止できる。

### 4. 監査ログ・脅威検知・態勢管理
- **Advanced Auditing（Aurora MySQL）**: 接続・クエリ・DML・DDL・権限変更を低負荷で記録し、**Amazon CloudWatch Logs** へ直接エクスポートできる。
- **Database Activity Streams (DAS)**: DBアクティビティをエンジン層からほぼリアルタイムに **Amazon Kinesis Data Streams** へ送信する機能。KMSで暗号化され、DB管理者であってもストリーム内容を改ざんできない（職務分離・コンプライアンス用途）。同期モード（ログ欠損ゼロ優先）と非同期モード（性能優先）を選択可能。
- **Amazon GuardDuty RDS Protection**: エージェント不要で機械学習により脅威を自動検知する。
  - **ログイン活動監視（MySQL / PostgreSQL 両対応）**: 総当たり攻撃、不審な送信元や異常なプロファイルからのログイン試行を検知。
  - **データ活動監視（PostgreSQL 対象）**: 通常と異なる大量レコード抽出（データ持ち出し）や破壊的操作（`DELETE` / `DROP`）を検知。**※Aurora MySQL を評価する際は、GuardDuty のデータ活動監視の対象外である点に注意し、Advanced Auditing / DAS + SIEM 側で大量抽出検知を補う必要がある。**
- **AWS Security Hub / AWS Config**: パブリック公開、暗号化無効、削除保護無効などの設定逸脱を継続的に自動検知する。

---

## 10.3 Google Cloud SQL for MySQL の提供機能

Google Cloud では、**Private Service Connect・Cloud SQL Auth Proxy・IAM認証・VPC Service Controls・Enhanced backups** により、ネットワーク境界と認証のゼロトラスト化を強力に支援している。

### 1. ネットワーク・通信
- **Private IP（Private Services Access）および Private Service Connect (PSC)**: パブリックIPを完全に無効化（`ipv4Enabled = false`）し、プライベート経路のみで接続する。特に **PSC** は従来のVPCピアリングと異なり、IPアドレス帯の競合を避けつつ複数VPC・別プロジェクト・オンプレミスからエンドポイント単位で厳格に制御できる。
- **Cloud SQL Auth Proxy / Cloud SQL Language Connectors**: 承認済みネットワーク（IP許可リスト）を開けずに、IAM認可＋自動mTLS（相互TLS暗号化）で安全に接続できる公式プロキシ・コネクタ。
- **SSL/TLS 強制**: `sslMode` を `ENCRYPTED_ONLY`（TLS必須）または `TRUSTED_CLIENT_CERTIFICATE_REQUIRED`（クライアント証明書まで必須）に設定し、平文接続を拒否する。
- **VPC Service Controls**: サービス境界（Perimeter）を定義し、認証情報が漏洩した場合でも境界外のプロジェクトや外部ストレージへ Cloud SQL のエクスポート・バックアップデータを持ち出せないようにする強力なデータ流出防止機能。

### 2. 認証・認可・秘密情報管理
- **IAM database authentication**: Googleアカウント、サービスアカウント、GoogleグループをMySQLユーザーとして登録し、静的なパスワードではなく最大1時間有効なOAuth 2.0アクセストークンで認証する。退職・異動時にGoogle Workspace / Cloud IAM 側で無効化すれば即座にDBアクセスも遮断される。
- **Organization Policy（組織のポリシー）**: `sql.restrictPublicIp` や `sql.restrictAuthorizedNetworks` により、組織全体でパブリックIP付きインスタンスの作成を技術的に禁止できる。

### 3. 暗号化・鍵管理・バックアップ保護
- **CMEK（Customer-Managed Encryption Keys）**: Cloud KMS（ソフトウェア鍵・Cloud HSM・外部鍵管理 Cloud EKM）を用いて、インスタンス本体・レプリカ・バックアップを顧客管理鍵で暗号化。KMS側で鍵を無効化すればデータへのアクセスを即座に遮断できる。また **Cloud KMS Autokey** による鍵のオンデマンド自動払い出しにも対応。
- **Enhanced backups（Backup and DR Service 統合）**: 標準バックアップとは異なり、**Backup Vault** にバックアップを保存し、**最小強制保持期間（保持ロック）**を設定できる。バックアップのライフサイクルが元のCloud SQLインスタンスやプロジェクトから分離されるため、元プロジェクトが侵害・削除されても管理者を含め誰もバックアップを改ざん・削除できない。

### 4. 監査ログ・脅威検知・態勢管理
- **Cloud Audit Logs**: インスタンス構成変更やエクスポート等のAPI操作を記録する「管理アクティビティ監査ログ（既定有効）」および「データアクセス監査ログ」を Cloud Logging へ出力。
- **MySQL データベース監査プラグイン（`cloudsql_mysql_audit`）**: MySQLエンジン内部でのクエリ実行、テーブル更新・参照、権限変更を記録し、Cloud Logging のデータアクセス監査ログとして一元収集できる。
- **Security Command Center (SCC)**: パブリックIP公開、SSL未強制、過剰権限などの設定不備（CSPM）や脅威を継続監視する。

---

## 10.4 Azure SQL（Azure SQL Database / Managed Instance）の提供機能

Azure SQL は、3クラウドの中で**データベースエンジン自体に組み込まれた機微情報保護機能（分類・動的マスキング・クライアント側暗号化・改ざん証明台帳・ネイティブ脆弱性評価/脅威検知）が最も充実している**点が最大の特徴である。

### 1. データ分類・マスキング・行レベル制御・改ざん証明
- **Data Discovery & Classification**: テーブル・列から個人情報や金融情報などの機微列を自動検出し、機密ラベル（Confidential、Highly Confidential - GDPR 等）を付与してメタデータ管理する。ラベル付き列へのアクセスは監査ログと連携して追跡できる。
- **Dynamic Data Masking (DDM)**: DB内の実データを書き換えることなく、権限のないユーザーへのクエリ結果に対してメールアドレスや番号をリアルタイムに伏せ字化（`aXXX@XXXX.com` 等）して返す。
- **Row-Level Security (RLS)**: SQL Server エンジン標準の行レベルセキュリティにより、マルチテナント分離や部署別閲覧制御をDB層で強制できる。
- **Azure SQL Ledger（SQL台帳）**: ブロックチェーンの概念を用い、履歴テーブルと暗号学的ハッシュダイジェストによって、特権管理者によるデータ改ざん・削除であっても外部から暗号学的に検知・証明できる。

### 2. ネットワーク・通信
- **Azure Private Link（Private Endpoint）**: パブリックネットワークアクセスを完全に無効化し、仮想ネットワーク（VNet）内のプライベートIP経由のみで接続する。
- **Outbound Firewall Rules**: Azure SQL サーバーから外部へ向けた通信（外部ストレージへのエクスポートや外部テーブル接続等）を、許可リストに登録したFQDNのみに制限し、データ持ち出し経路を塞ぐ。
- **TLS 強制**: 既定で通信暗号化が有効であり、`Minimum TLS Version` を `1.2` 以上に強制できる。

### 3. 認証・認可・秘密情報管理
- **Microsoft Entra ID 認証 & Entra-only authentication**: Microsoft Entra ID（旧 Azure AD）による個人認証・MFA・条件付きアクセスに対応。さらに **Entra-only authentication** を有効化すると、従来のSQLユーザー名／パスワード認証を完全に無効化でき、パスワード漏洩リスクを根本から排除できる。
- **Managed Identity**: Azure上のアプリケーション（App Service、AKS、VM等）からパスワード・接続秘密情報を一切持たずに Azure SQL へ認証接続できる。

### 4. 暗号化・鍵管理
- **TDE（Transparent Data Encryption）with CMK**: 保存時暗号化が既定で有効。さらに **Azure Key Vault / Managed HSM** 上のカスタマー管理鍵（BYOK）を使うことで、鍵のローテーションや即時失効を自社で統制できる。
- **Always Encrypted / Always Encrypted with secure enclaves**:
  - クライアントドライバ側で機微列を暗号化してからDBへ送信するため、**DB管理者（DBA）やMicrosoftの運用者であっても復号鍵を持たない限り平文を見られない（職務分離のネイティブ実現）**。
  - **Secure Enclaves（セキュアエンクレーブ）**を併用すると、ハードウェア保護された隔離メモリ領域内で暗号化列に対するパターン一致（`LIKE`）や範囲検索（`>` / `<`）・インプレース暗号化が可能になり、利便性と最高水準の機密性を両立できる。

### 5. 監査ログ・脅威検知・脆弱性評価
- **Azure SQL Auditing**: ログイン、クエリ、権限変更、分類済み機微列へのアクセスを記録し、Azure Storage（不変ストレージ設定可）、Log Analytics、Event Hubs へ転送できる。
- **Microsoft Defender for SQL**:
  - **脆弱性評価（Vulnerability Assessment）**: 過剰権限、危険な設定、分類漏れなどを定期スキャンし、ベースラインからの逸脱と修復手順を提示する。
  - **高度な脅威保護（Advanced Threat Protection）**: SQLインジェクションの試行、異常な場所・アプリケーションからのアクセス、総当たり攻撃、異常なデータ抽出パターンをリアルタイムに検知してアラート発報する。

---

## 10.5 評価時の重要ポイント：各クラウドで「自社が補うべきギャップ」

クラウドベンダーの機能を最大限に活用しても、サービスごとに標準機能のカバー範囲には違いがある。評価時は以下の「ギャップ（クラウドだけでは埋まらない部分）」がアプリケーション設計や運用プロセスで補われているかを重点的に確認する。

| サービス | クラウド標準で特に強い領域 | 自社（アプリ・運用・周辺設計）で補うべき主なギャップ |
| :--- | :--- | :--- |
| **Amazon Aurora（MySQL）** | 閉域VPC＋RDS Proxy、Secrets Manager自動管理、DASによる改ざん不能な監査ストリーム、AWS Backup Vault Lock | ① **項目単位暗号化**（アプリ側でKMS＋AEAD実装が必要）<br/>② **動的マスキング・列自動分類**（台帳＋ビュー/アプリ制御が必要）<br/>③ **GuardDutyのクエリ/大量抽出検知はMySQL非対応**（Advanced Auditing / DAS＋SIEM検知ルールで補完） |
| **Google Cloud SQL for MySQL** | PSC＋Cloud SQL Auth Proxy、IAM認証（短寿命トークン）、VPC Service Controls、Enhanced backups（Vault隔離） | ① **項目単位暗号化・動的マスキング・RLS**（MySQL標準の制約。アプリ層暗号化・ビュー・データ分類台帳で補完）<br/>② **SQLi・大量抽出のクエリ単位異常検知**（`cloudsql_mysql_audit` → Cloud Logging / SIEM で独自検知ルールを構築） |
| **Azure SQL** | Always Encrypted（DBA隠蔽）、DDM・RLS・データ分類、Entra-only認証、Defender for SQL（VA＋ATP）、Ledger | ① **二次流出経路の統制**（DWH・BI・アプリログ・開発環境コピーへの持ち出しはDB外の統制が必要）<br/>② **Always Encrypted 運用時の鍵管理とアプリドライバ対応**（クライアント側の設定・鍵アクセス権限分離の徹底） |

---

[← 前へ: 9. 典型的なDB漏洩シナリオ分析と監査コマンド早見表](09_leakage_scenarios_and_command_cheatsheet.md) | [目次へ戻る](README.md) | [次へ: 11. 検索エンジン（Elasticsearch / OpenSearch 等）の保護 →](11_search_engine_security.md)
