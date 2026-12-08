# 9. 典型的なDB漏洩シナリオ分析と監査コマンド早見表

[← 前へ: 8. 統合評価チェックリスト・証跡収集ガイド](08_assessment_checklist_and_evidence.md) | [目次](README.md) | [次へ: 10. 3大クラウドマネージドDBのセキュリティ機能一覧と比較 →](10_cloud_vendor_features_comparison.md)

本章では、実務で繰り返し発生している**典型的な情報漏洩シナリオ（DB 4ケース＋検索エンジン・ファイルストレージ 2ケース）**を取り上げ、「なぜ漏洩が起きたのか」「本ガイドのどの評価項目を満たしていれば防げた／被害を極小化できたか」を具体的にトレースする。後半には、評価担当者が現場ですぐ使える**横断監査コマンド早見表**をまとめた。

---

## 9.1 漏洩シナリオ分析（多層防御の効き方）

### シナリオ1：本番ダンプを復元した開発環境・検証環境からの流出

- **発生の流れ**:
  1. 障害再現のため、運用者が本番DBから `pg_dump` を取り、開発用クラウドアカウントのDBに復元した。
  2. 開発用DBは「開発用だから」という理由でパブリックIPが有効、かつ弱い共有パスワードが設定されていた。
  3. 外部スキャンにより開発用DBが発見・侵入され、本番顧客の個人情報10万件が丸ごと持ち出された。
- **欠けていた評価項目と防げたはずの層**:
  - `DG-04`（非本番分離）: 本番データを匿名化・合成化せずに開発環境へ持ち込んだこと自体が根本原因。
  - `NW-01`（閉域配置）: 開発環境であってもパブリックIPを禁止し、組織ポリシーで強制すべきだった。
  - `CR-02`（項目単位暗号化）: 超高機微列がアプリ層暗号化されていれば、仮にダンプが抜かれても開発環境から本番KMSへ復号できず中身を守れた。
  - `AU-01` / `AU-03`（監査・異常検知）: 本番DBでの `pg_dump` 実行時にアラートが上がっていれば、持ち出し時点で止められた。

### シナリオ2：ORMの `ORDER BY` SQLインジェクションによる全件抜取

- **発生の流れ**:
  1. ネットワークは完全閉域、ストレージ暗号化も有効、TLSも強制されていた。
  2. しかし、一覧APIのソート順パラメータ（`?sort=...`）が許可リスト検証なしで生SQLに結合されていた。
  3. 攻撃者がブラインドSQLインジェクションで `users` テーブルの全メールアドレスと平文保存されていた外部連携トークンを抽出した。
- **欠けていた評価項目と防げたはずの層**:
  - `HD-03`（SQLi対策）: 動的識別子に対する許可リスト検証とSASTによるCI検知。
  - `IA-01`（最小権限）: 該当APIが参照不要な機微テーブル（外部連携トークン等）まで同じDBロールから `SELECT` できていた。
  - `CR-02`（項目単位暗号化）: ストレージ暗号化だけではSQLiによる `SELECT` を防げない。トークン類はアプリ層で暗号化すべきだった。
  - `AU-03`（異常検知）: 短時間での大量SQLエラーや不自然な検索クエリ急増をWAF・DB監査ログで検知できた。

### シナリオ3：分析基盤（DWH）への無制限同期と内部関係者による持ち出し

- **発生の流れ**:
  1. 本番DBへの人間の直接アクセスはJIT承認制で厳格に統制されていた。
  2. 一方、データ分析チーム向けに本番DBの全テーブルが毎日CDCでDWHへそのまま同期されており、DWH側には社員数百名に読み取り権限があった。
  3. 退職予定の従業員がDWHから顧客リスト全件をCSVエクスポートして外部へ持ち出した。
- **欠けていた評価項目と防げたはずの層**:
  - `LP-03`（連携先の統制）: CDCパイプライン入口（Debezium等）で分析に不要な氏名・メール・電話番号を除外・仮名化すべきだった。
  - `DG-01`（データ分類台帳）: どの列が `export_to_dwh: false` かを台帳で管理し、同期設定を自動検証すべきだった。
  - `LP-05` / `AU-03`（エクスポート統制・大量抽出検知）: DWH側での大量CSVダウンロード制限と異常件数アラートが機能していれば初動で検知できた。

### シナリオ4：スロークエリログ・エラー追跡ツール（SaaS）経由の認証情報漏洩

- **発生の流れ**:
  1. 本番DBの性能チューニングのため、`log_min_duration_statement = 0`（全クエリ記録）を有効化し、バインド値出力を制限していなかった。
  2. DBログがそのまま外部の監視SaaSへ転送され、ログイン処理やAPIキー更新時のクエリに含まれる平文トークンや個人情報が、監視画面を閲覧できる業務委託メンバー全員から見える状態になっていた。
- **欠けていた評価項目と防げたはずの層**:
  - `LP-02`（ログへの機微情報混入防止）: `log_parameter_max_length = 0` および `pgaudit.log_parameter = off` の設定。
  - `CR-03` / `CR-02`: パスワードやトークンをDBへ平文で渡さず、アプリ側でハッシュ化・暗号化してから渡す設計。
  - `LP-02`（定期検査）: ログ基盤に対する機微情報パターン（メール・Bearerトークン等）の定期スキャン。

### シナリオ5：無認証のまま公開された検索クラスターからの全件流出

- **発生の流れ**:
  1. 商品検索の高速化のため、顧客DBの内容（氏名・メール・購入履歴）を Elasticsearch に同期していた。動的マッピングのため、開発途中で追加した `phone` や `address` も自動でインデックス化されていた。
  2. 検証用に構築したクラスターを「一時的に」本番データで使い始め、セキュリティ機能を無効（`xpack.security.enabled: false`）のまま、パブリックIPで 9200 番を開けていた。
  3. インターネット全体を走査する検索サービスに見つけられ、`GET /_cat/indices` で一覧を取られたあと、`_search` で全件を抜き取られた。最後にインデックスが削除され、身代金要求のメモだけが残された。
- **欠けていた評価項目と防げたはずの層**:
  - `SE-03`（閉域化と認証必須化）／`NW-01`（閉域配置）: 9200 番がインターネットから到達できず、匿名リクエストが拒否されていれば発見すらされなかった。
  - `SE-01`（機微項目除外と動的マッピング禁止）: 検索に不要な電話番号・住所が入っていなければ、被害の範囲は大きく縮んだ。
  - `SE-09`（スナップショット保護）: 非公開かつ WORM 保護されたスナップショットがあれば、削除後も復旧できた。
  - `AU-03`／`SE-10`（異常検知・監査ログ）: 見知らぬIPからの全インデックス列挙と大量 `_search` を検知できた。

### シナリオ6：長寿命 SAS トークン付きURLの貼り付けによるストレージ流出

- **発生の流れ**:
  1. 取引先とのファイル受け渡しのため、運用者が Azure ポータルからストレージアカウントキーで署名した**有効期限1年・コンテナ全体の読み書き可能な Account SAS** を発行した。
  2. そのURLを社内チャット、チケット、取引先へのメールに貼り付けた。やがて取引先側の環境から流出し、第三者がコンテナ内の顧客帳票を一括ダウンロードした。
  3. 発覚後に SAS を取り消そうとしたが、Account SAS は**ストレージアカウントキーをローテーションしない限り無効化できず**、同じキーを使う本番アプリの設定変更まで必要になった。
- **欠けていた評価項目と防げたはずの層**:
  - `FS-04`（署名付きURLの短寿命化）: 有効期限を数分〜数時間に、範囲を特定ファイル・読み取りのみに絞るべきだった。
  - `FS-11`（取り消せない共有手段の排除）: Shared Key 認可を無効化し、Entra ID ベースの User Delegation SAS に統一していれば、長寿命の Account SAS はそもそも発行できなかった。
  - `LP-05`（エクスポート統制）: 外部とのファイル受け渡しは、期限・監査付きの専用サービス経由にすべきだった。
  - `FS-10`／`AU-03`（データプレーン監査・異常検知）: 未知のIPからの大量ダウンロードを Defender for Storage 等で検知できた。

---

## 9.2 評価初動の横断監査コマンド早見表

実機評価に着手する際、最初に証跡を一括収集するためのコマンドを環境別にまとめる（いずれも読み取り専用操作）。

### AWS（RDS / Aurora / KMS / S3）
```bash
# 1. RDSインスタンスの公開設定・暗号化・削除保護・自動マイナー更新・バージョン確認
aws rds describe-db-instances \
  --query 'DBInstances[*].{ID:DBInstanceIdentifier,Public:PubliclyAccessible,Enc:StorageEncrypted,DelProt:DeletionProtection,AutoMinor:AutoMinorVersionUpgrade,Engine:Engine,Ver:EngineVersion}' \
  --output table

# 2. 公開（all）または外部共有されている手動スナップショットの有無を確認
aws rds describe-db-snapshots --snapshot-type manual --query 'DBSnapshots[*].DBSnapshotIdentifier' --output text | \
  tr '\t' '\n' | xargs -I{} aws rds describe-db-snapshot-attributes --db-snapshot-identifier {} \
  --query 'DBSnapshotAttributesResult.{ID:DBSnapshotIdentifier,Attrs:DBSnapshotAttributes}'

# 3. 暗号化に使われているKMS鍵の自動ローテーション状況確認
aws kms get-key-rotation-status --key-id <kms-key-id>
```

### Google Cloud（Cloud SQL）
```bash
# 1. 全Cloud SQLインスタンスのパブリックIP・SSLモード・承認済みネットワーク・バックアップ確認
gcloud sql instances list \
  --format="table(name,databaseVersion,settings.ipConfiguration.ipv4Enabled,settings.ipConfiguration.sslMode,settings.backupConfiguration.enabled)"

# 2. Cloud SQL のデータベースフラグ（pgaudit、log_connections 等）確認
gcloud sql instances describe <instance-name> --format="yaml(settings.databaseFlags)"
```

### PostgreSQL（内部設定・権限・拡張の一括確認）
```sql
-- 1. セキュリティ主要パラメータの一括確認
SELECT name, setting
FROM pg_settings
WHERE name IN (
    'ssl', 'ssl_min_protocol_version', 'password_encryption',
    'log_connections', 'log_disconnections',
    'log_parameter_max_length', 'log_parameter_max_length_on_error',
    'shared_preload_libraries', 'pgaudit.log', 'pgaudit.role'
)
ORDER BY name;

-- 2. 特権ロール・RLSバイパスロールの確認
SELECT rolname, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolcanlogin
FROM pg_roles
WHERE rolname NOT LIKE 'pg_%'
  AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb);

-- 3. インストール済み拡張の確認
SELECT extname, extversion FROM pg_extension ORDER BY extname;
```

### MySQL（内部設定・権限の一括確認）
```sql
-- 1. TLS・ファイル操作・認証関連の主要変数確認
SHOW VARIABLES WHERE Variable_name IN (
    'require_secure_transport', 'tls_version',
    'local_infile', 'secure_file_priv',
    'default_authentication_plugin'
);

-- 2. 強い権限または任意ホスト('%')でログイン可能なユーザー確認
SELECT user, host, plugin, Super_priv, File_priv, Grant_priv, account_locked
FROM mysql.user
WHERE host = '%' OR Super_priv = 'Y' OR File_priv = 'Y' OR Grant_priv = 'Y';
```

### Elasticsearch / OpenSearch（クラスターの外から・中から）
```bash
# 1. 匿名アクセスの確認（認証なしで 200 とクラスター情報が返れば即是正対象）
curl -s -o /dev/null -w '%{http_code}\n' https://<host>:9200/
curl -s https://<host>:9200/_cat/indices?v

# 2. 認証済みで、自分のロールと実効権限を確認
curl -s -u <user> https://<host>:9200/_security/_authenticate?pretty          # Elasticsearch
curl -s -u <user> https://<host>:9200/_plugins/_security/authinfo?pretty      # OpenSearch

# 3. セキュリティ・スクリプト・高負荷クエリ関連の設定確認（既定値も含めて表示）
curl -s -u <user> "https://<host>:9200/_cluster/settings?include_defaults=true&flat_settings=true" | \
  grep -E 'xpack.security|plugins.security|script.allowed|allow_expensive_queries|destructive_requires_name'

# 4. 登録済みスナップショットリポジトリ（見知らぬ外部バケットが登録されていないか）
curl -s -u <user> https://<host>:9200/_snapshot?pretty

# 5. 動的マッピングが strict / false になっているか（インデックスごと）
curl -s -u <user> "https://<host>:9200/<index>/_mapping?filter_path=*.mappings.dynamic"

# 6. Amazon OpenSearch Service：VPC配置・FGAC・ノード間暗号化・保存時暗号化・HTTPS強制・監査ログ
aws opensearch describe-domain --domain-name <domain> \
  --query 'DomainStatus.{VPC:VPCOptions.VPCId,FGAC:AdvancedSecurityOptions.Enabled,N2N:NodeToNodeEncryptionOptions.Enabled,AtRest:EncryptionAtRestOptions.Enabled,HTTPS:DomainEndpointOptions.EnforceHTTPS,TLS:DomainEndpointOptions.TLSSecurityPolicy,Logs:LogPublishingOptions}'
```

### オブジェクトストレージ（S3 / GCS / Azure Blob）
```bash
# --- AWS S3 ---
# 1. アカウント単位とバケット単位の公開ブロック、バケットが公開状態か
aws s3control get-public-access-block --account-id <account-id>
aws s3api get-public-access-block --bucket <bucket>
aws s3api get-bucket-policy-status --bucket <bucket>

# 2. レガシーACLの無効化（BucketOwnerEnforced になっているか）
aws s3api get-bucket-ownership-controls --bucket <bucket>

# 3. 既定の暗号化（KMS鍵・Bucket Key・SSE-C のブロック状況）、バージョニング、Object Lock
aws s3api get-bucket-encryption --bucket <bucket>
aws s3api get-bucket-versioning --bucket <bucket>
aws s3api get-object-lock-configuration --bucket <bucket>

# 4. データイベント（GetObject 等）が CloudTrail に記録されているか
aws cloudtrail get-event-selectors --trail-name <trail>

# --- Google Cloud Storage ---
# 5. 公開アクセス防止・均一なバケットレベルアクセス・保持ポリシー
gcloud storage buckets describe gs://<bucket> \
  --format="yaml(public_access_prevention,uniform_bucket_level_access,retention_policy,versioning_enabled,default_kms_key)"

# 6. allUsers / allAuthenticatedUsers が付与されていないか
gcloud storage buckets get-iam-policy gs://<bucket> --format=json | grep -E 'allUsers|allAuthenticatedUsers'

# --- Azure Blob Storage ---
# 7. 匿名公開・Shared Key 認可・HTTPS 強制・最小TLS
az storage account show --name <account> --resource-group <rg> \
  --query '{publicBlob:allowBlobPublicAccess,sharedKey:allowSharedKeyAccess,httpsOnly:enableHttpsTrafficOnly,minTls:minimumTlsVersion,publicNetwork:publicNetworkAccess}'
```
