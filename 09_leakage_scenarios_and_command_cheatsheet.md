# 9. 典型的なDB漏洩シナリオ分析と監査コマンド早見表

[← 前へ: 8. 統合評価チェックリスト・証跡収集ガイド](08_assessment_checklist_and_evidence.md) | [目次](README.md) | [次へ: 10. 3大クラウドマネージドDBのセキュリティ機能一覧と比較 →](10_cloud_vendor_features_comparison.md)

本章では、実務で繰り返し発生している**典型的な情報漏洩シナリオ（4ケース）**を取り上げ、「なぜ漏洩が起きたのか」「本ガイドのどの評価項目を満たしていれば防げた／被害を極小化できたか」を具体的にトレースする。後半には、評価担当者が現場ですぐ使える**横断監査コマンド早見表**をまとめた。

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
