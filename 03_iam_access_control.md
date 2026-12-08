# 3. 認証・認可・特権管理・秘密情報管理

[← 前へ: 2. ネットワーク分離と通信暗号化](02_network_and_transport.md) | [目次](README.md) | [次へ: 4. 暗号化と鍵管理 →](04_encryption_and_key_management.md)

ネットワーク分離の次に来る防御壁が、「誰が（認証）、どのデータに対して何をしてよいか（認可）」の厳格な制御である。情報漏洩の多くは、**過剰な権限を持つアプリケーションアカウントの悪用**、**共有された管理者パスワードの流出**、あるいは**内部関係者による不要な常時アクセス権の悪用**によって発生する。

---

## 3.1 最小権限の原則と役割（ロール）分離

### 評価観点
- **用途別アカウントの分離**: 単一の管理者アカウントを使い回さず、最低限以下のように役割ごとにDBアカウント・ロールが分離されているか。
  - **アプリケーション実行用（`app_runtime`）**: 業務に必要なテーブルの `SELECT` / `INSERT` / `UPDATE` / `DELETE` のみ。スキーマ変更（DDL: `CREATE`/`ALTER`/`DROP`）権限や他スキーマ参照権限を持たない。
  - **マイグレーション実行用（`app_migrator`）**: デプロイ時のスキーマ変更のみに利用する専用アカウント。通常のアプリ稼働時には使用しない。
  - **読み取り専用・分析用（`analytics_ro`）**: 必要な非機微テーブルまたはマスキング済みビューに対する `SELECT` のみ。可能であればリードレプリカに接続先を限定する。
  - **運用管理者（DBA）用**: 障害対応・設定変更用。通常時は使用せず、必要時のみ一時的に権限を取得する。
  - **監視・バックアップ用**: 統計情報取得やバックアップ実行に必要な最小限のシステム権限のみ。機微テーブルの実データ参照権限を不要に持たない。
- **過剰なシステム権限の剥奪**: アプリケーション用アカウントに `SUPERUSER`、`rds_superuser`、`ALL PRIVILEGES`、`GRANT OPTION` などの特権が付与されていないか。
- **デフォルト権限の引き締め**: PostgreSQL の `PUBLIC` スキーマへの暗黙の作成権限（PostgreSQL 14以前では既定で付与されていた）や、不要なデフォルトロール・匿名ユーザー・テストアカウントが残っていないか。

### 具体例1：PostgreSQL での最小権限ロール分離SQL

```sql
-- 1. PUBLIC ロールからの不要な権限を剥奪
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE app_prod FROM PUBLIC;

-- 2. マイグレーション専用ロール（DDL実行・テーブル所有者）
CREATE ROLE app_migrator LOGIN PASSWORD '<secrets-manager-managed>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT CONNECT, CREATE ON DATABASE app_prod TO app_migrator;
GRANT USAGE, CREATE ON SCHEMA app TO app_migrator;

-- 3. アプリケーション実行用ロール（DMLのみ、DDL不可、テーブル所有権なし）
CREATE ROLE app_runtime LOGIN PASSWORD '<secrets-manager-managed>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT CONNECT ON DATABASE app_prod TO app_runtime;
GRANT USAGE ON SCHEMA app TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA app TO app_runtime;

-- マイグレーションで今後作られるテーブルにも自動でDML権限を付与
ALTER DEFAULT PRIVILEGES FOR ROLE app_migrator IN SCHEMA app
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE app_migrator IN SCHEMA app
  GRANT USAGE, SELECT ON SEQUENCES TO app_runtime;

-- 4. 読み取り専用・分析用ロール（マスキング済みビューのみ許可）
CREATE ROLE analytics_ro LOGIN PASSWORD '<secrets-manager-managed>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT CONNECT ON DATABASE app_prod TO analytics_ro;
GRANT USAGE ON SCHEMA analytics_views TO analytics_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA analytics_views TO analytics_ro;
-- app スキーマの生テーブルへのアクセス権は一切与えない
```

---

## 3.2 個人認証・多要素認証・共有アカウントの排除

### 評価観点
- **共有アカウントの禁止**: 運用者や開発者が共通のユーザー名・パスワード（例: `admin`、`root`、`postgres`）でログインしていないか。共有アカウントでは「誰が操作したか」の追跡ができず、退職者が出た際の無効化も困難になる。
- **IdP（ID基盤）連携と多要素認証（MFA）**: 人間によるDB接続は、組織のシングルサインオン（SSO）基盤やクラウドIAMと連携し、多要素認証（MFA）を必須としているか。
- **短寿命トークン・IAM認証の活用**: 静的なパスワードの代わりに、AWS IAM データベース認証（有効期限15分）、Google Cloud IAM 認証、Microsoft Entra ID 認証、または HashiCorp Vault 等の動的認証情報（接続のたびに有効期限の短い一時アカウントを発行し、期限切れで自動失効する仕組み）を活用しているか。
- **離職・異動時の即時剥奪**: 退職者やプロジェクト離脱者のDBアクセス権が、IdP連携または棚卸しフローによって遅滞なく無効化されているか。

### 具体例2：AWS IAM データベース認証（短寿命トークン）の設定と接続

DB内に固定パスワードを持たず、AWS STS（一時認証情報）で署名された15分間のみ有効なトークンで接続する構成例。

```sql
-- PostgreSQL側：パスワードなしロールを作成し、rds_iam ロールを付与
CREATE USER "alice@example.com" WITH LOGIN;
GRANT rds_iam TO "alice@example.com";
GRANT analytics_ro TO "alice@example.com";
```

```bash
# クライアント側：15分間有効な一時認証トークンを生成してTLS検証付きで接続
PGPASSWORD=$(aws rds generate-db-auth-token \
  --hostname prod-db.xxxx.ap-northeast-1.rds.amazonaws.com \
  --port 5432 \
  --region ap-northeast-1 \
  --username "alice@example.com") \
psql "host=prod-db.xxxx.ap-northeast-1.rds.amazonaws.com port=5432 dbname=app_prod user=alice@example.com sslmode=verify-full sslrootcert=/etc/ssl/certs/rds-ca-bundle.pem"
```

---

## 3.3 特権アクセス管理（PAM）とジャストインタイム権限昇格

本番DBに人間がいつでも直接ログインできる状態（常時特権：Standing Privilege）は、内部不正と端末侵害の両面で極めてリスクが高い。

### 評価観点
- **本番DBへの常時直接アクセス禁止**: 開発者・運用者であっても、平時は本番DBへの直接読み取り・書き込み権限を持たない運用（ゼロ・スタンディング・プリビレッジ）になっているか。
- **承認制の一時的権限昇格（JIT: Just-in-Time）**: 障害調査等でどうしても本番DBへアクセスする必要がある場合、以下のフローが仕組み化されているか。
  1. チケット（Jira / Slackワークフロー / Teleport / StrongDM / AWS IAM Identity Center + JITツール等）で理由・対象・必要時間を明記して申請する。
  2. 別担当者（上長やセキュリティ担当など、申請者本人以外）が承認する。
  3. 承認後、必要最小限の権限（原則は読み取り専用、更新が必要なら対象限定）が**短時間（例: 30分〜2時間）だけ**自動付与され、期限後に自動剥奪される。
  4. 実行した全クエリが申請チケットIDと紐づいて監査ログに記録される。
- **緊急時（ブレイクグラス）アカウントの管理**: 承認システムやIdP自体が障害を起こした際に使う非常用特権アカウント（マスターユーザー等）は、パスワードを厳重に保管し、使用された瞬間にセキュリティチームへ最優先アラートが飛ぶ仕組みになっているか。

---

## 3.4 認証情報（シークレット）の安全な管理

### 評価観点
- **ソースコード・設定ファイルへの直書き禁止**: パスワードや接続文字列がGitリポジトリ、Dockerfile、CI設定ファイル、フロントエンド資産に含まれていないか。シークレットスキャン（`gitleaks`、`trufflehog` 等）をCIやリポジトリ保護で常時稼働させているか。
- **シークレット管理基盤の利用**: DB認証情報が AWS Secrets Manager、Google Cloud Secret Manager、Azure Key Vault、HashiCorp Vault などの専用基盤に暗号化保管され、アプリケーションは実行時にIAMロール等を通じて安全に取得しているか。
- **定期的な自動ローテーション**: 静的なDBパスワードを利用している場合、ダウンタイムなく定期更新（ローテーション）する仕組みがあるか。
- **パスワード強度と認証方式**: 十分に長いランダム文字列（例: 24〜32文字以上）を使用しているか。また、PostgreSQLなら `md5` ではなく `scram-sha-256`、MySQLなら `mysql_native_password` ではなく `caching_sha2_password` など、安全な認証方式に統一されているか。

---

## 3.5 細粒度のアクセス制御（行・列・ビュー・マスキング）

テーブル単位の権限だけでは、機微情報を含む一部の列や他顧客のデータまで見えてしまうことがある。

### 評価観点
- **列レベルのアクセス制御・ビュー活用**: 機微列（住所、電話番号、本人確認番号等）を分離したテーブルに置くか、機微列を除外・マスキングしたビュー（View）を作成し、分析ユーザーや一般機能にはビューの参照権限のみを与えているか。
- **行レベルセキュリティ（RLS: Row-Level Security）**: マルチテナント（複数顧客のデータを同一テーブルに格納する構成）において、アプリケーション側の `WHERE tenant_id = ?` の書き忘れによる他社データ漏洩を防ぐため、DBエンジン側の行レベルセキュリティ（PostgreSQL の RLS 等）またはデータベース／スキーマ単位の物理分離を採用しているか。

### 具体例3：PostgreSQL 行レベルセキュリティ（RLS）によるマルチテナント強制分離

```sql
-- 1. 顧客データテーブルで RLS を有効化（所有者にも強制する場合は FORCE も付与）
ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.invoices FORCE ROW LEVEL SECURITY;

-- 2. トランザクション単位で設定された tenant_id と一致する行のみ参照・更新を許可
-- current_setting(..., true) が未設定(NULL)の場合は1件も返らない（フェイルクローズ）
CREATE POLICY tenant_isolation_policy ON app.invoices
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```

> [!WARNING]
> **RLS運用時の2大落とし穴**
> 1. アプリ用ロールに `BYPASSRLS` または `SUPERUSER` が付いていると、RLSポリシーは完全に無視される。必ず `NOBYPASSRLS` を確認する。
> 2. コネクションプーリング環境では `SET` ではなくトランザクション終了時に自動クリアされる `SET LOCAL app.current_tenant_id = '...'` を使うこと（詳細は [7.3節](07_hardening_and_application_defense.md) 参照）。

### 具体例4：マスキング済みビューによる列レベル保護

```sql
-- 分析・サポート担当者には生テーブルではなくマスキングビューのみ公開する
CREATE SCHEMA IF NOT EXISTS analytics_views;

CREATE OR REPLACE VIEW analytics_views.users_masked AS
SELECT
    id,
    created_at,
    plan_type,
    -- メールアドレスの先頭2文字とドメインのみ残して伏せ字化
    REGEXP_REPLACE(email, '(^.{2})[^@]*(@.*$)', '\1***\2') AS email_masked,
    -- 電話番号の下4桁のみ残す
    '***-****-' || RIGHT(phone_number, 4) AS phone_masked
FROM app.users;

GRANT SELECT ON analytics_views.users_masked TO analytics_ro;
```

---

## 3.6 実機評価で使う権限棚卸しSQL集

### PostgreSQL での権限監査クエリ
```sql
-- 1. 特権・RLSバイパス・無期限ロールの洗い出し
SELECT
    rolname,
    rolsuper,
    rolcreaterole,
    rolcreatedb,
    rolbypassrls,
    rolcanlogin,
    rolvaliduntil
FROM pg_roles
WHERE rolname NOT LIKE 'pg_%'
ORDER BY rolsuper DESC, rolbypassrls DESC, rolname;

-- 2. パスワード暗号化方式の確認（scram-sha-256 であること）
SHOW password_encryption;

-- 3. RLSが未設定のテーブル一覧を確認（マルチテナント環境）
SELECT schemaname, tablename, rowsecurity
FROM pg_tables
WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
ORDER BY rowsecurity ASC, schemaname, tablename;
```

### MySQL での権限監査クエリ
```sql
-- 1. ユーザー・接続元ホスト（'%' の過剰利用確認）・認証プラグイン・ロック状態の確認
SELECT user, host, plugin, account_locked, password_lifetime
FROM mysql.user
ORDER BY user, host;

-- 2. 全権限や危険なシステム権限（SUPER, FILE, PROCESS, GRANT OPTION）を持つユーザーの抽出
SELECT user, host, Super_priv, File_priv, Grant_priv, Reload_priv, Shutdown_priv
FROM mysql.user
WHERE Super_priv = 'Y' OR File_priv = 'Y' OR Grant_priv = 'Y';
```

---

## 3.7 よくある不備（アンチパターン）

1. **アプリがマスターユーザー（`postgres` / `admin` / `root`）で接続している**: アプリケーションの脆弱性がそのままDB全体の完全掌握に直結する。
2. **開発者全員に「念のため」本番の読み取り権限が付与されている**: 退職者や侵害された開発PCから全顧客データが抜き出される最大の原因の一つ。
3. **シークレット管理基盤を使っているが、起動時に環境変数へ平文展開しデバッグ画面で露出する**: エラーページや `/env` 相当の設定ダンプ出力から接続文字列が漏洩する。
4. **マルチテナントで `WHERE` 句頼みになっている**: ORMのスコープ付け忘れ1箇所で他社データが表示・出力されてしまう。
