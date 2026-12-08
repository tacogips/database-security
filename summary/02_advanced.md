# 応用編A：技術を深める

[← 基本編](01_basics.md) | [まとめの入口](README.md) | [次へ：応用編B（評価の実務）→](03_practice.md)

基本編で7つの層の「最初にやること」を押さえました。応用編Aでは、同じ7層を**もう一段深く**掘ります。成熟度でいえば Level 3 を固め、Level 4 へ進むための内容です。

節番号は基本編と同じ層の番号に揃えてあります。必要な層だけ拾い読みしても構いません。

| 層 | この編で扱うこと |
| :--- | :--- |
| 1 データ | 保持期限と物理消去、開発環境へ渡す前の匿名化 |
| 2 ネットワーク | 外向き通信の制限、運用者の接続経路、クラウド設定の一括確認 |
| 3 認証・認可 | 短寿命トークン、承認制の一時権限（JIT）、行レベルセキュリティ、マスキングビュー |
| 4 暗号化 | エンベロープ暗号化、ブラインドインデックス、鍵の職務分離とローテーション |
| 5 二次流出 | 組織ポリシーでの共有禁止、ログの混入検査、DWH・AI・CSVの統制 |
| 6 監査 | 異常検知ルール、カナリアレコード、漏洩疑い時の初動 |
| 7 堅牢化 | 危険機能の無効化、`ORDER BY` インジェクション、接続プール汚染、設定ドリフト |

---

## 1. データ管理を深める

> 原本：[01_data_governance_and_minimization.md](../01_data_governance_and_minimization.md) 1.3・1.4・1.6

### 1.1 保持期限と削除：論理削除で止めない

![データのライフサイクルと削除](diagrams/16_data_lifecycle.svg)

データには「いつまで持ち、いつ消すか」を決めます。ここでの落とし穴が**論理削除**です。`deleted_at` に日時を入れるだけの削除では、機微情報はDBにそのまま残り続け、漏洩時の被害件数を増やします。

確認する観点：

- **保持期間（リテンションポリシー）の定義**：テーブルまたはデータ種別ごとに、「いつまで保持し、いつ消すか」が法令・業務要件に基づいて決まっているか。
- **自動削除・匿名化の仕組み**：保持期限を過ぎたデータや退会・解約済み顧客の機微情報が、手作業任せではなく定期バッチ等で自動的に削除または匿名化（復元不能な変換）されているか。
- **論理削除の落とし穴への対処**：一定期間（例：退会後30〜90日の猶予期間）後に機微列を上書き消去（スクラブ）するか、物理削除する設計になっているか。
- **バックアップ・アーカイブ上の残存把握**：物理削除しても、過去のバックアップやスナップショットには一定期間データが残る。バックアップの保持期間が過度に長すぎないか（例：業務要件上35日で十分なのに無期限保持になっていないか）、またバックアップから復元した際に削除済みデータが復活しない手順があるか。

#### 実例：論理削除後の機微列物理スクラブ（PostgreSQL）

外部キー参照の都合でレコード自体を `DELETE` できない場合でも、機微列を元に戻せない値で上書きし、あわせて `VACUUM` による物理領域の回収を考慮します。

```sql
-- 退会（deleted_at）から90日経過し、未スクラブのユーザー機微情報を物理消去するバッチ例
BEGIN;

UPDATE users
SET
    full_name           = 'DELETED_USER',
    email               = 'deleted_' || id || '@invalid.local',
    email_blind_index   = NULL,
    phone_number        = NULL,
    address_encrypted   = NULL,
    my_number_encrypted = NULL,
    scrubbed_at         = NOW()
WHERE deleted_at IS NOT NULL
  AND deleted_at < NOW() - INTERVAL '90 days'
  AND scrubbed_at IS NULL;

-- 削除・スクラブ処理の実行件数を監査テーブルへ記録（機微値自体は書かない）
INSERT INTO data_retention_audit (job_name, target_table, affected_rows, executed_at)
VALUES ('scrub_withdrawn_users', 'users', (SELECT COUNT(*) FROM users WHERE scrubbed_at = NOW()), NOW());

COMMIT;
```

読みどころ：行は残したまま機微列だけを無意味な値にしています（他テーブルからの参照を壊さないため）。`scrubbed_at` を記録するので二重処理になりません。監査テーブルには**件数だけ**を書き、消した値そのものは書きません。

### 1.2 非本番環境へ渡す前の匿名化

![非本番環境へ渡す前の匿名化パイプライン](diagrams/17_nonprod_anonymization.svg)

開発・検証環境に本番に近いデータが必要なときは、**匿名化の作業自体を隔離された場所で行い、匿名化が終わった出力だけを渡します**。

確認する観点：

- **本番データの直接コピー禁止**：本番DBのダンプやスナップショットを、開発・検証・ローカル環境へそのまま復元することが技術的・運用的に禁止されているか。
- **合成データ・匿名化データの利用**：開発・検証環境には、合成データ（実在しない架空の値）または本番データから機微情報を不可逆的に変換・マスキング（伏せ字化・ダミー置換）したデータのみを投入しているか。
- **変換パイプラインの隔離**：本番データから匿名化データを生成する処理自体は、本番と同等の隔離環境（一時的な専用スナップショット復元環境）で実行し、匿名化が完了した出力だけを非本番環境へ渡しているか。
- **準本番（ステージング）環境の統制**：性能試験や障害再現のためにどうしても本番に近いデータを扱う必要がある場合、その環境は**本番と同等のネットワーク分離・アクセス制御・暗号化・監査ログ**が適用され、利用終了後に速やかに破棄されるか。

#### 実例：非本番環境へ渡す前の匿名化処理（隔離環境での実行例）

本番スナップショットを隔離された一時DBに復元し、以下の匿名化を実行・検証してから開発環境へエクスポートします（本番DB上で直接実行しないこと）。

```sql
-- 一時的な隔離復元環境で実行する匿名化スクリプト例
UPDATE users
SET
    full_name         = 'テスト利用者_' || id,
    email             = 'user_' || id || '@example.test', -- RFC 2606 の予約ドメインを使用
    phone_number      = '090-0000-' || LPAD((id % 10000)::text, 4, '0'),
    address_encrypted = NULL,
    password_digest   = '$argon2id$v=19$m=65536,t=3,p=4$DUMMY_SALT$DUMMY_HASH';

-- セッション・トークン・監査ログ等の機微テーブルは全件切り捨て
TRUNCATE TABLE user_sessions, oauth_tokens, password_reset_tokens, webhook_raw_payloads;
```

注意：メールアドレスだけ置き換えても、問い合わせ本文（`inquiry_body`）や `memo` のような自由記述列に実在の氏名・電話番号が残っていることがあります。匿名化後に、実データが残っていないかを検証する工程を必ず入れます。

### 1.3 確認方法と集める証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| 機微情報の所在把握 | データ分類台帳（YAML等）、ER図、スキーマ定義（`schema.rb`、`structure.sql`、DDL）と分類一覧の突合 |
| 保存禁止列の有無 | 全テーブルの列名・コメント一覧（`information_schema.columns`）の検査結果、CIの静的チェック設定 |
| 保持期限と自動削除 | データ保持ポリシー文書、削除・スクラブバッチの実行履歴および処理件数ログ |
| 非本番環境の分離 | 開発・ステージング環境へのデータ投入スクリプト（匿名化コード）、本番スナップショットの共有設定、非本番DBの標本値確認 |

---

## 2. ネットワークを深める

> 原本：[02_network_and_transport.md](../02_network_and_transport.md) 2.1・2.2・2.3・2.4・2.5・2.7

### 2.1 入口だけでなく出口も閉じる

基本編では「外から入れない」ことを扱いました。応用では**外へ出られない**ことも確認します。

- **アウトバウンド（外向き）通信の制限**：DBサーバーやDBサブネットからインターネットへの外向き通信が原則遮断されているか。攻撃者がDBサーバー上でコード実行や外部接続拡張を悪用できた場合でも、外部サーバーへデータを持ち出せない（データ流出・C2通信の遮断）設計になっているか。
- **サービス間分離（マイクロサービス構成の場合）**：複数サービスが同居する環境で、サービスAのアプリケーションからサービスBの専用DBへネットワーク的に到達できないよう分離されているか。
- **内部通信・レプリケーション通信の暗号化**：プライマリDB〜リードレプリカ間、クラスタノード間、DB〜バックアップ先ストレージ間、DB〜監査ログ転送先間の通信もすべてTLSで暗号化されているか。

### 2.2 人間がDBへつなぐ経路

障害調査や緊急メンテナンスのために人間がDBへ接続する経路は、最も狙われやすく、管理が緩みやすい箇所です。

- **直接接続の禁止**：運用者の端末（自宅やオフィスPC）から、パブリック経由またはIP許可リストのみで本番DBへ直接接続する構成になっていないか。
- **管理された中継経路の利用**：接続が必要な場合は、認証・認可・操作記録が強制される経路に限定されているか。
  - セッション管理サービス経由のポートフォワーディング（AWS Systems Manager Session Manager、Google Cloud IAP、Azure Bastion、Teleport、Boundary など）
  - 閉域VPN（仮想専用線）＋堅牢化された踏み台サーバー（Bastion Host）
- **踏み台サーバー自体の保護**：踏み台サーバーを利用する場合、SSHポートをインターネットへ公開せず、多要素認証（MFA）、セッション録画・コマンド監査、データ持ち出し制限（SCP/SFTPやクリップボード転送の制限）、必要時のみ起動する運用が行われているか。

#### 実例：運用者が安全にDBへ接続するコマンド例

**AWS Systems Manager Session Manager（パブリックIPなし・SSHポート開放なし）**

```bash
# 踏み台EC2（SSHポート閉鎖・パブリックIPなし）を経由してローカルの15432番へ転送
aws ssm start-session \
  --target i-0123456789abcdef0 \
  --document-name AWS-StartPortForwardingSessionToRemoteHost \
  --parameters '{"host":["prod-db.xxxx.ap-northeast-1.rds.amazonaws.com"],"portNumber":["5432"],"localPortNumber":["15432"]}'
```

**Google Cloud SQL Auth Proxy（IAM認証＋自動TLS暗号化）**

```bash
# プライベートIPのインスタンスへ、IAM認証と自動mTLS付きで接続
cloud-sql-proxy --private-ip --auto-iam-authn my-project:asia-northeast1:prod-pg-instance --port 15432
```

どちらも「手元のPCの `15432` 番ポートにつなぐと、認証済みの経路を通って本番DBに届く」仕組みです。DB側のポートをインターネットに開ける必要がありません。

### 2.3 クラウドの実設定を一括で確認する

評価のときは、コンソールを目で見るだけでなく、CLIで一括取得して証跡として残すと漏れがありません。

**AWS RDS / Aurora の公開設定・暗号化・パラメータ確認**

```bash
# 全RDSインスタンスの公開設定・暗号化・削除保護を一覧化
aws rds describe-db-instances \
  --query 'DBInstances[*].{ID:DBInstanceIdentifier,Public:PubliclyAccessible,Encrypted:StorageEncrypted,DeletionProt:DeletionProtection,Engine:Engine,Version:EngineVersion}' \
  --output table

# PostgreSQL パラメータグループで rds.force_ssl が 1 か確認
aws rds describe-db-parameters \
  --db-parameter-group-name prod-pg16-params \
  --query "Parameters[?ParameterName=='rds.force_ssl'].{Name:ParameterName,Value:ParameterValue}"
```

**Google Cloud SQL のパブリックIP・SSL強制設定確認**

```bash
# 全Cloud SQLインスタンスのIP設定とSSLモードを一覧化
gcloud sql instances list \
  --format="table(name,region,settings.ipConfiguration.ipv4Enabled,settings.ipConfiguration.sslMode,settings.ipConfiguration.authorizedNetworks)"
```

**Azure Database for PostgreSQL Flexible Server の確認**

```bash
# パブリックアクセス設定と最小TLSバージョンを確認
az postgres flexible-server list \
  --query "[].{Name:name,PublicAccess:network.publicNetworkAccess,Version:version}" \
  --output table
```

> このAzureのコマンドは、コメントにある最小TLSバージョンを実際には取得していません（[精査メモ 3](README.md#適用前に確認が必要なもの)）。

### 2.4 確認方法と集める証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| 閉域配置・公開設定 | クラウドCLIでのDB設定エクスポート（パブリックIP有無）、VPCルートテーブル、サブネット構成図 |
| 接続元制限 | セキュリティグループ / ファイアウォールルールの全一覧（送信元IP・SG・ポート番号） |
| TLS強制・バージョン | DBパラメータ設定（`SHOW ssl;`、`SHOW require_secure_transport;` 等）、平文クライアント（`sslmode=disable`）で接続を試みて拒否されることの確認記録 |
| クライアント証明書検証 | アプリケーションのDB接続設定ファイル・環境変数テンプレート（`sslmode=verify-full` 等の指定確認） |
| 運用者接続経路 | 踏み台サーバー・セッション管理ツールの構成、ポートフォワーディング利用ログ |

---

## 3. 認証・認可を深める

> 原本：[03_iam_access_control.md](../03_iam_access_control.md) 3.2・3.3・3.5・3.6

### 3.1 固定パスワードをやめる：短寿命トークン

固定パスワードは、漏れたら変更するまで使われ続けます。そこで、**数分〜1時間で勝手に無効になる一時的な認証情報**に置き換えます。AWS IAM データベース認証（有効期限15分）、Google Cloud IAM 認証、Microsoft Entra ID 認証、HashiCorp Vault 等の動的認証情報（接続のたびに短命の一時アカウントを発行し、期限切れで自動失効する仕組み）がこれにあたります。

#### 実例：AWS IAM データベース認証（短寿命トークン）の設定と接続

DB内に固定パスワードを持たず、AWS STS（一時認証情報）で署名された15分間のみ有効なトークンで接続する構成例です。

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

読みどころ：DBユーザー名が個人のメールアドレスになっており、パスワードは設定していません。誰が接続したかが監査ログに個人名で残り、退職時はIAM側を無効にすればDBにも入れなくなります。

### 3.2 人間の常時アクセスをなくす：JIT（承認制の一時権限）

本番DBに人間がいつでも直接ログインできる状態（常時特権）は、内部不正と端末侵害の両面で非常に危険です。平時は誰も権限を持たず、**必要なときだけ、承認を経て、短時間だけ**借りる運用にします。

![承認制の一時的権限昇格（JIT）](diagrams/04_jit_access_sequence.svg)

- **本番DBへの常時直接アクセス禁止**：開発者・運用者であっても、平時は本番DBへの直接読み取り・書き込み権限を持たない運用（ゼロ・スタンディング・プリビレッジ）になっているか。
- **承認制の一時的権限昇格（JIT: Just-in-Time）**：障害調査等でどうしても本番DBへアクセスする必要がある場合、以下のフローが仕組み化されているか。
  1. チケット（Jira / Slackワークフロー / Teleport / StrongDM / AWS IAM Identity Center + JITツール等）で理由・対象・必要時間を明記して申請する。
  2. 別担当者（上長やセキュリティ担当など、申請者本人以外）が承認する。
  3. 承認後、必要最小限の権限（原則は読み取り専用、更新が必要なら対象限定）が**短時間（例: 30分〜2時間）だけ**自動付与され、期限後に自動剥奪される。
  4. 実行した全クエリが申請チケットIDと紐づいて監査ログに記録される。
- **緊急時（ブレイクグラス）アカウントの管理**：承認システムやIdP自体が障害を起こした際に使う非常用特権アカウント（マスターユーザー等）は、パスワードを厳重に保管し、使用された瞬間にセキュリティチームへ最優先アラートが飛ぶ仕組みになっているか。

### 3.3 行レベルセキュリティ（RLS）：`WHERE` の書き忘れをDBが防ぐ

複数の顧客（テナント）のデータを同じテーブルに入れている場合、アプリ側の `WHERE tenant_id = ?` を1か所書き忘れるだけで他社のデータが見えてしまいます。RLSは、**この条件をDBエンジン側で強制**する仕組みです。

#### 実例：PostgreSQL 行レベルセキュリティ（RLS）によるマルチテナント強制分離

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

読みどころ：テナントIDが設定されていないとき（`NULL`）は1件も返りません。「分からないときは見せない」という安全側の動作（フェイルクローズ）になっています。

> [!WARNING]
> **RLS運用時の2大落とし穴**
> 1. アプリ用ロールに `BYPASSRLS` または `SUPERUSER` が付いていると、RLSポリシーは完全に無視される。必ず `NOBYPASSRLS` を確認する。
> 2. コネクションプーリング環境では `SET` ではなくトランザクション終了時に自動クリアされる `SET LOCAL app.current_tenant_id = '...'` を使うこと（詳細は [7.3節](../07_hardening_and_application_defense.md) 参照）。

2番目の落とし穴は[7.3節](#73-接続プールでのセッション変数汚染)で図解します。

### 3.4 マスキング済みビュー：列単位で見せる範囲を絞る

機微列（住所、電話番号、本人確認番号等）は別テーブルに分けるか、機微列を除外・伏せ字化したビューを作り、分析ユーザーや一般機能にはビューの参照権限だけを与えます。

#### 実例：マスキング済みビューによる列レベル保護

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

### 3.5 権限の棚卸しSQL

実機評価で「いま誰がどんな権限を持っているか」を洗い出すクエリです。

**PostgreSQL での権限監査クエリ**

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

見るポイント：`rolsuper` や `rolbypassrls` が `true` のロールが想定外に存在しないか、`rolvaliduntil` が空（無期限）のログイン可能ロールがないか、`rowsecurity` が `false` のテーブルに顧客データが入っていないか。

**MySQL での権限監査クエリ**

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

見るポイント：`host` が `'%'`（どこからでも接続可）のユーザー、`Super_priv` / `File_priv` / `Grant_priv` が `Y` のユーザー。

---

## 4. 暗号化と鍵管理を深める

> 原本：[04_encryption_and_key_management.md](../04_encryption_and_key_management.md) 4.1・4.3・4.4・4.6

### 4.1 エンベロープ暗号化：鍵を鍵で守る

アプリ層で項目ごとに暗号化するとき、「データを暗号化した鍵をどこに置くか」が問題になります。答えが**エンベロープ（封筒）暗号化**です。データを暗号化する鍵（DEK）を、KMSの中から出てこない親鍵（KEK）で暗号化し、暗号化済みのDEKをデータと一緒に保存します。

![エンベロープ暗号化のしくみ](diagrams/06_envelope_encryption.svg)

実装で確認する観点：

- 共通鍵暗号は認証付き暗号（AEAD: `AES-256-GCM`、`ChaCha20-Poly1305` 等）を使用し、暗号文の改ざん検知とランダムなナンス（初期化ベクトル）の毎回生成が行われているか。
- 関連データ（AAD: Additional Authenticated Data）に `table_name`・`column_name`・`record_id`（または `tenant_id`）を含め、**別の行や別の顧客の暗号文をすり替える攻撃（コンテキスト置換攻撃）**を防いでいるか。
- ECBモードなど安全でない暗号利用モードや、自作の暗号アルゴリズムが使われていないか。

AADは「この暗号文はどの行のどの列のものか」という**宛名**のようなものです。宛名が違うと復号に失敗するので、Aさんの暗号文をBさんの行へコピーして読ませる、という攻撃が成立しません。

#### 実例：エンベロープ暗号化（AEAD + KMS）の保存フォーマットと設計例

鍵の更新（ローテーション）やアルゴリズム移行を見据え、暗号文だけでなくメタデータを含めて保存します。

```json
// DBの TEXT / JSONB / BYTEA 列に保存する暗号化エンベロープの構造例
{
  "v": 2,                                      // 暗号化フォーマット・鍵バージョン
  "alg": "AES-256-GCM",                        // 使用アルゴリズム
  "kms_key_id": "arn:aws:kms:ap-northeast-1:111122223333:key/abcd-...",
  "edek": "AQIDAHh8...（KMSで暗号化されたDEK）", // データ暗号化鍵の暗号文
  "nonce": "r9s8t7u6v5w4x3y2",                 // 96-bit ランダムナンス（毎回新規生成）
  "ct": "9f8e7d6c5b4a...（暗号文＋認証タグ）"
}
```

- **暗号化時**: KMS の `GenerateDataKey`（またはキャッシュした短寿命DEK）で平文を `AES-256-GCM` 暗号化し、`AAD = "users:my_number:<user_id>"` を紐づける。平文DEKは処理直後にメモリから破棄し、暗号化された `edek` と暗号文のみDBに保存する。
- **復号時**: `v` と `kms_key_id` を参照して KMS の `Decrypt` で `edek` を復号し、同じ `AAD` を指定して検証付き復号する。`user_id` が異なるレコードへ暗号文をコピーされても、AAD不一致で復号が失敗する。

### 4.2 暗号化した列を検索する：ブラインドインデックス

暗号化すると、同じ値でも毎回違う暗号文になるため、`WHERE email = ?` のような検索ができなくなります。そこで、暗号文とは別に「秘密鍵付きハッシュ（HMAC-SHA256等）」を補助列として保存し、**検索はハッシュ同士の一致**で行います。この補助列をブラインドインデックスと呼びます。

注意点：

- **低エントロピー項目への適用回避**：電話番号、生年月日、郵便番号、性別のように取り得る値の空間（エントロピー）が狭い項目を単純ハッシュや決定論的暗号にすると、総当たりで元の値を逆算できてしまう。
- **鍵付きハッシュと鍵の分離**：ブラインドインデックスを使う場合、DB外に保管された専用HMAC鍵（暗号化鍵とは別鍵）を用いる。

#### 実例：暗号化列＋ブラインドインデックスのテーブル設計

```sql
CREATE TABLE app.users (
    id                 UUID PRIMARY KEY,
    email_encrypted    JSONB NOT NULL,      -- AEAD暗号文（表示・送信時に復号）
    email_blind_index  BYTEA NOT NULL,      -- HMAC-SHA256(pepper_key, LOWER(TRIM(email)))
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX idx_users_email_blind_index ON app.users (email_blind_index);
```

### 4.3 鍵管理と職務分離

暗号化の強さは、ほぼそのまま**鍵管理の強さ**です。データと同じ場所に鍵があったり、誰でも鍵を使えたりすれば、暗号化の意味が薄れます。

- **専用鍵管理基盤（KMS / HSM）の利用**：暗号鍵をDBサーバーのディスクやソースコードに平文保存せず、AWS KMS、Google Cloud KMS、Azure Key Vault、あるいは HSM（ハードウェアセキュリティモジュール）で管理しているか。
- **カスタマー管理鍵（CMK）の採用**：クラウド既定の共有鍵だけでなく、必要に応じて自社でアクセスポリシー・監査・ローテーション・無効化を制御できるカスタマー管理鍵（CMK / CMEK）を採用しているか。
- **職務分離（Separation of Duties）**：**「DBのデータを見られる人（DB管理者）」と「復号鍵を管理・利用できる人／システム（鍵管理者・特定アプリ）」が分離されているか。** これにより、DB管理者アカウントが乗っ取られても項目単位で暗号化された機微データを復号できない状態を作れる。
- **鍵のローテーションとバージョン管理**：鍵の定期的な更新（ローテーション）が計画・自動化されているか。また、過去のバックアップや既存レコードを安全に復号しつつ新鍵へ移行できる設計になっているか。
- **鍵の削除保護**：誤操作やランサムウェア攻撃によってKMS鍵が即時削除され、全データが永久に復号不能になるのを防ぐため、削除待機期間（例: 7〜30日）や削除権限の厳格な制限・アラートが設定されているか。

#### 実例：AWS KMS キーポリシーでの職務分離（DBAに復号させない設定）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowKeyAdminsManagementOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/SecurityKeyAdminRole" },
      "Action": [
        "kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*",
        "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:Disable*",
        "kms:Get*", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"
      ],
      "Resource": "*"
      // 注意: SecurityKeyAdminRole にも kms:Decrypt / kms:Encrypt は付与しない
    },
    {
      "Sid": "AllowAppRuntimeCryptoOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/IdentityServiceAppRole" },
      "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"],
      "Resource": "*"
    },
    {
      "Sid": "ExplicitDenyDBAdminDecrypt",
      "Effect": "Deny",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/DatabaseAdminRole" },
      "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
      "Resource": "*"
    }
  ]
}
```

読みどころ：3つの役割を分けています。鍵管理者は鍵の設定を変えられるが暗号化・復号はできない。アプリは暗号化・復号だけできる。DB管理者は明示的に復号を拒否される。

> このポリシーには `//` コメント行が含まれるため、そのままでは有効なJSONになりません。また鍵管理者の `kms:Put*` には注意が必要です（[精査メモ 2](README.md#適用前に確認が必要なもの)）。

### 4.4 止めずに鍵を入れ替える：ローテーション

#### そもそも鍵ローテーションとは

**鍵ローテーション**は、暗号鍵やパスワードを定期的に（または漏洩が疑われたときに）新しいものへ入れ替えることです。目的は次の3つです。

- **漏洩したときの被害を小さくする**：1本の鍵を何年も使い続けると、それが漏れた時点で過去のデータが全部読めてしまいます。定期的に入れ替えていれば、1本の鍵で読めるデータの範囲が限られます。
- **古い鍵を確実に使えなくする**：退職者が知っている鍵や、どこかに流出した鍵も、いずれ無効になります。
- **アルゴリズムを移行できる**：鍵を入れ替える仕組みがあれば、将来別の暗号方式へ移るときにも同じ手順を使えます。

ローテーションの対象は大きく3種類あり、それぞれやり方が違います。

| 対象 | 例 | 主なやり方 |
|---|---|---|
| ① マスター鍵（KEK） | AWS KMS の CMK、Cloud KMS の鍵、Key Vault の鍵 | KMS の自動ローテーションを有効にする |
| ② データ鍵・アプリ層の鍵 | エンベロープ暗号の `edek`、ブラインドインデックスの HMAC 鍵 | 鍵にバージョンを付け、アプリ側で再暗号化する（下の4ステップ） |
| ③ DB の認証情報 | DB ユーザーのパスワード、API キー | Secrets Manager などで自動更新する |

#### ① マスター鍵：KMS の自動ローテーションを有効にする

KMS の自動ローテーションでは、**鍵の ID は変わらず、中身（鍵素材）だけが新しくなります**。古い鍵素材も KMS の中に残るので、過去の暗号文はそのまま復号できます。アプリの変更も再暗号化も要りません。

```bash
# AWS：自動ローテーションを有効化（周期は90〜2560日で指定でき、既定は365日）
aws kms enable-key-rotation --key-id <key-id> --rotation-period-in-days 365
aws kms get-key-rotation-status --key-id <key-id>   # 確認
aws kms rotate-key-on-demand --key-id <key-id>      # 今すぐ1回ローテーションする

# Google Cloud：90日ごとに新しい主バージョンを作る
gcloud kms keys update <key> --keyring <ring> --location <loc> \
  --rotation-period 90d --next-rotation-time 2027-01-01T00:00:00Z
```

Azure の場合は Key Vault にローテーションポリシーを設定します。SQL の TDE には**バージョンを含まない鍵 URI** を指定しておくと、新しいバージョンに自動で追従します。

> **注意**：自動ローテーションは「これから先の保護」にしかなりません。古い鍵素材は残り続けるので、**漏洩した鍵で暗号化された既存データは、古い鍵素材があれば読めたままです**。漏洩への対応としては足りず、次の②の再暗号化が必要になります。

#### ② アプリ層の鍵：止めずに入れ替える4ステップ

![ゼロダウンタイムの鍵ローテーション](diagrams/07_key_rotation.svg)

保存フォーマットに鍵のバージョン（`v`）を入れておくと、新旧の鍵が混在していても読み分けられるので、サービスを止めずに移行できます。

#### 実例：ゼロダウンタイムでの鍵ローテーション手順

1. **新鍵（`v=2`）を発行**し、アプリへ配信する（旧鍵 `v=1` は復号専用として保持）。
2. **書き込み切り替え**: 新規登録・更新レコードはすべて `v=2` で暗号化する。読み取り時はレコード内の `v` を見て `v=1` または `v=2` で復号する。
3. **バックグラウンド再暗号化**: `v=1` のレコードを少量ずつバッチ処理で読み出し、`v=2` で再暗号化して更新する。
4. **旧鍵の無効化**: `SELECT COUNT(*) FROM ... WHERE (col->>'v')::int = 1` が `0` になり、かつ旧バックアップの保持期間も過ぎたことを確認してから `v=1` を無効化する。

補足：

- 旧鍵の「無効化」は削除ではありません。削除する場合は、さらに待機期間を設けます（4.3 の「鍵の削除保護」）。
- **バージョン番号がないと**、どの鍵で復号すればよいか分からず、全データを一度に止めて入れ替えるしかなくなります。だから**最初からデータに `v` を入れておく設計**が大切です。
- ブラインドインデックスの HMAC 鍵を替える場合は、新しい鍵で計算したインデックス列を別に用意し、両方の列を並行して保持してから切り替えます。同じ値でも鍵が変わるとハッシュ値が変わるためです。

#### ③ DB のパスワード：Secrets Manager に任せる

- **AWS RDS**：`ManageMasterUserPassword` を有効にすると、マスターパスワードを Secrets Manager が生成・保管・自動ローテーションします。人がパスワードを見ることは一度もありません。
- **アプリ用ユーザーのやり方**は2通りあります。
  - **シングルユーザー方式**：同じユーザーのパスワードを書き換えます。切り替えの瞬間に接続が失敗する可能性があります。
  - **交互ユーザー方式**：`app_user_a` と `app_user_b` を交互に更新します。一方を更新している間はもう一方が使えるので、ダウンタイムがありません。
- **アプリ側の作法**：パスワードを起動時に1回だけ読むのではなく、Secrets Manager から取得してキャッシュします。認証に失敗したら、取得し直して再試行します。
- **いちばん良いのは「パスワードを持たない」こと**：IAM DB 認証や Entra ID 認証を使えば、短い期限のトークンで接続するので、ローテーション自体がほぼ不要になります。

チェックリストでは、①と②が `CR-05`（鍵ローテーションと削除保護）、③が `IA-04`（シークレット管理とローテーション）に当たります。

### 4.5 確認方法と集める証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| 保存時暗号化（本体・レプリカ・バックアップ） | クラウドDBの設定値（`StorageEncrypted: true`、`KmsKeyId` 等）、スナップショット一覧の暗号化属性 |
| アプリ層暗号化・パスワードハッシュ | 暗号化・ハッシュ化処理のソースコードレビュー、DB内の実レコード（暗号文・Argon2id等になっているかの標本確認） |
| KMSポリシーと職務分離 | KMSキーポリシー・IAMポリシーの一覧（`kms:Decrypt` 権限を持つ主体が最小限か、DBAと分離されているか） |
| 鍵ローテーションと削除保護 | KMSの自動ローテーション設定、鍵削除イベントの監査・アラート設定 |

---

## 5. 二次流出経路を深める

> 原本：[05_leakage_paths_and_secondary_copies.md](../05_leakage_paths_and_secondary_copies.md) 5.2・5.3・5.4・5.5・5.6

### 5.1 スナップショットの外部共有を組織として禁止する

個々の担当者の注意に頼らず、組織全体のポリシーで「そもそもできない」ようにします。

#### 実例：AWS Organizations SCP でスナップショットの外部共有と公開を禁止するポリシー

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyPublicAndExternalRDSSnapshotSharing",
      "Effect": "Deny",
      "Action": [
        "rds:ModifyDBSnapshotAttribute",
        "rds:ModifyDBClusterSnapshotAttribute"
      ],
      "Resource": "*",
      "Condition": {
        "ForAnyValue:StringNotEquals": {
          "rds:ValuesToAdd": ["111122223333", "444455556666"]
        }
      }
    }
  ]
}
```
※ 許可する自社バックアップ専用アカウントID以外（特に `"all"` による一般公開）へのスナップショット共有を組織レベルでブロックする例。

> 条件キー `rds:ValuesToAdd` は公式の一覧で確認できませんでした。適用前に必ず検証してください（[精査メモ 1](README.md#適用前に確認が必要なもの)）。

### 5.2 ログに混ざっていないかを定期的に探す

基本編では「出さない設定」を入れました。応用では、**実際に出ていないかを検査**します。

#### 実例：ログ基盤での混入検査クエリ例（CloudWatch Logs Insights）

```text
# アプリログやDBログにメールアドレスやBearerトークンが平文混入していないか定期検査
fields @timestamp, @logStream, @message
| filter @message like /(?i)(bearer\s+[a-z0-9\-_\.]+|password["']?\s*[:=]\s*["']?[^"'\s]+|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/
| sort @timestamp desc
| limit 50
```

Bearerトークン、`password=...` の形、メールアドレスの3パターンを正規表現で探しています。

### 5.3 連携先での権限劣化（DWH・検索・キャッシュ・AI）

「本番DBは厳しく絞っているのに、分析基盤（BigQuery、Snowflake、Redshift 等）には全テーブルが毎日そのまま同期され、全社員がクエリできる」という構造は、とてもよく見られる重大な盲点です。

- **分析基盤（DWH / データレイク / BI）への連携**：
  - ETL / CDC（変更データキャプチャ）パイプラインの段階で、分析に不要な機微列を除外・ハッシュ化・仮名化してから転送しているか。
  - どうしても機微情報を分析基盤へ載せる場合、本番DBと同等の列レベルアクセス制御（BigQueryのポリシータグ、Snowflakeのマスキングポリシー等）と監査ログが適用されているか。
- **検索エンジン・キャッシュ・メッセージキュー**：
  - Elasticsearch / OpenSearch、Redis / Memcached、Kafka / SQS などの周辺基盤に機微情報が複製されている場合、通信暗号化・認証・保存暗号化・有効期限（TTL）が設定されているか。
- **生成AI・RAG・機械学習基盤への投入**：
  - DB内の機微情報を外部LLM APIへ送信していないか、または契約上「学習不使用・ゼロデータ保持」等の要件を満たした経路のみに限定しているか。
  - RAG（検索拡張生成）のベクトルデータベースにDB由来の機微テキストを格納する場合、元DBのアクセス権限（テナント境界・ロール権限）が検索時にも正しく引き継がれるか。

#### 実例：CDC（Debezium）での機微列除外設定

本番DBからデータウェアハウスへ変更データを流す際、パイプラインの入口で機微列を物理的に落とす設定例です。

```json
{
  "name": "prod-pg-to-dwh-connector",
  "config": {
    "connector.class": "io.debezium.connector.postgresql.PostgresConnector",
    "table.include.list": "app.users,app.orders",
    "column.exclude.list": "app.users.email,app.users.phone_number,app.users.password_digest,app.users.my_number_encrypted,app.users.address_encrypted"
  }
}
```

基本編の分類台帳（`export_to_dwh: false`）と、この `column.exclude.list` が一致しているかを自動で照合できると、設定漏れを防げます。

### 5.4 管理画面・運用ツール・端末からの持ち出し

- **管理画面のCSVエクスポート統制**：社内管理画面に「顧客一覧CSVダウンロード」のような機能がある場合、権限が最小限の担当者に限定され、ダウンロード時に理由入力・件数上限（例: 1回1,000件まで）・監査ログ記録・異常件数アラートが機能しているか。
- **DBクライアントツールの管理**：運用者が使うGUIクライアント（DBeaver、TablePlus、DataGrip、pgAdmin 等）において、クエリ結果のローカル保存や認証情報の平文キャッシュが残らない運用になっているか。原則としてブラウザ上の管理されたクエリ環境やVDI（仮想デスクトップ）経由での閲覧にとどめるのが望ましい。

### 5.5 確認方法と集める証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| バックアップ・ストレージ保護 | バックアップ先バケットの公開ブロック設定、IAMポリシー、クロスアカウント共有制限（SCP等）、不変ロック設定 |
| ログ・APMへの混入有無 | DBのログ設定パラメータ、アプリのログフィルタ設定、実際のログ基盤（CloudWatch/Datadog/Sentry等）を個人情報パターンで検索した結果 |
| 連携先データフロー | データ連携構成図、CDC/ETLジョブの除外・マスキング定義、DWH側の権限一覧 |
| 管理画面エクスポート | CSV出力機能の一覧、認可設定、出力時の監査ログサンプル |

---

## 6. 監査ログと異常検知を深める

> 原本：[06_auditing_detection_and_incident_response.md](../06_auditing_detection_and_incident_response.md) 6.3・6.4・6.5

### 6.1 異常検知ルールを設計する

ログを「溜めているだけ」では早期発見につながりません。漏洩の兆候を自動で検知し、対応チームへ通知する仕組みが必要です。

| 検知カテゴリ | 具体的な異常パターン | 想定される脅威 |
| :--- | :--- | :--- |
| **大量データ抽出** | 通常1〜数十件しか返さないAPIやユーザーから、数千〜全件の `SELECT` や `COPY` が実行された | 内部不正による全件持ち出し、SQLインジェクションによるダンプ |
| **未承認・異常経路アクセス** | 普段と異なる接続元IP・サブネット、深夜・休日の特権ログイン、通常アプリ以外のクライアントツール（`psql`/`pg_dump`/`mysqldump`）からの接続 | 認証情報漏洩、侵害された端末からの横展開 |
| **権限・設定の改変** | 申請・デプロイ時間外での `GRANT`、`CREATE ROLE`、パブリックアクセス設定変更、スナップショットの外部共有 | 永続化（バックドア作成）、裏口からのデータ持ち出し |
| **認証・クエリの異常急増** | 短時間での大量のログイン失敗、大量のSQL構文エラーや権限エラー（`permission denied`） | 総当たり攻撃、SQLインジェクションの探索（偵察） |
| **ハニートークン / カナリア検知** | 業務上絶対に参照されない架空の機微レコード（カナリアデータ）への `SELECT` が発生した | 無差別なテーブル全件スキャンや内部覗き見 |

#### 実例：SIEM / CloudWatch Logs Insights での異常検知クエリ例

**1. 予期しないクライアント（`pg_dump` / `psql` 等）や特権ロールによる機微テーブル参照の検知**

```text
fields @timestamp, @message
| filter @message like /AUDIT: (OBJECT|SESSION)/
| filter @message like /(pg_dump|COPY .* TO|app\.kyc_documents|GRANT |ALTER ROLE |CREATE ROLE )/
| filter @message not like /app_migrator/
| sort @timestamp desc
```

**2. 短時間での連続認証失敗（総当たり攻撃の検知）**

```text
fields @timestamp, @message
| filter @message like /FATAL:  password authentication failed/
| stats count(*) as fail_count by bin(5m)
| filter fail_count >= 10
```

### 6.2 カナリアレコード：触れた瞬間に鳴る罠

#### 実例：カナリアレコード（ハニートークン）による全件ダンプ検知

顧客テーブルに「通常業務の画面やAPIからは絶対に参照されない架空の1レコード（例: `id = '00000000-0000-0000-0000-000000000001'`、`email = 'canary-alert@internal.example'`）」を混ぜておき、監査ログまたはクエリプロキシ側でそのID／メールを含む結果返却・参照を検知した瞬間に重大アラートを発報する。これにより、`SELECT * FROM users` のような無差別全件抽出を高い確度で捉えられる。

仕組みは単純です。正規の業務では誰も読まない行を1つ紛れ込ませておき、その行が読まれたら「誰かが全件をなめている」と判断します。

### 6.3 漏洩が疑われたときの初動

![漏洩疑い時の初動4ステップ](diagrams/13_incident_response.svg)

- **初動手順書（プレイブック）の整備**：DB侵害や機微情報漏洩が疑われた際に、誰が何をどの順で行うかが明文化されているか。
  1. **封じ込め**：侵害されたアカウント・セッションの強制切断、認証情報・APIキーの即時失効・ローテーション、必要に応じたネットワーク遮断。
  2. **証跡保全**：サーバーやログを上書き・破棄する前に、監査ログ・DBスナップショット・接続履歴・アプリログを保全する。
  3. **影響範囲の特定**：監査ログとクエリ履歴から「いつからいつまで、どのテーブルの何件のレコードが参照・持ち出されたか」を特定できる状態になっているか。
  4. **報告・通知**：法令（個人情報保護委員会への速報・確報、本人通知など）や契約（顧客・決済代行会社への通知）の期限内に動ける連絡体制があるか。
- **定期的な机上訓練（テーブルトップ演習）**：作成した手順書を使って、実際に「DBパスワード流出」「全件ダンプ検知」などのシナリオで訓練を行っているか。

#### 実例：侵害疑い時の即時封じ込めコマンド（PostgreSQL）

```sql
-- 1. 現在の接続セッション・実行中クエリ・接続元IPを一覧確認（まず証跡として保存する）
SELECT pid, usename, application_name, client_addr, backend_start, state, LEFT(query, 200) AS query_head
FROM pg_stat_activity
WHERE datname = current_database()
ORDER BY backend_start;

-- 2. 侵害が疑われるロールの新規ログインを即時禁止する
ALTER ROLE compromised_user NOLOGIN;

-- 3. 該当ロールの既存セッションをすべて強制切断する
SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE usename = 'compromised_user'
  AND pid <> pg_backend_pid();
```

順番に意味があります。①まず現状を記録する（切断すると消える情報のため）、②新しいログインを止める、③すでにつながっている接続を切る。②を飛ばして③だけ行うと、すぐに再接続されます。

### 6.4 確認方法と集める証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| 監査ログの有効化と範囲 | DBパラメータ（`pgaudit.log`、`pgaudit.role` 等）、クラウド監査ログ設定（コントロールプレーン＋データプレーン） |
| ログの外部保全と改ざん防止 | SIEM・アーカイブバケットへの転送設定、バケットのWORM/削除拒否ポリシー、IAM権限一覧 |
| 異常検知ルールと発報実績 | SIEM・監視ツールのアラートルール定義一覧、直近のテスト発報または対応履歴 |
| インシデント対応体制 | DB侵害対応プレイブック、過去の訓練実施記録、緊急連絡網 |

---

## 7. 堅牢化とアプリ境界防御を深める

> 原本：[07_hardening_and_application_defense.md](../07_hardening_and_application_defense.md) 7.2・7.3・7.4・7.5・7.6

### 7.1 危険な機能を無効にする

DBエンジンには管理用や互換性のための強力な機能があります。攻撃者にSQL実行権限を一部でも奪われると、それらを踏み台にしてOS乗っ取りやファイル窃取へ進まれることがあります。

- **OSコマンド実行・外部ファイル読み書きの制限**：
  - PostgreSQL: `COPY ... FROM/TO PROGRAM`、`pg_read_server_files`、`pg_write_server_files`、`pg_execute_server_program`、信頼できない手続き言語（`plpythonu`、`plperlu` 等）が一般ユーザーから使えないよう制限されているか。
  - MySQL: `secure_file_priv` が適切に制限（または無効化）されているか、`local_infile` が不要なら `OFF` になっているか。
  - SQL Server: `xp_cmdshell`、OLE Automation Procedures、不要なリンクサーバーが無効化されているか。
- **不要な拡張機能・外部接続機能の削除**：業務で使わない外部データラッパー（FDW）、`dblink`、ネットワーク通信を行う拡張機能が無効化されているか。
- **デフォルト資産の削除**：インストール直後に作られるテスト用データベース（`test` 等）、サンプルデータ、匿名ユーザー、初期パスワードのままのアカウントが残っていないか。
- **リソース制限（可用性・DoS耐性）**：1ユーザー／1セッションあたりの最大接続数、ステートメントタイムアウト（`statement_timeout` 等）、アイドルセッションタイムアウトが設定されているか。

#### 実例：PostgreSQL / MySQL の危険機能チェックと堅牢化設定

**PostgreSQL での点検と制限例**

```sql
-- インストール済みの拡張機能一覧を確認（不要な dblink, postgres_fdw, file_fdw, plpythonu 等がないか）
SELECT extname, extversion FROM pg_extension ORDER BY extname;

-- サーバーファイル読み書き・プログラム実行権限を持つメンバーの確認
SELECT r.rolname AS granted_role, m.rolname AS member
FROM pg_auth_members am
JOIN pg_roles r ON am.roleid = r.oid
JOIN pg_roles m ON am.member = m.oid
WHERE r.rolname IN ('pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program');

-- アプリ用ロールにタイムアウトと接続数上限を設定（重い抽出クエリやDoSを抑制）
ALTER ROLE app_runtime SET statement_timeout = '15s';
ALTER ROLE app_runtime SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE app_runtime CONNECTION LIMIT 100;
```

**MySQL での点検と堅牢化例**

```sql
-- ローカルファイル読み込み・書き出し設定の確認
SHOW VARIABLES WHERE Variable_name IN ('local_infile', 'secure_file_priv', 'require_secure_transport');
```
```ini
# my.cnf 推奨設定
[mysqld]
local_infile = OFF
secure_file_priv = NULL     # LOAD DATA / SELECT INTO OUTFILE を完全無効化
```

### 7.2 ORMでも起きるSQLインジェクション：`ORDER BY`

「ORMを使っているからSQLインジェクションは起きない」は過信です。ORM（ActiveRecord、Prisma、SQLAlchemy、Hibernate 等）を使っていても、`raw()`、`execute()`、`order(params[:sort])` のような生SQL・動的識別子（列名・テーブル名・ソート順）の埋め込み箇所は温床になります。

特に見落とされやすいのが並び順です。プレースホルダは**値にしか使えず、列名や `ASC`/`DESC` には使えない**ため、開発者が文字列補間を使ってしまいがちです。対策は、入力をそのまま使わず、**許可リストで固定の文字列に変換**することです。

#### 実例：ORM使用時でも見落とされやすい「動的ソート列（`ORDER BY`）」のインジェクション

```python
# 悪い例：ユーザー入力を ORDER BY 句へ直接展開
sort_col = request.args.get("sort", "created_at")
sort_dir = request.args.get("dir", "desc")
cursor.execute(f"SELECT id, title FROM app.orders ORDER BY {sort_col} {sort_dir}")

# 良い例：厳格な許可リスト（辞書マッピング）で固定文字列に変換
ALLOWED_SORT_COLS = {"created_at": "created_at", "amount": "total_amount"}
ALLOWED_DIRS = {"asc": "ASC", "desc": "DESC"}

col = ALLOWED_SORT_COLS.get(request.args.get("sort"), "created_at")
direction = ALLOWED_DIRS.get(request.args.get("dir", "").lower(), "DESC")
cursor.execute(f"SELECT id, title FROM app.orders ORDER BY {col} {direction}")
```

良い例でも `f"..."` を使っていますが、埋め込まれる `col` と `direction` は辞書に書かれた固定文字列だけです。利用者の入力は辞書のキーを選ぶためにしか使われません。

### 7.3 接続プールでのセッション変数汚染

RLS（[3.3節](#33-行レベルセキュリティrlswhere-の書き忘れをdbが防ぐ)）でテナントIDをセッション変数に入れる場合、接続プール（PgBouncer 等）と組み合わせると事故が起きます。

![接続プールでのRLSセッション変数汚染](diagrams/11_pool_rls_contamination.svg)

接続プールは、DB接続を使い回します。`SET` で設定した変数は**接続に残り続ける**ため、次にその接続を借りた別の顧客のリクエストが、前の顧客のテナントIDのまま動いてしまいます。

#### 実例：コネクションプーリング（PgBouncer等）環境での RLS セッション変数汚染の防止

```sql
-- 悪い例：セッション全体に残る SET（プール返却後も変数が消えない）
SET app.current_tenant_id = '11111111-1111-1111-1111-111111111111';
SELECT * FROM app.invoices;

-- 良い例：トランザクション内限定で、COMMIT/ROLLBACK時に自動消去される SET LOCAL
BEGIN;
SET LOCAL app.current_tenant_id = '11111111-1111-1111-1111-111111111111';
SELECT * FROM app.invoices;
COMMIT;
```

`SET LOCAL` はトランザクションの中だけ有効で、`COMMIT` / `ROLLBACK` で自動的に消えます。接続を返す時点で変数が残りません。

### 7.4 構成管理と設定ドリフト検知

「構築時は安全だったが、障害対応や運用変更を繰り返すうちに設定が緩んでいた」という劣化を**設定ドリフト**と呼びます。これを防ぐ仕組みを評価します。

- **IaC（Infrastructure as Code）による一元管理**：DBインスタンス、パラメータグループ、ネットワーク、セキュリティグループ、IAM、KMS、バックアップ設定が Terraform 等でコード管理され、変更はプルリクエストのレビューを経て適用されているか。
- **コンソールからの手動変更の検知**：本番環境で管理コンソールから直接設定変更が行われた際、自動検知してアラートが出るか（AWS Config、CloudTrail、Terraform の定期 `plan` 差分検知等）。
- **CSPM / ベンチマークによる自動継続検査**：クラウドセキュリティ態勢管理（CSPM: AWS Security Hub、Google Security Command Center、Microsoft Defender for Cloud、Wiz、Prowler 等）により、CIS Benchmark 等の基準に対する違反（パブリック公開、暗号化無効、バックアップ無効、古いエンジン等）が毎日自動で検査・通知されているか。

### 7.5 よくある失敗

1. **EOL間近・EOL切れのDBバージョン放置**: アップグレード検証の手間を先送りし、セキュリティパッチが提供されない状態で本番稼働を続けている。
2. **「ORMを使っているからSQLインジェクションは起きない」という過信**: 検索ソート順や集計クエリの `raw` 記述から突破される。
3. **コネクションプーリング環境でのセッション変数汚染**: RLS用のテナントIDが前のリクエストのまま残り、他社データが見えるバグ・漏洩を引き起こす。
4. **一度監査を通ったら放置**: 構築時のチェックリスト確認だけで終わり、半年後の構成変更でセキュリティグループが開いていても誰も気づかない。

### 7.6 確認方法と集める証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| バージョン・パッチ状況 | 全DBインスタンスのエンジンバージョン一覧、EOL日付との突合、自動アップグレード設定 |
| 不要機能・危険設定の無効化 | DBパラメータグループ・設定ファイル、`pg_extension` 一覧、`secure_file_priv` / `local_infile` 設定値 |
| SQLインジェクション対策 | SAST（静的解析）のスキャン結果・CI設定、生SQL利用箇所の棚卸し、脆弱性診断（ペネトレーションテスト）報告書 |
| 継続的態勢管理（CSPM / IaC） | CSPMツールの最新スコア・違反一覧、IaCリポジトリと実環境の差分（ドリフト）チェック履歴 |

---

次は [応用編B（評価の実務）](03_practice.md) です。ここまでの知識を、実際のシステムの評価・是正にどう使うかを扱います。
