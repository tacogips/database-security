# 基本編：7つの壁と、各層で最初にやること

[← まとめの入口](README.md) | [次へ：応用編A（技術を深める）→](02_advanced.md)

この基本編を読み終えると、次のことができるようになります。

- データベースを守る7つの層を、それぞれ**何のためにあるか**説明できる
- 各層の「これだけは外せない」設定を、実例を見て判断できる
- 自分のシステムに**致命的な穴**がないかを8項目で確認できる

各層は「なぜ必要か → 何をするか → 実例 → よくある失敗」の順で説明します。深掘りは[応用編A](02_advanced.md)、評価の実務は[応用編B](03_practice.md)、検索エンジンとファイルストレージは[応用編C](04_search_and_storage.md)に分けてあります。

---

## 0. 考え方：壁は1枚では足りない

![多層防御の全体像](diagrams/01_defense_in_depth.svg)

真ん中の機微データに届くには、攻撃者はすべての壁を越える必要があります。逆に言えば、**どれか1枚に頼っていると、その1枚が破られた時点で終わり**です。

- ネットワークを閉じていても、アプリの脆弱性や内部不正で抜かれることがある
- 暗号化していても、権限を持つアカウントが乗っ取られれば復号されたデータを読まれる

もう1つ大事なのが図の右側です。バックアップやログなどの**コピーは壁の外に出ていきます**。本体だけ固めても、コピーが無防備なら同じことです（⑤の層）。

---

## 1. データ分類と最小化：持たないものは漏れない

> 原本：[01_data_governance_and_minimization.md](../01_data_governance_and_minimization.md) 1.1・1.2・1.4

### なぜ必要か

対策の出発点は「**何を守っているかを正確に知る**」ことと「**不要な機微情報を持たない・残さない**」ことです。存在を把握していない列に個人情報が紛れていれば、どれほど他の壁が厚くても守りようがありません。

### 何をするか

**(1) 機微情報を種類ごとに分けて、守る強さを決める**

| カテゴリ | 具体例 | 漏洩時の主なリスク | 求められる標準的な扱い |
| :--- | :--- | :--- | :--- |
| **認証情報・秘密鍵** | パスワード、APIキー、OAuthトークン、秘密鍵、セッションID | 不正ログイン、アカウント乗っ取り、他システムへの連鎖侵害 | パスワードは不可逆ハッシュ化。トークン・鍵はアプリ層暗号化＋短寿命化 |
| **決済・金融情報** | クレジットカード番号、口座番号、取引履歴 | 金銭的被害、PCI DSS違反、決済代行契約の停止 | 原則自社DBに保持しない（決済代行へトークン化委譲）。CVV等は保存禁止 |
| **要配慮個人情報・法定識別番号** | 病歴・診療情報、マイナンバー、運転免許証・パスポート番号 | 重大なプライバシー侵害、法定の報告義務・行政処分 | 厳格なアクセス分離、項目単位暗号化、閲覧監査、最短保持期間 |
| **一般の個人情報（PII）** | 氏名、住所、電話番号、メールアドレス、生年月日、IPアドレス（照合可能な場合） | 標的型攻撃・詐欺への悪用、信頼失墜、個人情報保護法上の報告対象 | 最小権限、通信・保存暗号化、持ち出し制限、マスキング |
| **企業秘密・顧客機密** | 未公開財務情報、契約条件、顧客の業務データ、ソースコード | 競争力喪失、秘密保持契約（NDA）違反、損害賠償 | テナント分離、参照権限の細分化、エクスポート統制 |

**(2) どの列に何が入っているかを台帳にする**

組織で機密区分（例：`public` / `internal` / `confidential` / `restricted_pii` / `prohibited`）を決め、テーブルの列ごとに記録します。新しい列を足すときに台帳の更新を必須にしておくと、気づかないうちに機微情報が増えるのを防げます。`memo` や `payload` のような自由記述・JSON列は、想定外の個人情報が入り込みやすいので定期的に中身を検査します。

**(3) 保存してはいけないものを決める**

次の項目は、ルールとして保存を禁止し、スキーマ検査やコードレビューで弾きます。

- クレジットカードのセキュリティコード（CVV / CVC）、磁気ストライプデータ、暗証番号（PIN）
- 平文パスワード、平文の秘密の質問の回答
- 外部サービス連携用の長寿命マスターキーの平文

決済情報や本人確認書類のように自社で持つリスクが極めて高いデータは、専門の外部サービス（決済代行、eKYC事業者など）に預け、自社DBには参照用トークン（例：`cus_xxx`、`pm_xxx`）だけを持ちます。これを**トークン化**と呼びます。

**(4) 本番データを開発環境にそのままコピーしない**

実際の事故では「本番DBは堅牢だったが、本番ダンプを復元した開発環境から漏れた」という例が少なくありません。開発・検証環境には、架空の合成データか、機微情報を元に戻せない形に変換したデータだけを入れます（安全な渡し方は[応用編A 1.2](02_advanced.md#12-非本番環境へ渡す前の匿名化)）。

### 実例1：列単位の分類台帳（`db/data_classification.yml`）

スキーマ定義と並べてリポジトリで管理し、CIで「新規列が台帳に未登録なら失敗」「`prohibited` パターンに一致する列名なら失敗」とすることで、無自覚な機微情報追加を防げます。

```yaml
# db/data_classification.yml
version: 1
tables:
  users:
    owner: "identity-team"
    retention_policy: "退会後90日で機微列を物理スクラブ"
    columns:
      id:
        classification: internal
        encryption: storage_only
        export_to_dwh: true
      email:
        classification: pii
        encryption: app_aead_and_blind_index
        masking_in_non_prod: "fake_email_deterministic"
        export_to_dwh: false
      password_digest:
        classification: secret
        encryption: argon2id_hash
        masking_in_non_prod: "fixed_dummy_hash"
        export_to_dwh: false
      my_number_encrypted:
        classification: restricted_pii
        encryption: app_aead_kms_isolated
        masking_in_non_prod: "null"
        export_to_dwh: false
      deleted_at:
        classification: internal
        encryption: storage_only
        export_to_dwh: true
```

読み方：列ごとに「機密区分（`classification`）」「暗号化の方式（`encryption`）」「開発環境ではどう伏せるか（`masking_in_non_prod`）」「分析基盤へ流してよいか（`export_to_dwh`）」を宣言しています。この1枚が、後の層（暗号化、マスキング、連携先の統制）すべての判断基準になります。

### 実例2：既存DBから機微列・禁止列の候補を洗い出すSQL（PostgreSQL）

台帳がまだ無い場合の最初の一歩です。システムカタログ（`information_schema.columns`）を正規表現で検索し、未把握の機微列や禁止列の候補を一覧にします。

```sql
-- 機微情報や保存禁止項目に該当しそうな列名を抽出（PostgreSQL）
SELECT
    table_schema,
    table_name,
    column_name,
    data_type
FROM information_schema.columns
WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
  AND (
      column_name ~* '(pass(word|wd)?|secret|token|api_?key|private_?key|cvv|cvc|card_?num|pan|pin)'
      OR column_name ~* '(email|mail|phone|tel|address|zip|postal|birth|dob|ssn|my_?number|license|passport|bank|account_?num)'
      OR data_type IN ('json', 'jsonb', 'text') -- 自由記述・JSON列は混入検査対象として別途棚卸し
  )
ORDER BY table_schema, table_name, column_name;
```

### よくある失敗

1. **「とりあえず全部保存」の放置**: 将来分析に使うかもしれないという理由で、不要な個人情報やアクセスログを無期限に蓄積している。
2. **JSON列への丸投げ**: APIリクエストや外部Webhookのペイロード（本文全体）をそのまま `jsonb` 列に保存し、認証ヘッダ（`Authorization: Bearer ...`）や個人情報が無自覚に蓄積している。
3. **論理削除のみの運用**: 退会ユーザーのデータが何年分も生きたまま残っており、漏洩発生時に「退会済みを含む数十万件」と被害が膨らむ。
4. **開発環境での本番データ利用**: デバッグのしやすさを優先して本番DBのコピーを開発者全員が見られる環境に置いている。
5. **不完全なマスキング**: メールアドレスだけダミー化したが、自由記述の `inquiry_body`（問い合わせ本文）や `memo` 列に実在の氏名・電話番号・口座番号がそのまま残っている。

---

## 2. ネットワーク分離と通信暗号化：近づけない、盗み聞きさせない

> 原本：[02_network_and_transport.md](../02_network_and_transport.md) 2.1・2.2・2.4

### なぜ必要か

この層の目的は2つです。

1. **正当な経路以外からDBに到達できない**状態を作る
2. **通信を盗聴・改ざんされても中身を読まれない**ようにする

![ネットワーク分離と正しい接続経路](diagrams/02_network_zones.svg)

図の見方：利用者の通信はロードバランサ → アプリサーバー → DB の順にしか流れません。攻撃者がDBへ直接つなごうとしても、DBにはパブリックIPがなく、セキュリティグループがアプリ以外を拒否するので届きません。人間の運用者は、認証と操作記録が付いた専用の経路だけを使います。

### 何をするか

**(1) DBをインターネットから見えない場所に置く**

- DBにグローバルIPアドレス（パブリックIP）を付けず、プライベートサブネットに配置する
- 公開層（ロードバランサ等）、アプリ層、データ層（DB）を別々のサブネットに分け、DBサブネットにはインターネットゲートウェイへの直接ルートを持たせない
- 本番環境と開発・検証環境は別VPCまたは別アカウントに分け、開発側から本番DBへ到達できないようにする

**(2) 接続元をアプリだけに絞る**

DBのポート（PostgreSQL：`5432`、MySQL：`3306` など）への接続元を、実際にDBを使う特定のアプリサーバー群だけに限定します。「同じVPC内なら全部許可」は広すぎます。DBポート以外の管理用ポート（SSH：`22`、RDP：`3389` など）も不要に開けません。

**(3) 通信を必ず暗号化し、平文を拒否する**

「閉じたネットワークの中だから平文でよい」という考えは、内部への侵入を想定する現在の設計では不十分です。

- DBサーバー側でTLSを**必須**にし、平文の接続要求を拒否する
- TLS 1.2 以上（できれば TLS 1.3）だけを許可する
- クライアント側は「暗号化するだけ」でなく、**接続先が本物のDBかどうかまで検証**する

### 実例3：Terraform（AWS RDS + セキュリティグループ）での悪い設定 vs 良い設定

**悪い設定例（危険）**

- パブリック公開が有効
- セキュリティグループの送信元が VPC 全体（`10.0.0.0/16`）やインターネット全体（`0.0.0.0/0`）
- 外向き通信が全許可

```hcl
# 悪い例：絶対に使ってはならない設定
resource "aws_db_instance" "bad_example" {
  publicly_accessible = true # NG: パブリックIPが付与される
  # ...
}

resource "aws_security_group_rule" "bad_ingress" {
  type              = "ingress"
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/16"] # NG: VPC内の無関係なサーバーからも到達可能
  security_group_id = aws_security_group.db.id
}
```

**良い設定例（推奨）**

- プライベートサブネット配置かつ `publicly_accessible = false`
- 送信元は「このDBを使う特定アプリのセキュリティグループID」のみに限定
- アウトバウンドは不要な外部通信を遮断

```hcl
# 良い例：閉域配置＋送信元SG限定＋アウトバウンド制限
resource "aws_db_instance" "good_example" {
  publicly_accessible    = false
  db_subnet_group_name   = aws_db_subnet_group.isolated_db.name # IGWへのルートがない隔離サブネット
  vpc_security_group_ids = [aws_security_group.db.id]
  storage_encrypted      = true
  # ...
}

resource "aws_security_group" "db" {
  name        = "prod-orders-db-sg"
  description = "Allow PostgreSQL only from orders-app"
  vpc_id      = aws_vpc.prod.id
  # デフォルトの全許可 egress は定義しない（必要な内部通信のみ明示許可）
}

resource "aws_vpc_security_group_ingress_rule" "from_orders_app" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.orders_app.id # アプリSGのみ許可
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}
```

違いは3点です。①パブリックIPを付けない、②送信元をIPアドレスの範囲ではなく**アプリのセキュリティグループそのもの**で指定する、③外向き通信の全許可を定義しない。

### 実例4：PostgreSQL / MySQL のTLS強制とクライアント検証設定

**PostgreSQL サーバー側設定（`postgresql.conf` / `pg_hba.conf`、AWS RDSならパラメータグループ）**

```ini
# postgresql.conf（セルフホストの場合）
ssl = on
ssl_min_protocol_version = 'TLSv1.2'

# pg_hba.conf（平文の host 行を廃止し、hostssl のみ許可）
hostssl  all  all  10.10.20.0/24  scram-sha-256
```

**PostgreSQL クライアント接続文字列（悪い例 vs 良い例）**

```text
# 悪い例1: 暗号化を強制しない（失敗すると平文にフォールバック）
postgresql://app_user@prod-db.internal:5432/app?sslmode=prefer

# 悪い例2: 暗号化はするが証明書とホスト名を検証しない（中間者攻撃に脆弱）
postgresql://app_user@prod-db.internal:5432/app?sslmode=require

# 良い例: CA証明書とサーバーホスト名の一致まで検証する
postgresql://app_user@prod-db.internal:5432/app?sslmode=verify-full&sslrootcert=/etc/ssl/certs/rds-ca-bundle.pem
```

`sslmode` の3段階を整理するとこうなります。

| 設定 | 暗号化 | 相手が本物か確認 | 評価 |
| :--- | :---: | :---: | :--- |
| `prefer` | できれば | しない | 失敗すると黙って平文になる |
| `require` | する | しない | 偽のDBに誘導されても気づけない（中間者攻撃に弱い） |
| `verify-full` | する | する | **これを使う** |

**MySQL サーバー側・クライアント側設定**

```ini
# my.cnf（サーバー側）
[mysqld]
require_secure_transport = ON
tls_version = TLSv1.2,TLSv1.3
```
```bash
# クライアント接続時（証明書とホスト名を検証）
mysql --host=prod-mysql.internal --user=app_user --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/ssl/certs/ca-bundle.pem
```

### よくある失敗

1. **「一時的に」開けたパブリックアクセスの放置**: 初期構築時やデータ移行時にパブリックアクセスを有効にし、そのまま閉じ忘れている。
2. **セキュリティグループの送信元が広すぎる**: VPCのCIDR全体（例: `10.0.0.0/16`）を許可しており、同じVPC内の開発用踏み台やCIランナー、無関係なバッチサーバーから本番DBへ到達できる。
3. **TLS対応しているが「強制」していない**: サーバー側がTLSを受け入れるだけで、平文接続も許可してしまっている（クライアントの設定ミスで平文通信してもエラーにならず気づけない）。
4. **証明書検証の省略**: `sslmode=require` や Node.js の `ssl: { rejectUnauthorized: false }` のように証明書検証を無効化した接続設定がアプリに残っている。
5. **平文接続拒否の未検証**: 設定を入れたつもりでも、実際に `sslmode=disable` で接続試行して拒否されることを確認していない。

5番目は特に重要です。設定を入れたら、**わざと平文（`sslmode=disable`）でつないで、拒否されることを確かめます**。

---

## 3. 認証・認可と特権管理：必要最小限しか触れさせない

> 原本：[03_iam_access_control.md](../03_iam_access_control.md) 3.1・3.2・3.4

### なぜ必要か

ネットワークの次の壁は「**誰が（認証）、どのデータに何をしてよいか（認可）**」の制御です。漏洩の多くは、次の3つから起きます。

- 過剰な権限を持つアプリ用アカウントの悪用
- 共有された管理者パスワードの流出
- 内部関係者が持ち続けている不要な常時アクセス権の悪用

### 何をするか

**(1) 用途ごとにアカウントを分け、それぞれ最小限の権限にする**

![用途別ロール分離と最小権限](diagrams/03_role_separation.svg)

最低限、次のように分けます。

- **アプリケーション実行用（`app_runtime`）**：業務に必要なテーブルの `SELECT` / `INSERT` / `UPDATE` / `DELETE` のみ。スキーマ変更（DDL：`CREATE` / `ALTER` / `DROP`）権限や他スキーマ参照権限を持たない。
- **マイグレーション実行用（`app_migrator`）**：デプロイ時のスキーマ変更のみに利用する専用アカウント。通常のアプリ稼働時には使用しない。
- **読み取り専用・分析用（`analytics_ro`）**：必要な非機微テーブルまたはマスキング済みビューに対する `SELECT` のみ。可能であればリードレプリカに接続先を限定する。
- **運用管理者（DBA）用**：障害対応・設定変更用。通常時は使用せず、必要時のみ一時的に権限を取得する。
- **監視・バックアップ用**：統計情報取得やバックアップ実行に必要な最小限のシステム権限のみ。機微テーブルの実データ参照権限を不要に持たない。

こうしておけば、アプリに脆弱性があっても、攻撃者にできるのは `app_runtime` の範囲までです。あわせて次も確認します。

- アプリ用アカウントに `SUPERUSER`、`rds_superuser`、`ALL PRIVILEGES`、`GRANT OPTION` などの特権が付いていないこと
- PostgreSQL の `PUBLIC` スキーマへの暗黙の作成権限（PostgreSQL 14以前では既定で付与されていた）や、不要なデフォルトロール・匿名ユーザー・テストアカウントが残っていないこと

**(2) 人間は必ず個人のIDでログインする**

- 共通のユーザー名・パスワード（例：`admin`、`root`、`postgres`）で複数人がログインしない。共有アカウントでは「誰が操作したか」を追えず、退職者が出たときの無効化も難しくなる
- 人間のDB接続は組織のシングルサインオン（SSO）基盤やクラウドIAMと連携し、多要素認証（MFA）を必須にする
- 退職・異動した人のアクセス権を遅れなく無効化する

**(3) パスワードをコードに書かない**

- パスワードや接続文字列をGitリポジトリ、Dockerfile、CI設定ファイル、フロントエンド資産に含めない。シークレットスキャン（`gitleaks`、`trufflehog` 等）を常時動かす
- DB認証情報は AWS Secrets Manager、Google Cloud Secret Manager、Azure Key Vault、HashiCorp Vault などの専用基盤に暗号化して保管し、アプリは実行時に取得する
- 静的なパスワードを使う場合は、止めずに定期更新（ローテーション）できる仕組みを持つ
- 十分に長いランダム文字列（例：24〜32文字以上）を使い、認証方式は PostgreSQL なら `md5` ではなく `scram-sha-256`、MySQL なら `mysql_native_password` ではなく `caching_sha2_password` に統一する

### 実例5：PostgreSQL での最小権限ロール分離SQL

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

読みどころ：

- `REVOKE ... FROM PUBLIC` で、全員に暗黙で与えられている権限をまず取り上げる
- `app_runtime` には `GRANT SELECT, INSERT, UPDATE, DELETE` だけ。`CREATE` は与えない
- `ALTER DEFAULT PRIVILEGES` で、今後マイグレーションが作るテーブルにも同じ権限が自動で付くようにする（これを忘れると新テーブルでエラーになり、「面倒だから全権限を付ける」という悪い方向に流れやすい）
- `analytics_ro` には生テーブルの権限を一切与えず、マスキング済みビューだけを見せる

### よくある失敗

1. **アプリがマスターユーザー（`postgres` / `admin` / `root`）で接続している**: アプリケーションの脆弱性がそのままDB全体の完全掌握に直結する。
2. **開発者全員に「念のため」本番の読み取り権限が付与されている**: 退職者や侵害された開発PCから全顧客データが抜き出される最大の原因の一つ。
3. **シークレット管理基盤を使っているが、起動時に環境変数へ平文展開しデバッグ画面で露出する**: エラーページや `/env` 相当の設定ダンプ出力から接続文字列が漏洩する。
4. **マルチテナントで `WHERE` 句頼みになっている**: ORMのスコープ付け忘れ1箇所で他社データが表示・出力されてしまう。

---

## 4. 暗号化：「オンにしたから安全」ではない

> 原本：[04_encryption_and_key_management.md](../04_encryption_and_key_management.md) 4.1・4.2

### なぜ必要か

暗号化の目的は、**ディスク、バックアップ、スナップショット、テーブルの中身が持ち出されても、鍵がなければ読めない状態にする**ことです。

ここで初学者が最もつまずくのが、「クラウドDBの暗号化チェックボックスをオンにしたから安全」という誤解です。暗号化には層があり、**層ごとに防げる攻撃が違います**。

![暗号化の層と平文が見える場所](diagrams/05_encryption_where_plaintext.svg)

図の見方：赤は「平文で見える場所」、緑は「暗号文になっている場所」です。

- **上段A（ストレージ暗号化だけ）**：ディスク上は暗号文ですが、DBエンジンは読み出すときに自動で復号します。だから、SQLで問い合わせれば平文が返ります。SQLインジェクション、DB管理者の覗き見、`pg_dump` はすべて「DBエンジン内」を読むので、Aでは防げません。
- **下段B（アプリ層で項目ごとに暗号化）**：DBに届く前に暗号化するので、DBの中はずっと暗号文です。DBを丸ごと盗まれても読めません。

### 何をするか

**(1) 層ごとの守備範囲を理解して使い分ける**

| 暗号化の層 | 仕組み | 防げる脅威 | 防げない脅威 |
| :--- | :--- | :--- | :--- |
| **ストレージ暗号化 / TDE**（透過的データ暗号化） | ディスクやデータファイル単位で自動暗号化・復号 | 物理ディスク盗難、暗号化済みバックアップ/スナップショットの鍵なし流出 | SQLインジェクション、DB管理者やアプリ権限を悪用した `SELECT`、論理ダンプ（`pg_dump` 等） |
| **DBエンジン内の列暗号化**（`pgcrypto` 等） | DB側の関数で特定列を暗号化 | 一部の参照権限分離（鍵を渡さない場合） | DBサーバー侵害、SQLログに鍵や平文が残るケース、DB管理者による傍受 |
| **アプリケーション層の項目単位暗号化**（クライアント側暗号化） | DBへ送る前にアプリ側で暗号化し、DBには暗号文のみ保存 | DB管理者による覗き見、SQLインジェクションによる直接抽出、DBダンプ流出、DBログへの平文混入 | アプリケーションサーバー自体の乗っ取り＋KMS復号権限の悪用 |
| **トークン化（外部保管庫 / Vault）** | 機微値本体を専用の隔離保管庫に置き、業務DBには代理トークンのみ保存 | 業務DB全体の流出・侵害 | トークン保管庫自体の侵害・復号APIの不正呼び出し |
| **不可逆ハッシュ化** | 元の値に戻せない一方向変換（パスワード等） | DB流出時の元データ復元（適切な計算コスト＋ソルトがある場合） | 弱いアルゴリズム（MD5/SHA-1）やソルトなし時の総当たり・辞書攻撃 |

**(2) ストレージ暗号化は、本体だけでなく付随する場所すべてに効かせる**

- 自動バックアップ・手動スナップショット
- 読み取り専用レプリカ・災害対策（DR）用の別リージョン複製
- トランザクションログ（WAL、バイナリログ、redoログ）および一時ファイル領域

**(3) 特に危険な項目は、アプリ層でも暗号化する**

マイナンバー、外部APIの秘密鍵・アクセストークン、決済関連情報、要配慮個人情報のように、漏れたときの影響が極めて大きい列は、ストレージ暗号化に加えてアプリ層での項目単位暗号化（またはトークン化）を使います（仕組みは[応用編A 4.1](02_advanced.md#41-エンベロープ暗号化鍵を鍵で守る)）。

**(4) パスワードは「暗号化」ではなく「ハッシュ化」する**

パスワードは元に戻す必要がないので、**元に戻せない一方向の変換**（ハッシュ化）で保存します。ポイントは3つです。

- **わざと遅い専用アルゴリズムを使う**：**Argon2id**、**scrypt**、**bcrypt**、または十分な反復回数の **PBKDF2**。1回の計算に時間がかかるので、総当たりが現実的でなくなる
- **速いハッシュは使わない**：`MD5`、`SHA-1`、`SHA-256` などの汎用ハッシュは高速なので、GPUによる総当たりで短時間に解読される
- **ソルトを付ける**：レコードごとにランダムな値（ソルト）を混ぜる。同じパスワードでも別の結果になり、まとめて解読されにくくなる。可能なら、DBの外（シークレット管理基盤やKMS）に置くシステム共通の秘密値（ペッパー）も組み合わせる

### 実例6：安全なパスワード保存形式（PHC文字列形式）

```text
# 良い例：Argon2id（アルゴリズム、バージョン、メモリ・反復・並列コスト、ソルト、ハッシュが自己記述的）
$argon2id$v=19$m=65536,t=3,p=4$c29tZXJhbmRvbXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG

# 悪い例：MD5 や SHA-256 の単純ハッシュ（ソルトなし・高速計算可能で即時解読される）
5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8
```

良い例は `$` で区切られていて、左から「アルゴリズム名」「バージョン」「メモリ量・反復回数・並列数」「ソルト」「ハッシュ本体」が1つの文字列に入っています。設定値が一緒に保存されているので、後からコストを上げても古いレコードを照合できます。

### よくある失敗

1. **「RDS暗号化オン＝項目暗号化済み」と思い込む**: ストレージ暗号化だけで満足し、SQLインジェクションやダンプ持ち出し時に全個人情報が平文で抜かれる。
2. **DB暗号化を後から有効化できず放置**: 初期構築時に暗号化を無効で作成してしまい、マイグレーションの手間から非暗号化のまま本番運用が続いている。
3. **固定の暗号鍵を環境変数に1本だけ置いている**: 鍵のバージョン管理もローテーションもできず、一度漏洩すると全データの再暗号化が困難になる。
4. **DBバックアップは暗号化されているが、別アカウントへコピーした検証用スナップショットや論理ダンプ（`.sql` / `.csv`）が平文**: 最も狙われやすい経路で暗号化が途切れている。

---

## 5. 二次流出経路：コピーにも同じ壁を

> 原本：[05_leakage_paths_and_secondary_copies.md](../05_leakage_paths_and_secondary_copies.md) 5.1・5.2・5.3

### なぜ必要か

実務の重大事故では、本番DBへの正面突破よりも、**DBから派生した二次データ**（バックアップ、ログ、分析基盤、キャッシュ、管理画面のCSV出力）からの漏洩がとても多く見られます。本体をいくら固めても、周りに平文のコピーが緩い権限で置かれていれば意味がありません。

![二次流出経路と封じ方](diagrams/08_secondary_leak_paths.svg)

評価するときは、本番DBから外へ出ていく**すべてのデータの流れ**を洗い出し、それぞれで本番と同等以上の保護が保たれているかを確認します。

### 何をするか

**(1) バックアップ・ダンプを公開させない**

- 保管先ストレージ（Amazon S3、Google Cloud Storage、Azure Blob Storage 等）で、パブリックアクセスブロックをアカウント／バケット単位で強制する
- DBスナップショットを外部のクラウドアカウントへ共有できないよう、組織ポリシーで制限する
- バックアップを別アカウントまたは書き込み後変更不可（WORM）の領域に置き、本番の管理者権限を奪われても消されないようにする
- DBから大量データを書き出す権限（PostgreSQL `COPY TO`、MySQL `SELECT ... INTO OUTFILE`、クラウドのエクスポート権限）を通常アカウントに与えない

**(2) ログに機微情報を出さない**

障害調査用のログは、開発者全員や外部の監視サービスから見えることが多く、そこに個人情報が出ていると「正規の閲覧権限を迂回する抜け道」になります。

- スロークエリログ、エラーログ、全クエリログに、`WHERE email = '...'` のような**実データ（バインド値）を平文で出さない**
- アプリの例外通知で、リクエストパラメータ全体（パスワード、トークン、氏名、住所等）をログやエラー追跡ツールへ送らない
- APMがSQL文を集めるときは、値が自動で `?` に置き換わる設定にする

### 実例7：PostgreSQL とアプリケーションでのログ混入防止設定

**PostgreSQL パラメータ設定（バインド値の平文出力を止める）**

```ini
# スロークエリ記録を有効にする場合でも、バインドパラメータ値は出力しない（PostgreSQL 13+）
log_min_duration_statement = 1000         # 1秒以上のクエリのみ記録
log_parameter_max_length = 0              # 通常ログにバインド値を出さない
log_parameter_max_length_on_error = 0     # エラーログにもバインド値を出さない
```

**アプリケーション側（Ruby on Rails の例：機微パラメータのフィルタリング）**

```ruby
# config/initializers/filter_parameter_logging.rb
Rails.application.config.filter_parameters += [
  :passw, :password, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn,
  :email, :phone, :address, :birth_date, :my_number, :card_number, :cvv
]
```

連携先（DWH、キャッシュ、生成AI）と管理画面CSVの統制は[応用編A 5](02_advanced.md#5-二次流出経路を深める)で扱います。

---

## 6. 監査ログと異常検知：気づける、後から証明できる

> 原本：[06_auditing_detection_and_incident_response.md](../06_auditing_detection_and_incident_response.md) 6.1・6.2

### なぜ必要か

どれほど予防しても、未知の脆弱性、設定ミス、正規の認証情報の盗難、内部不正のリスクはゼロになりません。だから、**起きた瞬間に気づき、後から「誰がどのレコードに触れたか」を証明できる**体制が必要です。

![監査ログの外部保全と検知の流れ](diagrams/12_audit_log_pipeline.svg)

### 何をするか

**(1) 「誰がデータを読んだか」まで記録する**

エラーログや、クラウドの操作記録（DBの作成・削除など）だけでは、「誰がどのテーブルのデータを読んだか」は分かりません。次のイベントを記録します。

- **認証イベント**：ログイン成功・失敗、ログアウト、接続元IPアドレス、使用したTLSバージョン、認証方式
- **権限・アカウント操作**：ユーザー／ロールの作成・削除・変更、`GRANT` / `REVOKE`、パスワード変更
- **スキーマ・設定変更（DDL）**：テーブル・ビュー・トリガー・関数の作成・変更・削除、DBパラメータ変更
- **機微データへのアクセス（DML）**：機微テーブルに対する `SELECT` / `INSERT` / `UPDATE` / `DELETE`、特に人間アカウントや特権アカウントからのアクセス
- **エクスポート・管理操作**：`COPY`、`INTO OUTFILE`、スナップショット作成・共有・エクスポート、監査設定自体の変更

ログには「日時（UTC統一・ミリ秒精度）」「実行主体（個人を特定できるID）」「接続元IP・ホスト名」「対象DB・テーブル」「実行クエリ種別・結果（成功/失敗）」「影響・取得行数」を含めます。一方で、監査ログ自体に機微データの実値（検索条件に書かれたマイナンバーやパスワード等）が残らないよう配慮し、ログの閲覧権限も絞ります。

**(2) ログをDBの外へ逃がし、消せないようにする**

DBサーバーの中だけにログを置くと、DB管理者権限を奪った攻撃者が痕跡を消せます。

- 監査ログをDBの外（別アカウントのログ専用ストレージやSIEM）へほぼリアルタイムに転送する
- 保管先は追記専用（WORM / S3 Object Lock Compliance モード等）にするか、DB管理者から削除・変更権限を完全に切り離す
- 監査ログの無効化、出力レベルの引き下げ、転送の停止が行われた瞬間に最優先アラートを上げる
- 侵害の発覚は数週間〜数か月後になることも多いので、十分な期間（例：最低1年、規制業種では3〜7年）保管する。全システムでNTP等による正確な時刻同期も行う

### 実例8：PostgreSQL `pgaudit` による実用的な監査設定

全テーブルの全 `SELECT` を記録するとログ量が膨大になり性能にも影響します。そこで、**「DDL・権限変更は全体で記録」＋「機微テーブルだけは `SELECT` を含む全操作をオブジェクト監査で記録」**という組み合わせが実務で有効です。

```ini
# postgresql.conf（AWS RDS ではパラメータグループで設定）
shared_preload_libraries = 'pgaudit'
log_connections = on
log_disconnections = on
log_line_prefix = '%m [%p] %q%u@%d/%a %h '  # 時刻、プロセスID、ユーザー、DB、アプリ名、接続元IPを記録

# セッション単位：権限操作・DDL・設定変更を記録
pgaudit.log = 'role, ddl, misc_set'
pgaudit.log_parameter = off                 # バインド値の平文出力を抑止
pgaudit.role = 'rds_pgaudit'                # オブジェクト単位監査用の専用ロール
```

```sql
-- 監査対象にしたい特定の機微テーブルだけを rds_pgaudit ロールに紐づける
CREATE ROLE rds_pgaudit NOLOGIN;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.users, app.kyc_documents, app.payment_methods TO rds_pgaudit;
-- これにより、誰がこれら3テーブルを SELECT しても AUDIT: OBJECT,READ,... が記録される
```

ログを使った異常検知ルールと、漏洩疑い時の初動対応は[応用編A 6](02_advanced.md#6-監査ログと異常検知を深める)で扱います。

---

## 7. 基盤堅牢化とアプリ境界防御：ひび割れから入らせない

> 原本：[07_hardening_and_application_defense.md](../07_hardening_and_application_defense.md) 7.1・7.3

### なぜ必要か

この層では、DBエンジンやOSそのものの弱点（脆弱性や危険な機能の放置）と、DBに最も近い入口である**アプリケーションの境界**を守ります。

ネットワークも暗号化も完璧でも、WebアプリやAPIにSQLインジェクションが1か所あれば、アプリのDB権限を使って全テーブルの機微情報が抜き出されます。

### SQLインジェクションとは

![SQLインジェクションのしくみと対策](diagrams/10_sql_injection.svg)

原因は、**利用者の入力をSQL文に文字列としてつなげてしまう**ことです。つなげた結果、入力の一部が「値」ではなく「SQLの命令」として解釈されます。対策は、SQL文の形を先に固定し、値は別に渡す**パラメータ化クエリ（プリペアドステートメント）**です。

### 何をするか

**(1) SQLは必ずパラメータ化する**

- SQL文の組み立てに文字列結合（`+` や文字列補間）を使わず、すべての動的な値をバインドパラメータとして渡す
- CIで静的コード解析（CodeQL、Semgrep、Brakeman 等）を回し、危険なSQL構築パターンを自動検知する
- DBエラー（テーブル名、列名、SQL構文、スタックトレース）をそのまま画面やAPIレスポンスに出さない。攻撃者にDB構造のヒントを与えてしまう

**(2) サポート期限内のバージョンを使い、パッチを当てる**

- DBエンジン（PostgreSQL、MySQL 等）、OS、拡張機能、アプリ側のDBドライバが、セキュリティサポート期限内（EOLでないこと）にある
- 重大な脆弱性（CVE）が公開されたとき、何日以内に適用するかの基準（例：緊急は7日以内、高は30日以内）を決めて守る
- クラウドのマネージドDBなら、メンテナンスウィンドウを設定したうえでマイナーバージョンの自動適用を有効にする

### 実例9：SQLインジェクションの悪いコード vs 良いコード（Python）

**文字列結合による古典的なSQLインジェクション**

```python
# 悪い例：入力値をそのままSQL文字列に埋め込んでいる
email = request.args.get("email")
cursor.execute(f"SELECT id, full_name FROM app.users WHERE email = '{email}'")

# 良い例：パラメータ化クエリ（プレースホルダ）を使用
cursor.execute("SELECT id, full_name FROM app.users WHERE email = %s", (email,))
```

違いは1行だけです。悪い例は `f"..."` で入力を文に埋め込み、良い例は `%s` を置いて値をタプルで別に渡しています。

ORMを使っていても安全とは限りません。並び順（`ORDER BY`）の指定や、接続プールとの組み合わせで起きる落とし穴は[応用編A 7](02_advanced.md#7-堅牢化とアプリ境界防御を深める)で扱います。

---

## 8. 最初に確認する8つの致命的な不備

> 原本：[README.md](../README.md) 5

時間や人員が限られるときは、まず次の8つがないかを確認します。**1つでも当てはまれば、すぐに直す対象**です。

## 5. 最初に着手すべき重大リスク（クリティカル・トリアージ）

時間や人員が限られる場合、まずは以下の **8つの致命的な不備** が存在しないかを最優先で確認する。1つでも該当すれば、即時の是正対象となる。

1. **インターネットからの直接到達**: パブリックIPアドレスが付与され、かつ送信元制限が `0.0.0.0/0` や広範なIP範囲になっている。
2. **平文パスワードや保存禁止情報の格納**: ユーザーのパスワードが平文または弱いハッシュ（MD5/SHA-1等）で保存されている、あるいはクレジットカードのセキュリティコード（CVV/CVC）等の保存禁止項目が格納されている。
3. **共有管理者アカウントの常用**: 複数の運用者が同じ特権パスワードを使い回しており、個人を特定できない。
4. **本番データの開発・検証環境への生コピー**: マスキングされていない本番ダンプが、セキュリティ統制の緩い開発環境やローカルPCに置かれている。

これまでの層との対応は次のとおりです。

| # | 不備 | 関係する層 | 基本編の該当節 |
| :---: | :--- | :--- | :---: |
| 1 | インターネットからの直接到達 | ② ネットワーク | 2 |
| 2 | 平文パスワード・保存禁止情報 | ① データ、④ 暗号化 | 1、4 |
| 3 | 共有管理者アカウントの常用 | ③ 認証・認可 | 3 |
| 4 | 本番データの開発環境への生コピー | ① データ | 1 |
| 5 | バックアップの公開・過剰共有 | ⑤ 二次流出 | 5 |
| 6 | 認証情報のハードコード | ③ 認証・認可 | 3 |
| 7 | ログへの機微情報出力 | ⑤ 二次流出 | 5 |
| 8 | 監査ログの欠如 | ⑥ 監査 | 6 |

8つを片づけたら、チェックリストで同じく「致命的」とされている次の4つも続けて確認してください：TLSの強制（2節）、アプリ用アカウントに特権がないこと（3節）、ストレージ・バックアップの暗号化（4節）、SQLインジェクション対策（7節）。

---

## 9. 自分たちは今どの段階か：成熟度モデル

> 原本：[README.md](../README.md) 4

評価結果をチームや経営層と共有するときは、4段階で表すと現在地と目標がはっきりします。

![成熟度モデル（4段階）](diagrams/15_maturity_model.svg)

## 4. 成熟度モデル（到達水準の目安）

評価結果をチームや経営層と共有する際は、各領域を4段階の成熟度で表現すると現在地と目標が明確になる。

| レベル | 名称 | 状態の目安 |
| :---: | :--- | :--- |

機微情報を扱う本番データベースでは、**全領域で最低限 Level 3 を満たすこと**を基本目標とし、特に決済情報・要配慮個人情報・認証基盤など影響が大きいシステムでは Level 4 の要素（項目単位暗号化、職務分離、動的認証情報など）を取り入れるのが望ましいとされています。

基本編で扱った内容は、おおむね Level 2 から Level 3 の入口までです。Level 3 を固め、Level 4 へ進む内容が応用編になります。

---

## 基本編のまとめ

| 層 | 最初にやること |
| :--- | :--- |
| ① データ | 機微列の台帳を作る。保存禁止項目を決める。開発環境に本番データを置かない |
| ② ネットワーク | パブリックIPを外す。接続元をアプリだけに絞る。TLSを強制し `verify-full` で検証する |
| ③ 認証・認可 | アプリ・マイグレーション・分析・管理でアカウントを分ける。共有アカウントをやめる。パスワードをコードに書かない |
| ④ 暗号化 | 本体・レプリカ・バックアップを暗号化する。パスワードは Argon2id などでハッシュ化する |
| ⑤ 二次流出 | バックアップを公開させない。ログに実データを出さない |
| ⑥ 監査 | 機微テーブルへのアクセスを記録する。ログをDBの外の消せない場所へ送る |
| ⑦ 堅牢化 | SQLをパラメータ化する。サポート期限内のバージョンでパッチを当てる |

次は [応用編A（技術を深める）](02_advanced.md) へ進んでください。評価や監査の進め方を先に知りたい場合は [応用編B（評価の実務）](03_practice.md) からでも読めます。
