# 2. ネットワーク分離・通信経路・通信暗号化

[← 前へ: 1. データ分類・最小化](01_data_governance_and_minimization.md) | [目次](README.md) | [次へ: 3. 認証・認可と特権管理 →](03_iam_access_control.md)

ネットワーク層の目的は、**「正当な通信経路以外からデータベースに物理的・論理的に到達できない状態（近づけない状態）」**を作ること、および**「通信経路上で盗聴・改ざんされても中身を読まれない状態」**を保証することである。

---

## 2.1 ネットワーク分離と閉域配置

### 評価観点
- **パブリックIPアドレスの非付与**: DBインスタンスにグローバルIPアドレス（パブリックIP）が割り当てられておらず、インターネットから直接接続できないプライベートサブネット（閉域ネットワーク領域）に配置されているか。
- **サブネットの分離（多層ネットワーク構成）**: インターネットに面する公開層（ロードバランサ等）、アプリケーション層、データ層（DB）が別々のサブネットに分離され、DBサブネットにはインターネットゲートウェイ（IGW）への直接ルートが存在しないか。
- **アウトバウンド（外向き）通信の制限**: DBサーバーやDBサブネットからインターネットへの外向き通信が原則遮断されているか。攻撃者がDBサーバー上でコード実行や外部接続拡張を悪用できた場合でも、外部サーバーへデータを持ち出せない（データ流出・C2通信の遮断）設計になっているか。
- **環境間のネットワーク分離**: 本番環境と開発・検証環境が別VPC（仮想プライベートクラウド）または別クラウドアカウント／プロジェクトに分離され、開発環境のネットワークから本番DBへ到達できないか。

### 具体例1：Terraform（AWS RDS + セキュリティグループ）での悪い設定 vs 良い設定

**悪い設定例（危険）**:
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

**良い設定例（推奨）**:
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

---

## 2.2 接続元の厳格な制限（インバウンド制御）

### 評価観点
- **最小限の送信元許可**: ファイアウォール、セキュリティグループ、ネットワークACL（アクセス制御リスト）において、DBポート（PostgreSQL: `5432`、MySQL: `3306` 等）への接続元が、実際にDBへ接続する特定のアプリケーションサーバー群（セキュリティグループIDや特定の狭いIP範囲）のみに限定されているか。
- **サービス間分離（マイクロサービス構成の場合）**: 複数サービスが同居する環境で、サービスAのアプリケーションからサービスBの専用DBへネットワーク的に到達できないよう分離されているか。
- **デフォルトポート・不要ポートの整理**: DBポート以外の管理用ポート（SSH: `22`、RDP: `3389` 等）が不要に開放されていないか。

---

## 2.3 運用者・保守者の接続経路統制

障害調査や緊急メンテナンスのために人間がDBへ接続する経路は、最も狙われやすく管理が緩みやすい箇所である。

### 評価観点
- **直接接続の禁止**: 運用者の端末（自宅やオフィスPC）から、パブリック経由またはIP許可リストのみで本番DBへ直接接続する構成になっていないか。
- **管理された中継経路の利用**: 接続が必要な場合は、認証・認可・操作記録が強制される経路に限定されているか。
  - セッション管理サービス経由のポートフォワーディング（AWS Systems Manager Session Manager、Google Cloud IAP、Azure Bastion、Teleport、Boundary など）
  - 閉域VPN（仮想専用線）＋堅牢化された踏み台サーバー（Bastion Host）
- **踏み台サーバー自体の保護**: 踏み台サーバーを利用する場合、SSHポートをインターネットへ公開せず、多要素認証（MFA）、セッション録画・コマンド監査、データ持ち出し制限（SCP/SFTPやクリップボード転送の制限）、必要時のみ起動する運用が行われているか。

### 具体例2：運用者が安全にDBへ接続するコマンド例

**AWS Systems Manager Session Manager（パブリックIPなし・SSHポート開放なし）**:
```bash
# 踏み台EC2（SSHポート閉鎖・パブリックIPなし）を経由してローカルの15432番へ転送
aws ssm start-session \
  --target i-0123456789abcdef0 \
  --document-name AWS-StartPortForwardingSessionToRemoteHost \
  --parameters '{"host":["prod-db.xxxx.ap-northeast-1.rds.amazonaws.com"],"portNumber":["5432"],"localPortNumber":["15432"]}'
```

**Google Cloud SQL Auth Proxy（IAM認証＋自動TLS暗号化）**:
```bash
# プライベートIPのインスタンスへ、IAM認証と自動mTLS付きで接続
cloud-sql-proxy --private-ip --auto-iam-authn my-project:asia-northeast1:prod-pg-instance --port 15432
```

---

## 2.4 通信の暗号化（TLS）と証明書検証

「閉域ネットワーク（VPC内部）だから平文通信でよい」という前提は、クラウド共有基盤や内部侵害（中間者攻撃・パケット盗聴）を想定する現代のゼロトラスト設計では不十分である。

### 評価観点
- **TLSの強制（平文接続の拒否）**: DBサーバー側で TLS（Transport Layer Security：通信暗号化プロトコル）の使用が必須（強制）に設定され、平文での接続要求が拒否されるか。
- **安全なプロトコルバージョンと暗号スイート**: TLS 1.2 以上（望ましくは TLS 1.3）のみを許可し、脆弱性が既知である SSLv3、TLS 1.0、TLS 1.1 および弱い暗号スイートが無効化されているか。
- **サーバー証明書の検証（クライアント側設定）**: アプリケーションやクライアント側で、単に「暗号化するだけ（`sslmode=require` 等）」に留まらず、**認証局（CA）証明書の検証とホスト名一致検証**（PostgreSQLなら `sslmode=verify-full`、MySQLなら `ssl-mode=VERIFY_IDENTITY`）を行っているか。
- **内部通信・レプリケーション通信の暗号化**: プライマリDB〜リードレプリカ間、クラスタノード間、DB〜バックアップ先ストレージ間、DB〜監査ログ転送先間の通信もすべてTLSで暗号化されているか。

### 具体例3：PostgreSQL / MySQL のTLS強制とクライアント検証設定

**PostgreSQL サーバー側設定（`postgresql.conf` / `pg_hba.conf`、AWS RDSならパラメータグループ）**:
```ini
# postgresql.conf（セルフホストの場合）
ssl = on
ssl_min_protocol_version = 'TLSv1.2'

# pg_hba.conf（平文の host 行を廃止し、hostssl のみ許可）
hostssl  all  all  10.10.20.0/24  scram-sha-256
```

**PostgreSQL クライアント接続文字列（悪い例 vs 良い例）**:
```text
# 悪い例1: 暗号化を強制しない（失敗すると平文にフォールバック）
postgresql://app_user@prod-db.internal:5432/app?sslmode=prefer

# 悪い例2: 暗号化はするが証明書とホスト名を検証しない（中間者攻撃に脆弱）
postgresql://app_user@prod-db.internal:5432/app?sslmode=require

# 良い例: CA証明書とサーバーホスト名の一致まで検証する
postgresql://app_user@prod-db.internal:5432/app?sslmode=verify-full&sslrootcert=/etc/ssl/certs/rds-ca-bundle.pem
```

**MySQL サーバー側・クライアント側設定**:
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

---

## 2.5 主要クラウドマネージドDBでの実機監査コマンド例

評価時にコンソールを目視するだけでなく、CLIで一括取得して証跡化すると漏れがない。

**AWS RDS / Aurora の公開設定・暗号化・パラメータ確認**:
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

**Google Cloud SQL のパブリックIP・SSL強制設定確認**:
```bash
# 全Cloud SQLインスタンスのIP設定とSSLモードを一覧化
gcloud sql instances list \
  --format="table(name,region,settings.ipConfiguration.ipv4Enabled,settings.ipConfiguration.sslMode,settings.ipConfiguration.authorizedNetworks)"
```

**Azure Database for PostgreSQL Flexible Server の確認**:
```bash
# パブリックアクセス設定と最小TLSバージョンを確認
az postgres flexible-server list \
  --query "[].{Name:name,PublicAccess:network.publicNetworkAccess,Version:version}" \
  --output table
```

---

## 2.6 よくある不備（アンチパターン）

1. **「一時的に」開けたパブリックアクセスの放置**: 初期構築時やデータ移行時にパブリックアクセスを有効にし、そのまま閉じ忘れている。
2. **セキュリティグループの送信元が広すぎる**: VPCのCIDR全体（例: `10.0.0.0/16`）を許可しており、同じVPC内の開発用踏み台やCIランナー、無関係なバッチサーバーから本番DBへ到達できる。
3. **TLS対応しているが「強制」していない**: サーバー側がTLSを受け入れるだけで、平文接続も許可してしまっている（クライアントの設定ミスで平文通信してもエラーにならず気づけない）。
4. **証明書検証の省略**: `sslmode=require` や Node.js の `ssl: { rejectUnauthorized: false }` のように証明書検証を無効化した接続設定がアプリに残っている。
5. **平文接続拒否の未検証**: 設定を入れたつもりでも、実際に `sslmode=disable` で接続試行して拒否されることを確認していない。

---

## 2.7 確認方法と収集すべき証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| 閉域配置・公開設定 | クラウドCLIでのDB設定エクスポート（パブリックIP有無）、VPCルートテーブル、サブネット構成図 |
| 接続元制限 | セキュリティグループ / ファイアウォールルールの全一覧（送信元IP・SG・ポート番号） |
| TLS強制・バージョン | DBパラメータ設定（`SHOW ssl;`、`SHOW require_secure_transport;` 等）、平文クライアント（`sslmode=disable`）で接続を試みて拒否されることの確認記録 |
| クライアント証明書検証 | アプリケーションのDB接続設定ファイル・環境変数テンプレート（`sslmode=verify-full` 等の指定確認） |
| 運用者接続経路 | 踏み台サーバー・セッション管理ツールの構成、ポートフォワーディング利用ログ |
