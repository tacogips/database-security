# 7. 基盤堅牢化・脆弱性管理・アプリケーション境界防御

[← 前へ: 6. 監査ログ・異常検知・初動対応](06_auditing_detection_and_incident_response.md) | [目次](README.md) | [次へ: 8. 統合評価チェックリスト・証跡収集ガイド →](08_assessment_checklist_and_evidence.md)

この領域では、DBエンジン・OS・設定自体の弱点（脆弱性や危険な機能の放置）と、DBに最も近い入口である**アプリケーション境界（SQLインジェクション等）**の防御力を評価する。

---

## 7.1 パッチ管理とサポート期限（EOL）管理

### 評価観点
- **サポート期限内のバージョン維持**: DBエンジン（PostgreSQL、MySQL 等）、基盤OS、拡張機能（Extension）、およびアプリケーション側のDBドライバが、ベンダー・コミュニティのセキュリティサポート期限内（EOL: End of Life でないこと）にあるか。
- **セキュリティ更新の適用SLA**: 重大な脆弱性（CVE）が公開された際、重要度に応じて何日以内に検証・適用するかという基準（例: 緊急は7日以内、高は30日以内）が定められ、実際に遵守されているか。
- **自動マイナーバージョンアップグレードの活用**: クラウドマネージドDBの場合、メンテナンスウィンドウを設定した上でマイナーバージョン（セキュリティ修正を含む更新）の自動適用が有効になっているか。

---

## 7.2 DB設定の堅牢化と不要機能の無効化

DBエンジンには管理用や互換性のための強力な機能が備わっているが、攻撃者にSQL実行権限を一部でも奪われた際、それらを踏み台にしてOS乗っ取りやファイル窃取へエスカレートされることがある。

### 評価観点
- **OSコマンド実行・外部ファイル読み書きの制限**:
  - PostgreSQL: `COPY ... FROM/TO PROGRAM`、`pg_read_server_files`、`pg_write_server_files`、`pg_execute_server_program`、信頼できない手続き言語（`plpythonu`、`plperlu` 等）が一般ユーザーから使えないよう制限されているか。
  - MySQL: `secure_file_priv` が適切に制限（または無効化）されているか、`local_infile` が不要なら `OFF` になっているか。
  - SQL Server: `xp_cmdshell`、OLE Automation Procedures、不要なリンクサーバーが無効化されているか。
- **不要な拡張機能・外部接続機能の削除**: 業務で使わない外部データラッパー（FDW）、`dblink`、ネットワーク通信を行う拡張機能が無効化されているか。
- **デフォルト資産の削除**: インストール直後に作られるテスト用データベース（`test` 等）、サンプルデータ、匿名ユーザー、初期パスワードのままのアカウントが残っていないか。
- **リソース制限（可用性・DoS耐性）**: 1ユーザー／1セッションあたりの最大接続数、ステートメントタイムアウト（`statement_timeout` 等）、アイドルセッションタイムアウトが設定されているか。

### 具体例1：PostgreSQL / MySQL の危険機能チェックと堅牢化設定

**PostgreSQL での点検と制限例**:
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

**MySQL での点検と堅牢化例**:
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

---

## 7.3 アプリケーション境界での防御（SQLインジェクション対策）

ネットワークや暗号化が完璧でも、WebアプリケーションやAPIに **SQLインジェクション（入力値に悪意あるSQL文を紛れ込ませてDBを不正操作する攻撃）** が1箇所あれば、アプリケーションのDB権限を使って全テーブルの機微情報が抜き出される。

### 評価観点
- **パラメータ化クエリ（プリペアドステートメント）の徹底**: SQL文の組み立てに文字列結合（`+` や文字列補間）を使わず、すべての動的な値をバインドパラメータとして渡しているか。
- **ORM（オブジェクト関係マッピング）の危険な利用箇所の監査**: ORM（ActiveRecord、Prisma、SQLAlchemy、Hibernate 等）を使っていても、`raw()`、`execute()`、`order(params[:sort])` のような生SQL・動的識別子（列名・テーブル名・ソート順）の埋め込み箇所はSQLインジェクションの温床になる。動的識別子が必要な場合は厳格な許可リスト（Allowlist）で検証しているか。
- **静的解析（SAST）・動的解析（DAST）の組み込み**: CIパイプラインで静的コード解析（CodeQL、Semgrep、Brakeman 等）を回し、危険なSQL構築パターンを自動検知しているか。
- **エラーメッセージの情報露出防止**: DBエラー（テーブル名、列名、SQL構文、スタックトレース）がそのままAPIレスポンスや画面に表示され、攻撃者にDB構造のヒントを与えていないか。
- **接続プーリングとコンテキスト分離**: 行レベルセキュリティ（RLS）等でセッション変数を使う場合、コネクションプーリング経由で別リクエストへセッション状態が引き継がれないよう、トランザクション単位（`SET LOCAL` 等）で確実にリセットされる設計になっているか。

### 具体例2：SQLインジェクションの悪いコード vs 良いコード（Python / ORM）

**1. 文字列結合による古典的なSQLインジェクション**:
```python
# 悪い例：入力値をそのままSQL文字列に埋め込んでいる
email = request.args.get("email")
cursor.execute(f"SELECT id, full_name FROM app.users WHERE email = '{email}'")

# 良い例：パラメータ化クエリ（プレースホルダ）を使用
cursor.execute("SELECT id, full_name FROM app.users WHERE email = %s", (email,))
```

**2. ORM使用時でも見落とされやすい「動的ソート列（`ORDER BY`）」のインジェクション**:
プレースホルダは値にしか使えず、列名や `ASC`/`DESC` には使えないため、開発者が文字列補間を使って脆弱性を作り込みやすい。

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

### 具体例3：コネクションプーリング（PgBouncer等）環境での RLS セッション変数汚染の防止

マルチテナント環境で PgBouncer のトランザクションプーリングを使っている場合、`SET` を使うと**別の顧客リクエストに前の顧客の `tenant_id` が引き継がれて他社データが見える重大事故**が起きる。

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

---

## 7.4 構成管理・設定ドリフト検知・継続的点検

「構築時は安全だったが、障害対応や運用変更を繰り返すうちに設定が緩んでいた（設定ドリフト）」という劣化を防ぐ仕組みを評価する。

### 評価観点
- **IaC（Infrastructure as Code）による一元管理**: DBインスタンス、パラメータグループ、ネットワーク、セキュリティグループ、IAM、KMS、バックアップ設定が Terraform 等でコード管理され、変更はプルリクエストのレビューを経て適用されているか。
- **コンソールからの手動変更の検知**: 本番環境で管理コンソールから直接設定変更が行われた際、自動検知してアラートが出るか（AWS Config、CloudTrail、Terraform の定期 `plan` 差分検知等）。
- **CSPM / ベンチマークによる自動継続検査**: クラウドセキュリティ態勢管理（CSPM: AWS Security Hub、Google Security Command Center、Microsoft Defender for Cloud、Wiz、Prowler 等）により、CIS Benchmark 等の基準に対する違反（パブリック公開、暗号化無効、バックアップ無効、古いエンジン等）が毎日自動で検査・通知されているか。

---

## 7.5 よくある不備（アンチパターン）

1. **EOL間近・EOL切れのDBバージョン放置**: アップグレード検証の手間を先送りし、セキュリティパッチが提供されない状態で本番稼働を続けている。
2. **「ORMを使っているからSQLインジェクションは起きない」という過信**: 検索ソート順や集計クエリの `raw` 記述から突破される。
3. **コネクションプーリング環境でのセッション変数汚染**: RLS用のテナントIDが前のリクエストのまま残り、他社データが見えるバグ・漏洩を引き起こす。
4. **一度監査を通ったら放置**: 構築時のチェックリスト確認だけで終わり、半年後の構成変更でセキュリティグループが開いていても誰も気づかない。

---

## 7.6 確認方法と収集すべき証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| バージョン・パッチ状況 | 全DBインスタンスのエンジンバージョン一覧、EOL日付との突合、自動アップグレード設定 |
| 不要機能・危険設定の無効化 | DBパラメータグループ・設定ファイル、`pg_extension` 一覧、`secure_file_priv` / `local_infile` 設定値 |
| SQLインジェクション対策 | SAST（静的解析）のスキャン結果・CI設定、生SQL利用箇所の棚卸し、脆弱性診断（ペネトレーションテスト）報告書 |
| 継続的態勢管理（CSPM / IaC） | CSPMツールの最新スコア・違反一覧、IaCリポジトリと実環境の差分（ドリフト）チェック履歴 |
