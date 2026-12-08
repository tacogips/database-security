# 5. 裏口・二次流出経路の封鎖（バックアップ・ログ・連携先）

[← 前へ: 4. 暗号化と鍵管理](04_encryption_and_key_management.md) | [目次](README.md) | [次へ: 6. 監査ログ・異常検知・初動対応 →](06_auditing_detection_and_incident_response.md)

実務の重大な情報漏洩インシデントでは、**本番DB本体への正面突破よりも、DBから派生した「二次データ（バックアップ、ログ、分析基盤、キャッシュ、管理画面のCSV出力）」からの漏洩**が極めて多い。本体をいくら堅牢にしても、周辺に平文のコピーが緩い権限で置かれていれば全体の防御は破綻する。

---

## 5.1 二次流出経路の全体像

```mermaid
flowchart LR
    DB["本番データベース"]
    DB --> BK["バックアップ / スナップショット / ダンプ"]
    DB --> LOG["DBログ / アプリログ / APM・トレース"]
    DB --> DWH["データウェアハウス / BI / 分析基盤"]
    DB --> CACHE["キャッシュ / 検索エンジン / キュー"]
    DB --> AI["生成AI / RAG / 学習データ"]
    DB --> UI["管理画面CSV出力 / 開発者端末"]
```

評価時は、本番DBから外へ出ていく**すべてのデータフロー**を棚卸しし、各経路で本番と同等以上の保護が維持されているかを確認する。

---

## 5.2 バックアップ・スナップショット・エクスポートの保護

### 評価観点
- **公開設定の完全禁止**: バックアップや論理ダンプ（`pg_dump`、`mysqldump` 等）の保管先ストレージ（Amazon S3、Google Cloud Storage、Azure Blob Storage 等）で、パブリックアクセスブロックがアカウント／バケット単位で強制されているか。
- **共有・持ち出しの制限**: DBスナップショットを外部のクラウドアカウントへ共有できないよう、組織ポリシー（AWS SCP、Google Cloud Organization Policy 等）で制限されているか。
- **不変性（ランサムウェア・内部改ざん対策）**: バックアップが別アカウントまたは書き込み後変更不可（WORM: Write Once Read Many、S3 Object Lock や AWS Backup Vault Lock 等）の領域に保管され、本番環境の管理者権限が奪われてもバックアップを削除・暗号化破壊できないか。
- **エクスポート機能の統制**: DBから直接オブジェクトストレージや外部へ大量データを書き出す権限（例: PostgreSQL `COPY TO`、MySQL `SELECT ... INTO OUTFILE`、クラウドの `Export to S3/GCS` 権限）が、通常アカウントに付与されていないか。

### 具体例1：AWS Organizations SCP でスナップショットの外部共有と公開を禁止するポリシー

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

---

## 5.3 ログ・監視基盤・トレースへの機微情報混入防止

DBの障害調査や性能改善のために取得するログは、往々にして開発者全員や外部のSaaS監視基盤から閲覧可能であり、機微情報が混入すると「正規の閲覧権限のバイパス」となる。

### 評価観点
- **DBエンジンのクエリログ統制**:
  - スロークエリログ（実行が遅いSQLの記録）やエラーログ、全クエリログ（`log_statement = 'all'`、MySQL `general_log` 等）に、`WHERE email = '...'` や `INSERT INTO ... VALUES (...)` のような**バインド値（実データ）が平文で出力されていないか**。
  - パラメータ化クエリのログ出力設定（PostgreSQL 13以降の `log_parameter_max_length` や `log_parameter_max_length_on_error`）を `0` に設定し、エラー時・スロークエリ時のバインド値露出を抑制しているか。
- **アプリケーションログと例外通知**:
  - バリデーションエラーやSQL例外発生時に、リクエストパラメータ全体（パスワード、トークン、氏名、住所等）がログやエラー追跡ツール（Sentry、Datadog、CloudWatch Logs 等）へ送信されていないか。
- **APM（アプリケーション性能監視）・分散トレース**:
  - APMエージェントがSQL文を収集する際、リテラル値やバインド変数が自動的に難読化・サニタイズ（`?` への置換）される設定になっているか。

### 具体例2：PostgreSQL とアプリケーションでのログ混入防止設定

**PostgreSQL パラメータ設定（バインド値の平文出力を止める）**:
```ini
# スロークエリ記録を有効にする場合でも、バインドパラメータ値は出力しない（PostgreSQL 13+）
log_min_duration_statement = 1000         # 1秒以上のクエリのみ記録
log_parameter_max_length = 0              # 通常ログにバインド値を出さない
log_parameter_max_length_on_error = 0     # エラーログにもバインド値を出さない
```

**アプリケーション側（Ruby on Rails の例：機微パラメータのフィルタリング）**:
```ruby
# config/initializers/filter_parameter_logging.rb
Rails.application.config.filter_parameters += [
  :passw, :password, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn,
  :email, :phone, :address, :birth_date, :my_number, :card_number, :cvv
]
```

**ログ基盤での混入検査クエリ例（CloudWatch Logs Insights）**:
```text
# アプリログやDBログにメールアドレスやBearerトークンが平文混入していないか定期検査
fields @timestamp, @logStream, @message
| filter @message like /(?i)(bearer\s+[a-z0-9\-_\.]+|password["']?\s*[:=]\s*["']?[^"'\s]+|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})/
| sort @timestamp desc
| limit 50
```

---

## 5.4 連携先システムでの権限劣化（DWH・検索・キャッシュ・AI）

「本番DBは厳格に絞っているのに、分析基盤（BigQuery、Snowflake、Redshift 等）には全テーブルが毎日そのまま同期され、全社員がクエリできる」という構造は、非常に頻繁に見られる重大な盲点である。

### 評価観点
- **分析基盤（DWH / データレイク / BI）への連携**:
  - ETL / CDC（変更データキャプチャ）パイプラインの段階で、分析に不要な機微列を除外・ハッシュ化・仮名化してから転送しているか。
  - どうしても機微情報を分析基盤へ載せる場合、本番DBと同等の列レベルアクセス制御（BigQueryのポリシータグ、Snowflakeのマスキングポリシー等）と監査ログが適用されているか。
- **検索エンジン・キャッシュ・メッセージキュー**:
  - Elasticsearch / OpenSearch、Redis / Memcached、Kafka / SQS などの周辺基盤に機微情報が複製されている場合、通信暗号化・認証・保存暗号化・有効期限（TTL）が設定されているか。
- **生成AI・RAG・機械学習基盤への投入**:
  - DB内の機微情報を外部LLM APIへ送信していないか、または契約上「学習不使用・ゼロデータ保持」等の要件を満たした経路のみに限定しているか。
  - RAG（検索拡張生成）のベクトルデータベースにDB由来の機微テキストを格納する場合、元DBのアクセス権限（テナント境界・ロール権限）が検索時にも正しく引き継がれるか。

### 具体例3：CDC（Debezium）での機微列除外設定

本番DBからデータウェアハウスへ変更データを流す際、パイプライン入口で機微列を物理的に落とす設定例。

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

---

## 5.5 管理画面・運用ツール・端末経由の持ち出し防止

### 評価観点
- **管理画面のCSVエクスポート統制**: 社内管理画面に「顧客一覧CSVダウンロード」のような機能がある場合、権限が最小限の担当者に限定され、ダウンロード時に理由入力・件数上限（例: 1回1,000件まで）・監査ログ記録・異常件数アラートが機能しているか。
- **DBクライアントツールの管理**: 運用者が使うGUIクライアント（DBeaver、TablePlus、DataGrip、pgAdmin 等）において、クエリ結果のローカル保存や認証情報の平文キャッシュが残らない運用になっているか。原則としてブラウザ上の管理されたクエリ環境やVDI（仮想デスクトップ）経由での閲覧にとどめるのが望ましい。

---

## 5.6 確認方法と収集すべき証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| バックアップ・ストレージ保護 | バックアップ先バケットの公開ブロック設定、IAMポリシー、クロスアカウント共有制限（SCP等）、不変ロック設定 |
| ログ・APMへの混入有無 | DBのログ設定パラメータ、アプリのログフィルタ設定、実際のログ基盤（CloudWatch/Datadog/Sentry等）を個人情報パターンで検索した結果 |
| 連携先データフロー | データ連携構成図、CDC/ETLジョブの除外・マスキング定義、DWH側の権限一覧 |
| 管理画面エクスポート | CSV出力機能の一覧、認可設定、出力時の監査ログサンプル |
