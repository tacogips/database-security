# 11. 検索エンジン（Elasticsearch / OpenSearch 等）の保護と固有の評価観点

[← 前へ: 10. 3大クラウドマネージドDBのセキュリティ機能一覧と比較](10_cloud_vendor_features_comparison.md) | [目次](README.md) | [次へ: 12. ファイルストレージの保護と固有の評価観点 →](12_file_storage_security.md)

Elasticsearch や OpenSearch などの全文検索・分析エンジン（およびベクトル検索基盤）も、**1章〜7章で整理した「7つの防御層」の基本原則はデータベース（RDB）と共通**である。一方で、検索エンジンは **HTTP REST API・転置インデックス・動的スキーマ（マッピング）・分散ノード間通信・スクリプト実行基盤・管理ダッシュボード** というRDBとは異なる構造を持つため、DBと同じ感覚で運用すると見落としやすい固有の漏洩経路・攻撃面が存在する。

本章では、DBとの共通点と差分を整理したうえで、検索エンジン固有の評価観点と具体的な防御策をまとめる。

---

## 11.1 DBとの共通点と検索エンジン固有のリスク構造

```mermaid
flowchart TB
    APP["アプリ / ユーザー"] -->|"HTTPS / Query DSL<br/>(Query DSL Injection / Painless)"| REST["REST API (9200等)"]
    UI["Kibana / Dashboards<br/>(Dev Tools / 共有テナント)"] --> REST
    REST --> NODE1["データノード群<br/>(転置インデックス / _source / ベクトル)"]
    NODE1 <-->|"Transport層 (9300等)<br/>ノード間mTLS必須"| NODE2["他ノード<br/>(シャード複製)"]
    NODE1 -->|"スナップショット"| SNAP["オブジェクトストレージ<br/>(S3 / GCS / Blob)"]
    NODE1 -->|"スローログ / 監査ログ"| LOG["ログ基盤 / SIEM"]
    DB["元データベース (SoR)"] -->|"CDC / ETL 同期<br/>(権限ドリフト・機微項目混入)"| REST
```

### RDBと検索エンジンの主な違い（セキュリティ観点）

| 観点 | RDB（PostgreSQL / MySQL 等） | 検索エンジン（Elasticsearch / OpenSearch） |
| :--- | :--- | :--- |
| **主な通信プロトコル** | 専用バイナリプロトコル | **HTTP / JSON REST API**（ブラウザや `curl` で直接叩けるため、設定不備時の露出・侵害が極めて速い） |
| **スキーマ管理** | 厳格なスキーマ定義（DDL） | **動的マッピング（Dynamic Mapping）** が既定で有効。意図しない機微フィールドが自動的にインデックス化されやすい |
| **内部データ構造** | テーブル行・B-Tree 等 | **転置インデックス（Inverted Index）＋ `_source`（元JSON）＋ `doc_values`**。1項目が複数の内部構造に展開される |
| **削除の挙動** | トランザクション単位の削除・VACUUM | **追記型イミュータブルセグメント**。削除はビットマップ（トゥームストーン）付与のみで、セグメントマージまでディスク上に残る |
| **アクセス制御の粒度** | テーブル・行（RLS）・列 | インデックス単位に加え、**DLS（文書レベル）・FLS（フィールドレベル）・フィールドマスキング**（性能トレードオフあり） |
| **攻撃・インジェクション** | SQLインジェクション | **Query DSL Injection**、**Painless スクリプト悪用**、高負荷ワイルドカード／正規表現による DoS |
| **クラスター内部通信** | レプリケーション通信 | **ノード間 Transport 通信（9300番等）**。未保護だと不正ノード参加によるシャード全コピーが可能 |
| **データの位置づけ** | 正本（System of Record） | 多くの場合 **二次データストア**。元DBの権限変更・削除との**同期ラグ・権限ドリフト**が漏洩原因になりやすい |

---

## 11.2 データ最小化・転置インデックス・物理削除（トゥームストーン問題）

検索エンジンは「検索するための派生コピー」であるケースが多いため、**そもそも検索に使わない機微情報を入れないこと**が最も効果的である。

### 評価観点
- **機微項目の取り込み禁止・インデックス除外**:
  - パスワードハッシュ、認証トークン、決済情報、マイナンバー、検索不要なPIIをドキュメントに含めていないか。
  - 表示用に保持せざるを得ない項目でも、検索不要であれば `index: false` とし、転置インデックス（単語辞書）への展開を避けているか。
  - **`index: false` は「検索できなくする」だけで、値は `_source`（元JSON）に残り、検索結果や `GET` でそのまま返る**ことを理解しているか。返却も避けたい項目は FLS（11.4）で隠すか、そもそも投入しない。`_source.excludes` で保存対象から外す方法もあるが、再インデックス・部分更新（`_update`）・`_update_by_query` ができなくなるため、安易に使わない。
  - `copy_to` やマルチフィールド（`fields`）、`_all` 相当の結合フィールドにより、**元フィールドを隠しても別フィールド経由で同じ値が検索できる**状態になっていないか。
  - 取り込みパイプライン（Ingest Pipeline / Logstash / ETL）の段階で、不要フィールドの `remove` や PII のマスキング・ハッシュ化を実施しているか。
- **動的マッピング（Dynamic Mapping）の厳格化**:
  - 開発者がアプリから新しい機微フィールドを誤って送信した際、自動的にインデックス化・検索可能になる事故を防ぐため、本番インデックスのマッピングで `"dynamic": "strict"`（未定義フィールドを拒否）または `"dynamic": false` を設定しているか。
- **物理削除とトゥームストーン（Luceneセグメント残存）への対応**:
  - Lucene は追記型セグメント構造のため、`DELETE /index/_doc/{id}` を実行しても**削除ビットマップ（トゥームストーン）が立つだけで、物理的なテキストや単語辞書はセグメントマージまでディスク上に残存**する。
  - GDPR・個人情報保護法等で厳格な消去が求められるデータについて、単なる `DELETE` だけで完了とみなしていないか。時系列インデックスの **ILM（Index Lifecycle Management）/ ISM（Index State Management）** によるインデックス単位の破棄、または定期的な `_forcemerge?only_expunge_deletes=true` や再インデックス（Reindex）を組み合わせているか。
- **スナップショット内の残存**:
  - 削除前のスナップショットに機微情報が残り続けるため、**SLM（Snapshot Lifecycle Management）** で保持期限と自動削除を設定しているか。

### 具体例1：動的マッピング拒否と不要フィールド除外のマッピング定義

```json
PUT /customers-v1
{
  "mappings": {
    "dynamic": "strict",
    "properties": {
      "customer_id": { "type": "keyword" },
      "tenant_id":   { "type": "keyword" },
      "display_name": { "type": "text" },
      "status":      { "type": "keyword" },
      "internal_note_encrypted": {
        "type": "binary",
        "doc_values": false
      }
    }
  }
}
```
※ `dynamic: "strict"` により、定義外のフィールド（例: `email` や `credit_card` の誤送信）は取り込み時にエラーとなり、意図しない機微情報の蓄積を防げる。

---

## 11.3 ネットワーク・REST API・ノード間通信・管理UIの保護

検索エンジンによる大規模情報漏洩の最多原因は、**認証なし・パブリック公開された REST API（9200番等）や Kibana / OpenSearch Dashboards** である。

### 評価観点
- **REST API の閉域化と認証強制**:
  - クラスターのエンドポイントがインターネットから直接到達不能（VPC プライベートサブネット / PrivateLink）になっているか。
  - 匿名アクセス（Anonymous Access）が無効化され、全リクエストで認証（ID/パスワード、APIキー、IAM署名、mTLS等）が必須になっているか。
  - デフォルトパスワード（`elastic` / `admin` 等）が初期化直後に変更され、シークレット管理基盤で統制されているか。
- **バージョンによる既定値の違いを前提にしない**:
  - Elasticsearch は **8.0 以降でセキュリティ機能（認証・TLS）が既定で有効**になったが、7.x 以前から移行したクラスターや、`xpack.security.enabled: false` を明示した構成では無認証のまま動いている例が多い。「新しいバージョンだから大丈夫」ではなく、実際の設定値と匿名リクエストの応答で確認する。
  - OpenSearch のセキュリティプラグインに同梱される**デモ証明書・デモ設定（`install_demo_configuration.sh`、`plugins.security.allow_unsafe_democertificates: true`）を本番で使っていないか**。デモ証明書の秘密鍵は公開されているため、Transport 層の mTLS が実質無意味になる。
- **破壊的操作の誤爆防止**: `action.destructive_requires_name: true`（Elasticsearch 8 では既定）により、`DELETE /*` や `_all` 指定でのインデックス一括削除を禁止しているか。
- **2系統のTLS（HTTP層 ＋ Transport層）の強制**:
  - **HTTP/REST層（クライアント↔ノード）**: TLS 1.2 以上を強制し、平文 HTTP を拒否しているか。
  - **Transport層（ノード↔ノード）**: クラスター内部通信に対しても **相互TLS（mTLS）と証明書検証** を有効化しているか。Transport層が無防備だと、同一ネットワーク内の侵害ホストから偽装ノードをクラスターに参加させ、シャードのリバランス経由で全データを取得されるリスクがある。
- **Kibana / OpenSearch Dashboards の保護**:
  - 管理UIから Dev Tools（任意クエリ実行）やインデックス管理が可能なため、**SSO（SAML / OIDC）＋ MFA** を必須とし、運用者のみ閉域経路（VPN / IAP / Bastion等）からアクセスさせているか。
  - 複数チームで共有する場合、**Spaces（Elastic）/ Multi-tenancy（OpenSearch）** で可視範囲を分離しているか。

---

## 11.4 細粒度アクセス制御（DLS / FLS）と元DBとの権限同期・RAG保護

### 評価観点
- **インデックス単位の最小権限**:
  - アプリケーション用ロールに `*`（全インデックス）や `cluster:admin/*` を与えず、対象インデックスのエイリアスに対して必要な操作（検索のみなら `read` / `indices:data/read/search`）だけを付与しているか。
  - スナップショットリポジトリ登録権限（`cluster:admin/snapshot/*`）が一般管理者・アプリから分離されているか（攻撃者が自分のS3バケットをリポジトリ登録して全データをスナップショット持ち出しする手口を防ぐ）。
- **DLS（Document-Level Security）/ FLS（Field-Level Security）/ Field Masking**:
  - 共有インデックス内に複数テナントや機微レベルの異なる文書が混在する場合、ロールごとに **DLS（閲覧可能文書のクエリ条件強制）**、**FLS（閲覧可能フィールドの限定）**、**Field Masking（一部伏せ字化）** を適用しているか。
  - ※ DLS/FLS はクエリキャッシュ等の最適化を無効化するため、高トラフィック環境では「テナント別インデックス分離」や「機微度別クラスター分離」とのトレードオフを設計時に評価する。
- **元DB（SoR）との権限同期（権限ドリフト対策）**:
  - 元DBでユーザーの閲覧権限が剥奪されたり文書が非公開化された際、検索インデックスへの反映遅延（イベント同期ラグ）によって「閲覧禁止文書が検索にヒットする」リスクを評価しているか。
  - 機微文書では、検索エンジン側のフィルタ（DLS / クエリフィルタ）に加え、**アプリ層で元DBの最新権限を再検証する（Post-filtering）** 構成になっているか。
- **ベクトル検索 / RAG（k-NN）固有の観点**:
  - Embedding（数値ベクトル）は暗号化ではなく、**Embedding Inversion 攻撃により元の機微テキストが部分的に復元され得る**。機微文書をベクトル化する場合も平文と同等のアクセス制御・暗号化を適用しているか。
  - RAG の検索段階で、ユーザーの所属・権限（ACLメタデータ）を **k-NN の Pre-filter（事前フィルタ）または DLS** として強制し、権限外の文書チャンクが LLM のプロンプトへ渡らないようにしているか。

### 具体例2：DLS + FLS ロール定義例（OpenSearch と Elasticsearch で書式が異なる）

**1) OpenSearch（Security プラグイン、`PUT _plugins/_security/api/roles/support_reader`）**
```json
{
  "index_permissions": [
    {
      "index_patterns": ["support-tickets-*"],
      "dls": "{\"term\": {\"tenant_id\": \"${attr.internal.tenant_id}\"}}",
      "fls": ["~customer_ssn", "~internal_audit_memo"],
      "masked_fields": ["customer_email"],
      "allowed_actions": ["indices:data/read/search", "indices:data/read/get"]
    }
  ]
}
```
※ `dls` で自テナントの文書のみに絞り込み、`fls`（`~` 除外）で超高機微フィールドを隠し、`masked_fields` でメールアドレスをハッシュ値に置き換えつつ、検索・取得のみ許可する例。
- `${attr.internal.tenant_id}` は内部ユーザーに設定した属性の参照。外部認証の場合は `${attr.jwt.…}`、`${attr.ldap.…}`、`${attr.proxy.…}` を使う。
- `masked_fields` はフィールド名だけを書くとハッシュ化される。部分マスクしたい場合は `"customer_email::/^(.).+(@.+)$/::$1***$2"` のように `フィールド::/正規表現/::置換文字列` の形で書く。**マスクしたフィールドは検索条件には使えない**点に注意。

**2) Elasticsearch（`PUT _security/role/support_reader`）**
```json
{
  "indices": [
    {
      "names": ["support-tickets-*"],
      "privileges": ["read"],
      "query": {
        "template": {
          "source": "{\"term\": {\"tenant_id\": \"{{_user.metadata.tenant_id}}\"}}"
        }
      },
      "field_security": {
        "grant": ["*"],
        "except": ["customer_ssn", "internal_audit_memo"]
      }
    }
  ]
}
```
※ Elasticsearch には OpenSearch の `masked_fields` に相当する機能がないため、マスクが必要な値は取り込み時（Ingest Pipeline）にマスク済みの別フィールドを作り、元フィールドを `except` で隠す。

---

## 11.5 クエリ・スクリプト由来の攻撃防御とログ混入防止

RDB における SQLインジェクションに相当する脅威として、検索エンジンでは **Query DSL Injection** と **Painless スクリプトの悪用**、さらに**検索クエリ自体による DoS とログ漏洩** がある。

### 評価観点
- **Query DSL Injection 対策**:
  - ユーザー入力を文字列結合で JSON クエリテンプレートへ埋め込んでいないか（`}` や `"` の注入で `bool` 条件やテナントフィルタを破壊・バイパスされる）。
  - 公式クライアントライブラリの型安全なクエリビルダー／シリアライザを使用し、入力値のスキーマ・文字種・長さを検証しているか。
  - `query_string` クエリをユーザー入力へそのまま渡していないか（`field:value` 構文の指定により、意図しない内部フィールドの探索・ブルートフォース抽出を許す。ユーザー検索には `simple_query_string` や `match` 系を用い、対象 `fields` を明示限定する）。
- **Painless スクリプトの制限**:
  - 不要なスクリプト種別・コンテキストを無効化しているか（`script.allowed_types`、`script.allowed_contexts`）。
  - ユーザー入力をスクリプト本文に結合せず、必ず `params` 経由で渡しているか。
  - コンパイル負荷による JVM ヒープ枯渇（DoS）を防ぐため、`script.max_compilations_rate` を適切に制限しているか。
- **高負荷クエリ（ReDoS / ワイルドカード）の制限**:
  - 先頭ワイルドカード（`*secret*`）や複雑な正規表現クエリによるクラスター停止を防ぐため、`search.allow_expensive_queries: false` の設定や検索タイムアウト・`max_result_window` の制御を行っているか。
- **スローログ・検索ログへの機微情報混入防止**:
  - 検索エンジンでは、ユーザーが検索欄に入力した「氏名」「メールアドレス」「電話番号」「会員ID」がクエリ本文にそのまま含まれる。**サーチスローログ（Search Slow Log）や HTTP アクセスログ、APM に検索クエリ全文が平文出力されていないか**を確認する。

### 具体例3：Painless スクリプトの安全な制限設定（`elasticsearch.yml` / `opensearch.yml`）

```yaml
# 必要なスクリプト種別・コンテキストのみ許可（不要なら none）
script.allowed_types: inline, stored
script.allowed_contexts: score, update

# スクリプトコンパイルによる DoS を防止
script.max_compilations_rate: 75/5m

# 高負荷な正規表現・先頭ワイルドカード・スクリプトクエリを原則禁止
search.allow_expensive_queries: false
```
※ `search.allow_expensive_queries: false` は `wildcard`・`regexp`・`prefix`・`fuzzy`・`script` クエリなどをまとめて拒否するため、これらを正当に使っている機能（オートコンプリート等）があると動かなくなる。設定前に既存クエリを棚卸しし、必要なら `index_prefixes` などの代替手段に置き換える。この設定は動的設定なので、`PUT _cluster/settings` でも変更できる（＝変更権限を持つロールも絞る）。

---

## 11.6 製品別の固有観点（Solr / Meilisearch / Typesense / Algolia / ベクトルDB）

Elasticsearch / OpenSearch 以外の検索基盤にも、それぞれ「既定で開いている入口」や「公開前提の鍵」といった固有の落とし穴がある。

| 製品 | 固有の落とし穴 | 確認すること |
| :--- | :--- | :--- |
| **Apache Solr** | 認証は**既定で無効**。管理UI・Config API・Core Admin API から設定変更やコア作成ができ、過去には VelocityResponseWriter や DataImportHandler を悪用した RCE が繰り返し報告されている。SolrCloud では ZooKeeper に設定と認証情報が置かれる | `security.json` で Basic 認証／Kerberos／JWT ＋ `RuleBasedAuthorizationPlugin` を有効化しているか。不要な ResponseWriter・リモートストリーミングを無効化しているか。ZooKeeper に ACL と閉域配置を適用しているか |
| **Meilisearch** | **マスターキーを設定せずに起動すると全ルートが無認証で開く**（開発モード）。本番モードではマスターキーが必須 | マスターキーをシークレット管理基盤で保管し、アプリには用途・インデックス・期限（`actions` / `indexes` / `expiresAt`）を絞った API キーだけを渡しているか。マルチテナントでは**テナントトークン**（API キーで署名した JWT に検索フィルタを埋め込む）を使い、フロントエンドに広い権限のキーを置いていないか |
| **Typesense** | 管理用 API キー（bootstrap key）が全権限を持つ | 検索用には権限を絞ったキーを作り、テナント分離には `filter_by` を埋め込んだ **Scoped Search API Key** を使っているか |
| **Algolia** | **Search-Only API Key はフロントエンドに置く前提の公開鍵**。つまりインデックスに入れたデータは、検索可能・取得可能である限り**誰でも取得できる**と考える必要がある。リファラ制限は偽装できるため防御にならない | 非公開にしたい属性を `unretrievableAttributes` に指定しているか。ユーザーごとに見える範囲を変える場合、バックエンドで `filters`・`validUntil`・`restrictIndices` を埋め込んだ **Secured API Key** を発行しているか。Admin API Key や Write 権限のキーがフロントエンド・モバイルアプリに含まれていないか |
| **ベクトルDB（Pinecone / Qdrant / Weaviate / Milvus 等）** | 多くは API キー単位の認可で、**namespace やコレクションはテナント分離の論理区画にすぎず、キーさえあれば他テナントの区画も読める**構成が多い。セルフホスト版は認証が既定で無効な製品もある | API キーをプロジェクト・コレクション単位に分け、アプリ側で namespace／メタデータフィルタを強制しているか。セルフホスト版で認証・TLS を明示的に有効化しているか。RLS が必要なら **pgvector（PostgreSQL の RLS がそのまま使える）** も選択肢として比較したか |

**共通の教訓**：SaaS 型検索（Algolia 等）では「フロントエンドに置いた鍵で読めるものは公開データ」と割り切り、**インデックスへ入れる時点で非公開データを除外する**ことが最も確実な防御になる。

---

## 11.7 スナップショット保護・監査ログ・クラウドマネージド機能

### 評価観点
- **スナップショットリポジトリの保護**:
  - バックアップ先のオブジェクトストレージ（S3 / GCS / Azure Blob）で保存時暗号化（CMK/CMEK）、パブリックアクセスブロック、不変性（WORM）が有効か。
  - クラスターに付与する IAM ロールは、対象のスナップショット用バケット／プレフィックスのみに最小限定されているか。
- **監査ログ（Audit Logging）の取得と外部保全**:
  - 認証成功／失敗、アクセス拒否（`access_denied`）、権限・ロール変更、スナップショット操作、インデックス削除が記録されているか。
  - 監査ログの保存先を同じクラスター内の通常インデックスだけに置かず、**外部の SIEM や追記専用ログ基盤（CloudWatch Logs / Cloud Logging 等）へ転送**し、クラスター管理者が改ざん・消去できない構成にしているか。
  - リクエストボディ（検索語や登録データ）を監査ログへ無制限に出力すると容量圧迫と機微情報混入を招くため、原則ヘッダ・ユーザー・対象インデックス・操作種別に絞っているか。

### 主要マネージドサービスのセキュリティ機能対照

| 機能領域 | Amazon OpenSearch Service | Elastic Cloud（Elasticsearch） |
| :--- | :--- | :--- |
| **ネットワーク分離** | VPC 閉域配置、VPC Endpoint（PrivateLink）、IPベースアクセスポリシー | PrivateLink（AWS/Azure）/ Private Service Connect（GCP）、IP Traffic Filters |
| **認証・細粒度制御** | **Fine-Grained Access Control（FGAC）**（IAM / SAML / Cognito 連携、DLS・FLS・Field Masking） | Elastic Security（SAML / OIDC / API Key、RBAC、DLS・FLS） |
| **暗号化** | ノード間暗号化（TLS）、保存時暗号化（AWS KMS CMK）、HTTPS 強制（TLS 1.2+） | HTTP / Transport 層 TLS 強制、保存時暗号化（CMEK 対応） |
| **監査ログ** | Audit Logs を CloudWatch Logs へエクスポート（FGAC 有効時に利用可能） | Audit Logging を別クラスター／外部ログ基盤へ転送 |
| **権限分離の注意点** | ドメインアクセスポリシー（リソースベース）と FGAC（クラスター内ロール）の**2層が両方整合**している必要がある | API Key にスコープ（ロール記述子）を最小限定し、有効期限を設定する |

---

## 11.8 検索エンジン固有の評価チェックリスト

DB向けの統合チェックリスト（[8章](08_assessment_checklist_and_evidence.md)）に加え、検索エンジンを評価する際は以下を追加確認する。

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `SE-01` | 機微項目のインデックス除外と動的マッピング禁止 | High | 検索不要な機微項目が除外され、本番インデックスで `dynamic: "strict"` 等が設定済み | マッピング定義、Ingest Pipeline 定義 |
| `SE-02` | 物理削除（トゥームストーン）と保持期限管理 | Medium | ILM/ISM による期限削除、または物理消去要件に応じた `_forcemerge` / 再インデックス運用あり | ILM/ISM ポリシー、SLM 保持設定 |
| `SE-03` | REST API・管理UIの閉域化と認証必須化 | Critical | 9200番等および Kibana/Dashboards が非公開・認証必須（匿名アクセス無効・初期PW変更済み） | VPC/FW設定、セキュリティ設定、認証テスト |
| `SE-04` | HTTP層＋Transport層（ノード間）のTLS強制 | Critical | クライアント通信だけでなくノード間通信でも mTLS と証明書検証が有効 | `elasticsearch.yml` / クラウドドメイン設定 |
| `SE-05` | 細粒度認可（DLS/FLS）と元DBとの権限同期 | High | テナント・機微度に応じたインデックス分離または DLS/FLS があり、元DBの権限変更と整合 | ロール定義、同期設計書、Post-filter実装 |
| `SE-06` | RAG / ベクトル検索におけるACLフィルタ強制 | High | ベクトル検索時にユーザー権限（ACL）が事前フィルタ/DLSで強制され、権限外文書がLLMに渡らない | 検索クエリ実装、権限テスト結果 |
| `SE-07` | Query DSL Injection・`query_string` 対策 | Critical | JSON文字列結合を禁止し公式クライアントを使用。ユーザー入力を `query_string` に直渡ししない | ソースコード監査、SAST/脆弱性診断結果 |
| `SE-08` | Painless スクリプトと高負荷クエリの制限 | High | 不要なスクリプト種別・コンテキストが無効化され、`params` 利用とコンパイル上限を設定 | クラスター設定、アプリ実装確認 |
| `SE-09` | スナップショットリポジトリの保護と権限分離 | High | リポジトリ登録権限が最小限定され、保管先バケットが暗号化・非公開・WORM保護済み | ロール権限一覧、S3/GCS バケット設定 |
| `SE-10` | 監査ログの外部保全とスローログ混入防止 | High | 認証失敗・拒否・管理操作が外部SIEMへ転送され、スローログに検索語等の機微情報が出ていない | 監査ログ設定、実ログの標本検査結果 |
| `SE-11` | デモ設定・既定無効の認証の排除 | Critical | デモ証明書・デモ設定が本番にない。Solr・Meilisearch・セルフホスト型ベクトルDB等で認証が明示的に有効 | 設定ファイル、匿名リクエストの応答結果 |
| `SE-12` | クライアント配布キーの範囲限定（SaaS検索・ベクトルDB） | High | フロントエンドに置くキーは検索専用で、非公開属性はインデックス除外か取得不可。ユーザー別の範囲は Secured Key／テナントトークン等で強制 | キー一覧と権限、フロントエンドのバンドル検査結果 |

---

[← 前へ: 10. 3大クラウドマネージドDBのセキュリティ機能一覧と比較](10_cloud_vendor_features_comparison.md) | [目次](README.md) | [次へ: 12. ファイルストレージの保護と固有の評価観点 →](12_file_storage_security.md)
