# 応用編C：検索エンジンとファイルストレージ

[← まとめの入口](README.md) | [基本編](01_basics.md) | [応用編A](02_advanced.md) | [応用編B](03_practice.md)

ここまでの「7つの防御層」は、データベースだけの話ではありません。**Elasticsearch などの検索エンジン**や、**S3 などのファイルストレージ**にもそのまま当てはまります。ただし、それぞれ DB にはない「固有の落とし穴」があります。この編では、その差分だけを取り出して学びます。

基本編を読み終えてから読むと理解しやすくなります。

| 節 | 内容 | 原本 |
| :--- | :--- | :--- |
| 1 | 検索エンジン：DBとの違い、入れない工夫、入口の閉じ方、細かい権限、RAG、製品別の注意 | 11章 |
| 2 | ファイルストレージ：公開事故の防ぎ方、署名付きURL、アップロード防御、ランサムウェア、共有FS、S3互換製品 | 12章 |
| 3 | 漏洩シナリオと監査コマンド | 09章（シナリオ5・6と追加コマンド） |

---

## 1. 検索エンジン（Elasticsearch / OpenSearch など）

> 原本：[11_search_engine_security.md](../11_search_engine_security.md)

### 1.1 なぜ DB と同じ感覚では危ないのか

![検索エンジンの構造と固有の漏洩ポイント](diagrams/18_search_engine_risks.svg)

検索エンジンは多くの場合、**元のDB（正本）から同期した「検索用のコピー」**です。コピーなので「ここが漏れても正本は無事」と軽く扱われがちですが、中身は正本と同じ機微情報です。しかも次の点で DB より事故が起きやすい構造をしています。

- **ブラウザや `curl` で直接叩ける HTTP API** なので、設定を誤ると発見も抜き取りも一瞬です。
- **スキーマが自動で広がる**（動的マッピング）ので、想定外の項目が勝手に検索可能になります。
- **消したつもりでも物理的には残る**（追記型のデータ構造）ので、「削除済み」が本当の削除になりません。

#### RDBと検索エンジンの主な違い（セキュリティ観点）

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

### 1.2 いちばん効くのは「入れないこと」

検索に使わない機微情報は、そもそもインデックスに入れないのが最善です。入れてしまった後で守るより、入れないほうがずっと確実です。

#### 評価観点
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

#### 具体例1：動的マッピング拒否と不要フィールド除外のマッピング定義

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

### 1.3 入口を閉じる：REST API・ノード間通信・管理画面

検索エンジンの大規模漏洩の最多原因は、**認証なしでインターネットに公開された 9200 番や Kibana** です。基本編のネットワーク層・認証層の考え方を、検索エンジンの「3つの入口」（REST API、ノード同士の通信、管理画面）すべてに当てはめます。

#### 評価観点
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

### 1.4 文書単位・項目単位の権限と、RAG での注意

![RAG で権限外の文書を LLM に渡さない](diagrams/21_rag_acl_filter.svg)

DB の「行レベルセキュリティ（RLS）」に当たるのが **DLS（文書レベル）**、「列の権限」に当たるのが **FLS（フィールドレベル）** です。生成AIの検索拡張（RAG）では、権限の条件を付けずにベクトル検索すると、**他の顧客の文書が「似ている」という理由だけで LLM に渡ってしまう**点に注意します。

#### 評価観点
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

#### 具体例2：DLS + FLS ロール定義例（OpenSearch と Elasticsearch で書式が異なる）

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

### 1.5 クエリやスクリプトを悪用した攻撃とログへの混入

DB の SQLインジェクションに当たるのが **Query DSL インジェクション**です。また、利用者が検索欄に入力した氏名やメールアドレスは、そのまま検索ログに残ります。

#### 評価観点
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

#### 具体例3：Painless スクリプトの安全な制限設定（`elasticsearch.yml` / `opensearch.yml`）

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

### 1.6 製品別の注意（Solr / Meilisearch / Typesense / Algolia / ベクトルDB）

製品によって「既定で認証が無効」「公開前提の鍵がある」など、固有の落とし穴があります。

Elasticsearch / OpenSearch 以外の検索基盤にも、それぞれ「既定で開いている入口」や「公開前提の鍵」といった固有の落とし穴がある。

| 製品 | 固有の落とし穴 | 確認すること |
| :--- | :--- | :--- |
| **Apache Solr** | 認証は**既定で無効**。管理UI・Config API・Core Admin API から設定変更やコア作成ができ、過去には VelocityResponseWriter や DataImportHandler を悪用した RCE が繰り返し報告されている。SolrCloud では ZooKeeper に設定と認証情報が置かれる | `security.json` で Basic 認証／Kerberos／JWT ＋ `RuleBasedAuthorizationPlugin` を有効化しているか。不要な ResponseWriter・リモートストリーミングを無効化しているか。ZooKeeper に ACL と閉域配置を適用しているか |
| **Meilisearch** | **マスターキーを設定せずに起動すると全ルートが無認証で開く**（開発モード）。本番モードではマスターキーが必須 | マスターキーをシークレット管理基盤で保管し、アプリには用途・インデックス・期限（`actions` / `indexes` / `expiresAt`）を絞った API キーだけを渡しているか。マルチテナントでは**テナントトークン**（API キーで署名した JWT に検索フィルタを埋め込む）を使い、フロントエンドに広い権限のキーを置いていないか |
| **Typesense** | 管理用 API キー（bootstrap key）が全権限を持つ | 検索用には権限を絞ったキーを作り、テナント分離には `filter_by` を埋め込んだ **Scoped Search API Key** を使っているか |
| **Algolia** | **Search-Only API Key はフロントエンドに置く前提の公開鍵**。つまりインデックスに入れたデータは、検索可能・取得可能である限り**誰でも取得できる**と考える必要がある。リファラ制限は偽装できるため防御にならない | 非公開にしたい属性を `unretrievableAttributes` に指定しているか。ユーザーごとに見える範囲を変える場合、バックエンドで `filters`・`validUntil`・`restrictIndices` を埋め込んだ **Secured API Key** を発行しているか。Admin API Key や Write 権限のキーがフロントエンド・モバイルアプリに含まれていないか |
| **ベクトルDB（Pinecone / Qdrant / Weaviate / Milvus 等）** | 多くは API キー単位の認可で、**namespace やコレクションはテナント分離の論理区画にすぎず、キーさえあれば他テナントの区画も読める**構成が多い。セルフホスト版は認証が既定で無効な製品もある | API キーをプロジェクト・コレクション単位に分け、アプリ側で namespace／メタデータフィルタを強制しているか。セルフホスト版で認証・TLS を明示的に有効化しているか。RLS が必要なら **pgvector（PostgreSQL の RLS がそのまま使える）** も選択肢として比較したか |

**共通の教訓**：SaaS 型検索（Algolia 等）では「フロントエンドに置いた鍵で読めるものは公開データ」と割り切り、**インデックスへ入れる時点で非公開データを除外する**ことが最も確実な防御になる。

### 1.7 スナップショット・監査ログ・マネージドサービス

#### 評価観点
- **スナップショットリポジトリの保護**:
  - バックアップ先のオブジェクトストレージ（S3 / GCS / Azure Blob）で保存時暗号化（CMK/CMEK）、パブリックアクセスブロック、不変性（WORM）が有効か。
  - クラスターに付与する IAM ロールは、対象のスナップショット用バケット／プレフィックスのみに最小限定されているか。
- **監査ログ（Audit Logging）の取得と外部保全**:
  - 認証成功／失敗、アクセス拒否（`access_denied`）、権限・ロール変更、スナップショット操作、インデックス削除が記録されているか。
  - 監査ログの保存先を同じクラスター内の通常インデックスだけに置かず、**外部の SIEM や追記専用ログ基盤（CloudWatch Logs / Cloud Logging 等）へ転送**し、クラスター管理者が改ざん・消去できない構成にしているか。
  - リクエストボディ（検索語や登録データ）を監査ログへ無制限に出力すると容量圧迫と機微情報混入を招くため、原則ヘッダ・ユーザー・対象インデックス・操作種別に絞っているか。

#### 主要マネージドサービスのセキュリティ機能対照

| 機能領域 | Amazon OpenSearch Service | Elastic Cloud（Elasticsearch） |
| :--- | :--- | :--- |
| **ネットワーク分離** | VPC 閉域配置、VPC Endpoint（PrivateLink）、IPベースアクセスポリシー | PrivateLink（AWS/Azure）/ Private Service Connect（GCP）、IP Traffic Filters |
| **認証・細粒度制御** | **Fine-Grained Access Control（FGAC）**（IAM / SAML / Cognito 連携、DLS・FLS・Field Masking） | Elastic Security（SAML / OIDC / API Key、RBAC、DLS・FLS） |
| **暗号化** | ノード間暗号化（TLS）、保存時暗号化（AWS KMS CMK）、HTTPS 強制（TLS 1.2+） | HTTP / Transport 層 TLS 強制、保存時暗号化（CMEK 対応） |
| **監査ログ** | Audit Logs を CloudWatch Logs へエクスポート（FGAC 有効時に利用可能） | Audit Logging を別クラスター／外部ログ基盤へ転送 |
| **権限分離の注意点** | ドメインアクセスポリシー（リソースベース）と FGAC（クラスター内ロール）の**2層が両方整合**している必要がある | API Key にスコープ（ロール記述子）を最小限定し、有効期限を設定する |

### 1.8 検索エンジン用の追加チェックリスト

DB向けの統合チェックリスト（[8章](../08_assessment_checklist_and_evidence.md)）に加え、検索エンジンを評価する際は以下を追加確認する。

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

## 2. ファイルストレージ（S3 / GCS / Azure Blob・共有ファイルシステム）

> 原本：[12_file_storage_security.md](../12_file_storage_security.md)

### 2.1 DB と何が違うのか

ファイルストレージには「列」がありません。画像、PDF、CSV、DBダンプなど、**中身の分からないファイルが何でも置ける**ので、機微情報が紛れ込んでも気づきにくいのが特徴です。また、ブラウザから直接ダウンロードされるため、DBにはない攻撃（悪意あるファイル、URLの漏洩）も考える必要があります。

#### RDB・オブジェクトストレージ・共有ファイルシステムの比較

| 観点 | RDB | オブジェクトストレージ（S3 / GCS / Blob） | 共有ファイルシステム（EFS / NFS / SMB） |
| :--- | :--- | :--- | :--- |
| **データ形式** | 構造化（テーブル・列） | **非構造化**（任意バイナリ・文書・画像・ダンプ） | **非構造化**（階層ディレクトリ・ファイル・シンボリックリンク） |
| **主な露出事故** | パブリックIP＋広範なSG | **バケット公開設定・レガシーACL・署名付きURL漏洩** | 認証なしマウント・広範なエクスポート設定 |
| **スキーマと機微検出** | 列名・型で所在を把握しやすい | スキーマがないため機微ファイルの混入に気づきにくい（**DSPM**が必要） | 同左（ディレクトリ配下に一時ファイルやダンプが放置されやすい） |
| **アプリ境界の固有攻撃** | SQLインジェクション | **マルウェア、Stored XSS（SVG/HTML）、パストラバーサル、ZIPボム、EXIF漏洩** | **パストラバーサル、シンボリックリンク攻撃、クライアント側 `root` 権限昇格** |
| **データ持ち出し対策** | エクスポート権限・クエリ監査 | **VPC Endpoint＋`aws:ResourceOrgID` / VPC Service Controls** で外部バケットへのコピーを遮断 | ネットワーク分離＋マウント単位の認可（Access Points / 共有ACL） |
| **監査ログの落とし穴** | エンジン監査ログの有効化が必要 | 既定では管理操作のみ記録が多く、**データプレーン（`GetObject` 等）の監査が別途必要** | OS・マウントクライアント側のファイル操作ログがクラウド側に自動で残らないことが多い |

### 2.2 公開事故を防ぐ・外へ持ち出させない

![バケットの内向き防御と外向き防御](diagrams/20_storage_exfiltration.svg)

守る向きは2つあります。**外から入ってこさせない（内向き）**と、**中から外へ持ち出させない（外向き）**です。侵入されたサーバーが、攻撃者の用意したバケットへデータをコピーする手口を止めるのが「外向き」の防御です。

#### 評価観点
- **パブリックアクセスの組織レベル禁止とレガシーACL廃止**:
  - **AWS S3**: アカウントレベル・バケットレベルの双方で **S3 Block Public Access** を有効化し、**オブジェクト所有者設定（Bucket Owner Enforced）でレガシーACLを無効化**しているか。
  - **Google Cloud Storage**: 組織ポリシー `constraints/storage.publicAccessPrevention` を強制し、**Uniform bucket-level access（均一なバケットレベルアクセス）** でレガシーACLを無効化しているか。IAM に `allUsers` だけでなく **`allAuthenticatedUsers`（＝Google アカウントを持つ世界中の誰でも。自社ユーザーの意味ではない）** が付与されていないかも確認する。
  - **Azure Blob Storage**: ストレージアカウントで `allowBlobPublicAccess = false` を設定し、ストレージアカウントキーの共有利用を禁止して **Azure RBAC（Microsoft Entra ID）** に統一しているか。
- **TLS 強制（平文 HTTP の拒否）**:
  - バケットポリシーで `aws:SecureTransport: false` を明示拒否（AWS）、または `Secure transfer required` を有効化（Azure）しているか。
- **境界外へのデータ持ち出し（Data Exfiltration）防止**:
  - **内向き防御（外部からのアクセス拒否）**: `aws:PrincipalOrgID` や `aws:SourceVpce` を用い、自社組織・自社VPC以外からのバケットアクセスを拒否しているか。
  - **外向き防御（外部バケットへのコピー拒否）**: 侵害されたEC2やコンテナが攻撃者所有のS3バケットへ `s3:PutObject` で機微データを抜き出すのを防ぐため、VPCエンドポイントポリシーやIAM/SCPで **`aws:ResourceOrgID`**（AWS）や **VPC Service Controls**（Google Cloud）を用いて、自社組織外のストレージへのアクセスを遮断しているか。
- **CORS（Cross-Origin Resource Sharing）の最小化**:
  - 機微ファイルを扱うバケットで `AllowedOrigins: ["*"]` や不要な `PUT`/`DELETE` 許可が設定されていないか。
- **公開配信はバケット公開ではなく CDN 経由で**:
  - Web 配信のためにバケットを公開するのではなく、**CloudFront の OAC（Origin Access Control）**、Cloud CDN の署名付きリクエスト、Azure Front Door のプライベートオリジン等を使い、バケット自体は非公開のまま CDN からのみ読めるようにしているか。
- **削除済みバケット名の乗っ取り（Bucket Takeover）対策**:
  - オブジェクトストレージのバケット名は（多くの場合）グローバルに一意で、**削除すると第三者が同じ名前で作り直せる**。CDN のオリジン設定、アプリの設定ファイル、IaC、公開ドキュメント、インストールスクリプト等に**削除済みバケット名への参照が残っていないか**を確認する。残っていると、攻撃者が同名バケットを作ってマルウェアや偽データを配信したり、アップロードされたデータを受け取ったりできる。

#### 具体例1：AWS S3 バケットポリシー（平文拒否・自社組織外アクセス拒否）と VPC Endpoint ポリシー（外部バケットへの持ち出し拒否）

**1) バケットポリシー（内向き防御：平文通信と自社組織外プリンシパルを拒否）**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::prod-sensitive-files",
        "arn:aws:s3:::prod-sensitive-files/*"
      ],
      "Condition": {
        "Bool": { "aws:SecureTransport": "false" }
      }
    },
    {
      "Sid": "DenyAccessOutsideMyOrganization",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::prod-sensitive-files",
        "arn:aws:s3:::prod-sensitive-files/*"
      ],
      "Condition": {
        "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-xxxxxxxxxx" },
        "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }
      }
    }
  ]
}
```

**2) VPC Endpoint ポリシー（外向き防御：攻撃者の外部バケットへの持ち出しを拒否）**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowOnlyOrgBucketsViaVpce",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": "*",
      "Condition": {
        "StringEquals": { "aws:ResourceOrgID": "o-xxxxxxxxxx" }
      }
    }
  ]
}
```
※ `aws:PrincipalOrgID`（誰がアクセスするか）と `aws:ResourceOrgID`（どのバケットへアクセスするか）の両面を閉じることで、外部からの侵入だけでなく内部からの持ち出しも防げる。

**適用前の注意（そのまま適用すると業務が止まる例）**:
- バケットポリシー側：`aws:PrincipalIsAWSService` の条件がないと、CloudTrail・S3 サーバーアクセスログ・ELB ログの配信など、**AWS サービス自身による書き込みまで拒否**される。上の例ではサービスプリンシパル（`IfExists` で条件キーがない場合も含む）を除外している。
- VPC Endpoint ポリシー側：`aws:ResourceOrgID` だけで絞ると、**AWS 自身が所有するバケット**（Amazon Linux のパッケージリポジトリ、ECR のイメージレイヤー格納バケット、SSM・CloudFormation などが内部で使うバケット）にも到達できなくなる。必要なものを個別に許可する Statement を追加し、検証環境で十分に試してから本番へ適用する。

### 2.3 署名付きURL：期限付きの「持参人払い」の鍵

署名付きURLは、**URLを知っている人なら誰でも使える一時的な合鍵**です。チャットやメールに貼れば、その先の誰でもファイルを取得できます。期限を短く、範囲を狭く、そして「後から取り消せるか」を把握しておくことが重要です。

#### 評価観点
- **極小の有効期限（TTL）**:
  - ダウンロード用・アップロード用ともに有効期限を必要最小限（例: 数十秒〜数分）に制限しているか。数時間〜数日単位の長寿命URLを発行していないか。
- **操作・対象オブジェクト・サイズの厳格な限定**:
  - `GET` のみ、または特定オブジェクトキーへの `PUT` のみに限定しているか（Azure SAS でコンテナ全体の読み書き権限や `Account SAS` をクライアントに配っていないか）。
  - アップロード用署名付きURL（S3 Presigned POST 等）で、**最大ファイルサイズ（`content-length-range`）や許可 `Content-Type`** を署名条件に含めているか。
- **URLの露出防止と認可チェック**:
  - 署名付きURLがブラウザ履歴、アクセスログ、プロキシログ、HTTP `Referer` ヘッダ経由で外部に漏れないよう、`Referrer-Policy: no-referrer` を設定し、ログ基盤でクエリ文字列（`X-Amz-Signature`、`sig` 等）をマスクしているか。
  - 署名付きURLを発行するバックエンドAPIで、**IDOR（他ユーザーのファイルIDを指定してURLを発行させる攻撃）**や **SSRF** に対する厳格な所有者チェックが行われているか。
- **IP制限・失効可能性**:
  - 法人向けシステムなど送信元IPが固定できる場合は、署名条件にIP制限を含めているか（Azure SAS の `sip` 等）。また、署名に使う認証情報のローテーションや User Delegation SAS（Entra ID ベース）を利用しているか。
- **「後から取り消せるか」を製品ごとに把握しているか**:
  - **AWS S3**: 署名付きURLの最長は7日（SigV4）だが、**署名した認証情報が失効した時点で URL も無効**になる。IAM ロールの一時認証情報で署名すれば実効期限はそのセッションの残り時間までに縮み、緊急時はそのロールのセッションを失効させれば取り消せる。バケットポリシーで `s3:signatureAge` 条件を使い、署名からの経過時間に上限を設けることもできる。
  - **Google Cloud Storage**: V4 署名付きURLの最長は7日。個別には取り消せないため、署名に使ったサービスアカウント鍵（または HMAC キー）を無効化するしかない。
  - **Azure Blob**: **ストレージアカウントキーで署名した SAS（Account SAS / Service SAS）は、キーをローテーションするまで取り消せない**（Service SAS は保存済みアクセスポリシーに紐づけていれば、そのポリシー削除で取り消せる）。ストレージアカウントで **Shared Key 認可を無効化（`allowSharedKeyAccess = false`）** し、Entra ID ベースで最長7日の User Delegation SAS に統一するのが望ましい。

### 2.4 アップロードと配信の防御

![ファイルのアップロードと配信の安全な流れ](diagrams/19_file_upload_pipeline.svg)

利用者がアップロードするファイルは、DB における「利用者の入力」と同じく**信用してはいけないもの**です。いったん隔離して検査し、合格したものだけを本番に置きます。

#### 評価観点
- **隔離バケット（Quarantine）＋マルウェアスキャン＋無害化（CDR）**:
  - ユーザーがアップロードしたファイルを本番バケットへ直接保存せず、**一時隔離バケット（Quarantine）に受け入れ、マルウェアスキャンを通過したものだけ本番バケットへ移動**する構成になっているか。
  - クラウドネイティブ機能（**Amazon GuardDuty Malware Protection for S3**、**Microsoft Defender for Storage** のアップロード時スキャン、GCS では Eventarc＋スキャナ連携）を活用しているか。
  - 金融・官公庁・高機微環境で PDF / Office 文書を扱う場合、シグネチャ型AVでは防げないゼロデイやマクロ・ポリグロット攻撃対策として **CDR（Content Disarm & Reconstruct：ファイルを分解し能動的コンテンツを除去して再構築する無害化）** の導入を検討しているか。
- **Stored XSS・ブラウザ実行の防止**:
  - ユーザー投稿ファイル（特に **SVG、HTML、XML、PDF**）にスクリプトが埋め込まれていてもアプリ本体のセッション（Cookie等）を奪われないよう、**別ドメイン／分離オリジン（例: `usercontent.example-cdn.net`）から配信**しているか。
  - 配信レスポンスに `Content-Disposition: attachment`（インライン実行の抑止）および `X-Content-Type-Options: nosniff`（ブラウザのMIMEスニッフィング抑止）を強制しているか。
- **ファイル名・形式検証（パストラバーサル・ZIPボム対策）**:
  - ユーザーが指定したファイル名（`../../../etc/passwd` 等）をオブジェクトキーや保存パスにそのまま使わず、**サーバー側で生成したランダムID（UUIDv4 等）へ置換**し、元のファイル名はDBメタデータとしてのみ保持しているか。
  - 拡張子やクライアント申告の `Content-Type` を信用せず、**マジックバイト（ファイル先頭のバイト列）**で実ファイル形式を検証しているか。
  - アーカイブ（ZIP / tar 等）を展開する処理がある場合、展開後サイズ・ファイル数・圧縮比の上限（ZIPボム対策）と展開先パスの正規化（Zip Slip 対策）を実装しているか。
- **EXIF・ドキュメントメタデータによる機微情報漏洩防止**:
  - ユーザーがアップロードした画像（JPEG / PNG 等）に含まれる **EXIF（GPS緯度経度・撮影日時・端末情報）** や、Office / PDF の**作成者名・変更履歴・隠し文字**が意図せず公開されないよう、アップロード処理時に再エンコード／メタデータ除去（EXIFストリップ）を行っているか。

### 2.5 暗号化・消せない保管（ランサムウェア対策）・機微情報の自動検出

#### 評価観点
- **保存時暗号化と鍵分離**:
  - すべてのバケット・ファイルシステムで保存時暗号化（CMK / CMEK）が有効か。大量オブジェクトを扱う S3 では **S3 Bucket Key** を有効化し、KMS API コストとスロットリングを抑えつつ CMK を維持しているか。
  - 超高機微ファイルは、ストレージ管理者にも復号させない**クライアント側暗号化（エンベロープ暗号化）**を適用しているか。
- **バージョニング＋不変ストレージ（WORM：ランサムウェア・内部不正対策）**:
  - 重要データ・バックアップ保管バケットで**バージョニング**と **WORM ロック**（AWS S3 Object Lock の Compliance モード、GCS Bucket Lock、Azure Immutable Storage）を有効化し、管理者権限が奪われても削除・上書き暗号化できない状態にしているか。
  - S3 Object Lock の **Governance モード**は `s3:BypassGovernanceRetention` 権限があれば解除できるため、管理者アカウント乗っ取りへの備えとしては **Compliance モード**を選ぶ（Compliance モードは root ユーザーでも期限前に削除できないため、保持期間の設定ミスに注意）。
- **「攻撃者の鍵で暗号化される」型のランサムウェア対策**:
  - 2025年には、窃取した AWS 認証情報で **SSE-C（顧客提供鍵によるサーバー側暗号化）** を使ってオブジェクトを上書き暗号化し、鍵と引き換えに身代金を要求する手口が報告された。S3 側は鍵を保存しないため、被害者は復号できない。
  - これを受け、**Amazon S3 は 2026年4月から新規バケットで SSE-C を既定で無効化**した（SSE-C を使っていなかったアカウントでは既存バケットも無効化）。古くからあるアカウントや SSE-C を使ったことがあるアカウントでは有効なまま残っている場合があるため、**業務で SSE-C を使っていないバケットでは明示的にブロックされているか**を確認する。あわせて、バージョニング＋Object Lock があれば上書き前の版から復旧できる。
- **ライフサイクル管理と一時ファイルの自動削除**:
  - 保持期限を過ぎたファイル、旧バージョン、**未完了のマルチパートアップロード（AbortIncompleteMultipartUpload）**がライフサイクルルールで自動削除されているか。
- **非構造化データの機微情報検出（DSPM）**:
  - ファイルストレージには「列名」がないため、開発者や運用者が誤って顧客リストのCSVやDBダンプを配置しても気づきにくい。**Amazon Macie**、**Google Cloud Sensitive Data Protection / SCC DSPM**、**Microsoft Purview** 等で定期的にバケット内の PII・認証情報・秘密鍵の混入を自動検出しているか。

### 2.6 共有ファイルシステム（EFS / NFS / Azure Files / SMB）

#### 評価観点
- **プロトコルレベルの通信暗号化**:
  - **Amazon EFS（NFS）**: マウント時に EFS マウントヘルパーの TLS オプション（`-o tls`）を使用し、さらに EFS ファイルシステムポリシーで `aws:SecureTransport: false` を拒否しているか。
  - **Azure Files（SMB）**: ストレージアカウントで「安全な転送が必須」を有効化し、**SMB 3.0 / 3.1.1 の暗号化（AES-256-GCM 等）**を強制して、非暗号化クライアント（SMB 2.1 等）を拒否しているか。
- **IP依存からの脱却（IDベース認証）**:
  - 従来の NFS はIPアドレス信頼のみになりやすい。EFS では **IAM 認可（`-o iam,tls`）** を併用し、Azure Files ではストレージアカウントキーの常用をやめ **Microsoft Entra Kerberos / AD DS 認証＋Azure RBAC＋NTFS ACL** で認証・認可しているか。
- **特権昇格とディレクトリ逸脱の防止**:
  - **NFS の `root_squash`**: クライアント側で `root`（UID 0）権限を奪われた際、NFS サーバー上のファイルに対しても `root` 権限が通用しないよう、`root_squash`（または EFS ポリシーでの `ClientRootAccess` 拒否）を有効にしているか。
  - **マルチテナント・アプリ別分離（EFS Access Points）**: 複数のコンテナ／アプリが同一の EFS を共有する場合、**EFS Access Points** を作成してアプリごとに強制的なルートディレクトリ（例: `/app-a`）と POSIX UID/GID を固定し、上位ディレクトリや他アプリ領域への参照を構造的に遮断しているか。
  - **シンボリックリンク攻撃（Symlink Traversal）対策**: 共有ディレクトリ内に悪意あるシンボリックリンク（例: `/etc/shadow` や別テナント領域を指すリンク）を配置されても、アプリやバックアップバッチがリンク先を辿らないよう、`O_NOFOLLOW` や実パス解決後のベースディレクトリ検証を行っているか。

#### 具体例2：Amazon EFS ファイルシステムポリシー（TLS強制・rootアクセス拒否・Access Point経由の強制）

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyUnencryptedAndRootAccess",
      "Effect": "Deny",
      "Principal": { "AWS": "*" },
      "Action": "elasticfilesystem:ClientMount",
      "Resource": "arn:aws:elasticfilesystem:ap-northeast-1:111122223333:file-system/fs-0123456789abcdef0",
      "Condition": {
        "Bool": { "aws:SecureTransport": "false" }
      }
    },
    {
      "Sid": "DenyRootMount",
      "Effect": "Deny",
      "Principal": { "AWS": "*" },
      "Action": "elasticfilesystem:ClientRootAccess",
      "Resource": "arn:aws:elasticfilesystem:ap-northeast-1:111122223333:file-system/fs-0123456789abcdef0"
    },
    {
      "Sid": "AllowOnlyViaAccessPoint",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:role/app-ecs-task-role" },
      "Action": [
        "elasticfilesystem:ClientMount",
        "elasticfilesystem:ClientWrite"
      ],
      "Resource": "arn:aws:elasticfilesystem:ap-northeast-1:111122223333:file-system/fs-0123456789abcdef0",
      "Condition": {
        "StringEquals": {
          "elasticfilesystem:AccessPointArn": "arn:aws:elasticfilesystem:ap-northeast-1:111122223333:access-point/fsap-0123456789abcdef0"
        }
      }
    }
  ]
}
```

### 2.7 S3 互換製品の注意（Cloudflare R2 / MinIO など）

「S3 と同じ API で使える」ことと「S3 と同じ守りがある」ことは別物です。

S3 互換 API を持つ製品は「S3 と同じ書き方で使える」反面、**S3 と同じ防御機能があるとは限らない**。AWS のバケットポリシー例をそのまま持ち込んでも、条件キーが解釈されない・機能自体がない、ということが起こる。

| 製品 | 固有の落とし穴 | 確認すること |
| :--- | :--- | :--- |
| **Cloudflare R2** | バケットごとに **`r2.dev` の開発用公開URL** を有効化できる。これは開発用で、アクセス制御・WAF・Bot 対策が効かない。カスタムドメインに Cloudflare Access／WAF をかけても、**`r2.dev` を有効のままにすると、そちらから素通しで読める** | 本番バケットで `r2.dev` 公開が無効か。公開が必要な場合はカスタムドメイン経由に限定し、Access／WAF を適用しているか。API トークンをバケット単位・読み取り専用等に絞っているか。重要データにバケットロック（保持期間ルール）を設定しているか |
| **MinIO（セルフホスト）** | 初期のルート認証情報（`minioadmin` / `minioadmin`）のまま公開される事故が多い。管理コンソール（既定 9001 番）も同じ認証情報で入れる。2023年には、クラスター構成で**環境変数（ルートパスワードを含む）を未認証で取得できる脆弱性（CVE-2023-28432）**が悪用された。さらに、**コミュニティ版は 2025年12月にメンテナンスモードへ移行し、ビルド済みバイナリの配布も停止**しており、今後のセキュリティ修正の提供元を確認する必要がある | ルート認証情報を変更し、日常操作はポリシーを絞ったユーザー／サービスアカウントで行っているか。コンソール・API を閉域に置き TLS を有効化しているか。使用中のエディション・バージョンとパッチ提供元（商用版への移行、フォーク、他製品への置き換え計画）を把握しているか。サーバー側暗号化（KES 連携）とオブジェクトロック（**バケット作成時にしか有効化できない**）を設定しているか |
| **その他の S3 互換（Wasabi / Backblaze B2 / Ceph RGW 等）** | バケットポリシーの条件キー（`aws:PrincipalOrgID`、`aws:SourceVpce` 等）、Object Lock、データイベントログの対応範囲が製品ごとに異なる | 「S3 互換」の範囲を製品ドキュメントで確認し、効かない統制は別手段（ネットワーク制限・キーの分割・外部ログ）で補っているか |

### 2.8 誰がどのファイルを読んだかを記録する

#### 評価観点
- **データアクセス監査ログの有効化**:
  - **AWS**: CloudTrail の **S3 Data Events**（`GetObject`、`PutObject`、`DeleteObject` 等）を機微バケットで有効化（または S3 Server Access Logging を併用）。
  - **Google Cloud**: Cloud Audit Logs の **Data Access Audit Logs**（`DATA_READ`、`DATA_WRITE`）を機微バケットで有効化。
  - **Azure**: Storage Analytics / Diagnostic Settings で Blob / File の `StorageRead`・`StorageWrite`・`StorageDelete` ログを Log Analytics へ転送。
- **異常検知の有効化**:
  - **Amazon GuardDuty S3 Protection**、**Google Cloud SCC**、**Microsoft Defender for Storage** 等を有効化し、以下の異常を自動検知できるか。
    - 短時間での大量 `GetObject` / `ListObjects`（データ持ち出しの兆候）
    - 通常と異なる国・Tor・外部AWSアカウントからのアクセス
    - パブリックアクセスブロック解除やバケットポリシーの緩和
    - 暗号化設定の無効化やオブジェクトロックの迂回試行

### 2.9 ファイルストレージ用の追加チェックリスト

DB向けの統合チェックリスト（[8章](../08_assessment_checklist_and_evidence.md)）に加え、ファイルストレージを評価する際は以下を追加確認する。

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `FS-01` | パブリックアクセスブロックとレガシーACL廃止 | Critical | 組織／アカウント単位で公開ブロック強制、レガシーACL無効化（Bucket Owner Enforced / Uniform access） | クラウドストレージ設定、SCP/組織ポリシー |
| `FS-02` | 通信暗号化（TLS / SMB暗号化）の強制 | Critical | 平文HTTP・非暗号化NFS/SMBがポリシーおよび設定で拒否される | バケットポリシー、EFS/Azure Files設定 |
| `FS-03` | 外部バケットへのデータ持ち出し防止 | High | VPC Endpoint / PrivateLink＋`aws:ResourceOrgID` や VPC Service Controls で組織外ストレージへの出力を遮断 | VPCEポリシー、VPC SC境界設定 |
| `FS-04` | 署名付きURL / SAS の短寿命化と厳格制御 | Critical | TTLが数分以内、操作・キー・サイズが限定され、発行APIにIDOR対策・ログマスクがある | 発行コード、APIテスト、アクセスログ確認 |
| `FS-05` | マルウェアスキャン・隔離バケット・CDR | High | ユーザー投稿ファイルが隔離領域でスキャン（および必要に応じCDR無害化）された後に本番配置される | アップロード構成図、GuardDuty/Defender設定 |
| `FS-06` | Stored XSS・パストラバーサル・ZIPボム対策 | Critical | 別ドメイン配信、`Content-Disposition: attachment`、`nosniff`、UUIDリネーム、マジックバイト検証を実施 | 配信ヘッダ検査、アプリ実装監査 |
| `FS-07` | EXIF・ドキュメントメタデータの除去 | Medium | 画像のGPS/EXIFや文書メタデータがアップロード時に自動ストリップされる | 画像処理実装、テストファイル確認 |
| `FS-08` | 不変ストレージ（WORM）とライフサイクル管理 | High | 重要バケットでバージョニング＋Object Lock/保持ロックが有効。期限超過・未完了アップロードを自動削除 | バケットロック設定、ライフサイクルルール |
| `FS-09` | 非構造化データの機微情報検出（DSPM） | Medium | Macie / SDP / Purview 等でバケット内のPII・秘密情報の意図しない混入を定期検査している | DSPMスキャン設定、検出・対処履歴 |
| `FS-10` | 共有FS（NFS/EFS/SMB）のID認証・ルート制限・データ監査 | High | EFS IAM＋Access Points＋root拒否（またはEntra Kerberos＋SMB暗号化）と、データプレーン監査ログが有効 | EFS/Azure Filesポリシー、Data Events設定 |
| `FS-11` | 取り消せない共有手段の排除とランサムウェア型暗号化の防止 | High | Azure の Shared Key 認可が無効で User Delegation SAS に統一。S3 で未使用の SSE-C がブロックされ、重要バケットは Compliance モードの Object Lock | ストレージアカウント設定、バケット暗号化設定、Object Lock 設定 |
| `FS-12` | 削除済みバケット名の参照と S3 互換製品の固有設定 | Medium | CDN・IaC・コードに削除済みバケット名の参照がない。R2 の `r2.dev` 公開無効、MinIO の初期認証情報変更・閉域化・パッチ提供元の把握 | 参照棚卸し結果、製品の設定画面・設定ファイル |

---

## 3. 漏洩シナリオと監査コマンド

> 原本：[09_leakage_scenarios_and_command_cheatsheet.md](../09_leakage_scenarios_and_command_cheatsheet.md) 9.1 シナリオ5・6、9.2 後半

### 3.1 典型的な漏洩シナリオ

どちらも、DB の事故と同じく**複数の層が同時に欠けていた**ことで起きています。

#### シナリオ5：無認証のまま公開された検索クラスターからの全件流出

- **発生の流れ**:
  1. 商品検索の高速化のため、顧客DBの内容（氏名・メール・購入履歴）を Elasticsearch に同期していた。動的マッピングのため、開発途中で追加した `phone` や `address` も自動でインデックス化されていた。
  2. 検証用に構築したクラスターを「一時的に」本番データで使い始め、セキュリティ機能を無効（`xpack.security.enabled: false`）のまま、パブリックIPで 9200 番を開けていた。
  3. インターネット全体を走査する検索サービスに見つけられ、`GET /_cat/indices` で一覧を取られたあと、`_search` で全件を抜き取られた。最後にインデックスが削除され、身代金要求のメモだけが残された。
- **欠けていた評価項目と防げたはずの層**:
  - `SE-03`（閉域化と認証必須化）／`NW-01`（閉域配置）: 9200 番がインターネットから到達できず、匿名リクエストが拒否されていれば発見すらされなかった。
  - `SE-01`（機微項目除外と動的マッピング禁止）: 検索に不要な電話番号・住所が入っていなければ、被害の範囲は大きく縮んだ。
  - `SE-09`（スナップショット保護）: 非公開かつ WORM 保護されたスナップショットがあれば、削除後も復旧できた。
  - `AU-03`／`SE-10`（異常検知・監査ログ）: 見知らぬIPからの全インデックス列挙と大量 `_search` を検知できた。

#### シナリオ6：長寿命 SAS トークン付きURLの貼り付けによるストレージ流出

- **発生の流れ**:
  1. 取引先とのファイル受け渡しのため、運用者が Azure ポータルからストレージアカウントキーで署名した**有効期限1年・コンテナ全体の読み書き可能な Account SAS** を発行した。
  2. そのURLを社内チャット、チケット、取引先へのメールに貼り付けた。やがて取引先側の環境から流出し、第三者がコンテナ内の顧客帳票を一括ダウンロードした。
  3. 発覚後に SAS を取り消そうとしたが、Account SAS は**ストレージアカウントキーをローテーションしない限り無効化できず**、同じキーを使う本番アプリの設定変更まで必要になった。
- **欠けていた評価項目と防げたはずの層**:
  - `FS-04`（署名付きURLの短寿命化）: 有効期限を数分〜数時間に、範囲を特定ファイル・読み取りのみに絞るべきだった。
  - `FS-11`（取り消せない共有手段の排除）: Shared Key 認可を無効化し、Entra ID ベースの User Delegation SAS に統一していれば、長寿命の Account SAS はそもそも発行できなかった。
  - `LP-05`（エクスポート統制）: 外部とのファイル受け渡しは、期限・監査付きの専用サービス経由にすべきだった。
  - `FS-10`／`AU-03`（データプレーン監査・異常検知）: 未知のIPからの大量ダウンロードを Defender for Storage 等で検知できた。

### 3.2 監査コマンド早見表

いずれも読み取り専用の操作です。評価の最初に実行して、設定の証跡として保存します。

#### Elasticsearch / OpenSearch（クラスターの外から・中から）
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

#### オブジェクトストレージ（S3 / GCS / Azure Blob）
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
