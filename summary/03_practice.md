# 応用編B：評価の実務

[← 応用編A（技術を深める）](02_advanced.md) | [まとめの入口](README.md)

基本編と応用編Aで「何を、なぜ、どう守るか」を学びました。応用編Bでは、その知識を使って**実際のシステムを評価し、直していく手順**を扱います。

| 節 | 内容 | 原本 |
| :--- | :--- | :--- |
| 1 | 評価の進め方（4ステップ） | README 3 |
| 2 | 全34項目の統合チェックリストと是正ロードマップ | 08 |
| 3 | 典型的な4つの漏洩シナリオ | 09 前半 |
| 4 | 監査コマンド早見表 | 09 後半 |
| 5 | 3大クラウドDBのセキュリティ機能比較 | 10 |
| 6 | 参考にする公開標準 | README 6 |

---

## 1. 評価の進め方

> 原本：[README.md](../README.md) 3

![評価4ステップと是正ロードマップ](diagrams/14_assessment_and_roadmap.svg)

評価で最も大事な原則は、**ヒアリング（口頭確認）だけで終わらせない**ことです。「設定しているはずです」という回答ではなく、設定値・構成コード・ログといった**客観的な証跡（エビデンス）**で裏を取ります。

1. **スコープ確定とデータ棚卸し**
   - 評価対象のDBインスタンス（本番、ステージング、開発、読み取り専用レプリカ、分析用複製）をすべて列挙する。
   - 格納されている機微情報の種類と、該当するテーブル・列を特定する。
2. **設計・構成レビュー（机上確認）**
   - ネットワーク構成図、アカウント・権限設計書、鍵管理設計、バックアップ設計、データ連携図を確認する。
   - Infrastructure as Code（インフラ構成コード：Terraform、CloudFormation など）がある場合はコード上の設定を確認する。
3. **実機・証跡の突合（実態確認）**
   - クラウド管理コンソールやCLI（コマンドラインツール）、DB内部のシステムカタログから実設定を取得し、設計とのずれ（設定ドリフト）がないか確認する。
   - 直近の監査ログやアラート発報履歴をサンプル抽出し、実際に記録・検知が機能しているか確認する。
4. **リスク評価と是正計画の策定**
   - 見つかった不備を「漏洩発生時の影響度」と「悪用の容易さ」で優先度付けする。
   - 短期（即時対処可能な設定変更）、中期（権限再設計・監視導入）、長期（項目単位暗号化・アーキテクチャ刷新）に分けて是正計画を立てる。

ステップ1で**本番以外（開発、レプリカ、分析用の複製）も漏らさず列挙する**ことが重要です。事故は本番の外側で起きることが多いからです（3節のシナリオ1・3）。

---

## 2. 統合チェックリスト（全34項目）

> 原本：[08_assessment_checklist_and_evidence.md](../08_assessment_checklist_and_evidence.md)

7つの層の内容を、現場でそのまま使える一覧にしたものです。

### 使い方

1. 各項目を **「○（適合）」「△（一部不備・運用依存）」「×（不適合）」「N/A（対象外）」** の4段階で評価する
2. 判定の根拠として「主な証跡」欄のものを実際に集める
3. 重要度の高い「×」から順に直す

項目IDの頭文字は層を表します：`DG` データ管理、`NW` ネットワーク、`IA` 認証・認可、`CR` 暗号化、`LP` 二次流出経路、`AU` 監査、`HD` 堅牢化。

### 重要度の定義

| 重要度 | 意味 | 是正の目安 |
| :---: | :--- | :--- |
| **Critical（致命的）** | 外部からの直接侵害や大規模情報漏洩に直結する不備 | **即時（24時間〜1週間以内）**に暫定封じ込め・修正 |
| **High（高）** | 内部不正、横展開、認証情報流出時の被害拡大に直結する不備 | **短期（1ヶ月以内）**に是正計画を実行 |
| **Medium（中）** | 多層防御の強化や運用劣化防止のために整備すべき項目 | **中期（四半期内）**に仕組み化 |

34項目の内訳は、Critical 14、High 14、Medium 6 です。

### 1. データ分類・最小化・ライフサイクル

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `DG-01` | 機微情報の所在台帳化 | High | 機微情報を含む全テーブル・列が台帳化され、スキーマ変更と同期している | データ分類台帳、CI検査設定 |
| `DG-02` | 保存禁止項目の排除 | Critical | 平文パスワード、CVV/CVC等の保存禁止項目が存在しない | スキーマ一覧、静的チェック結果 |
| `DG-03` | 保持期限と自動削除・物理消去 | Medium | 保持期限超過データ・退会データが自動削除または不可逆匿名化される | 保持ポリシー、バッチ実行ログ |
| `DG-04` | 非本番環境への本番データ持ち出し禁止 | Critical | 開発・検証環境に生の本番データが存在せず、合成・マスキング済みデータのみ | データ投入スクリプト、環境設定 |

### 2. ネットワーク分離・通信暗号化

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `NW-01` | 閉域配置（パブリック非公開） | Critical | DBにパブリックIPがなく、インターネットから直接到達不能 | クラウドDB設定、ルートテーブル |
| `NW-02` | 送信元の最小限定 | Critical | セキュリティグループ/FWでDBポートへの接続元が対象アプリ層のみに限定 | SG・FWルール全一覧 |
| `NW-03` | アウトバウンド通信の制限 | Medium | DBサブネットから外部インターネットへの不要な外向き通信が遮断されている | ルートテーブル、アウトバウンド規則 |
| `NW-04` | 運用者接続経路の統制 | High | 直接接続不可。セッション管理・IAP・Bastion等、認証・記録付き経路のみ | 接続経路構成図、セッションログ |
| `NW-05` | TLS強制（平文接続拒否） | Critical | DB側でTLS 1.2以上が強制され、平文接続が拒否される | DBパラメータ、平文接続拒否テスト |
| `NW-06` | クライアント側の証明書検証 | High | アプリ・運用クライアントがCA検証・ホスト名検証（`verify-full`等）を実施 | アプリ接続設定、コード確認 |

### 3. 認証・認可・特権管理・秘密情報管理

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `IA-01` | 用途別アカウント分離と最小権限 | Critical | アプリ・マイグレーション・分析・管理用アカウントが分離され、アプリに特権がない | DBロール・権限一覧（`pg_roles`等） |
| `IA-02` | 共有アカウントの禁止・個人認証＋MFA | Critical | 人間は個人ID＋MFAで認証し、共有管理者パスワードを日常利用していない | IdP連携設定、IAMポリシー |
| `IA-03` | 本番への常時特権排除（JIT承認制） | High | 人間の本番DBアクセスは原則禁止。必要時のみ承認制・期限付きで一時付与 | 権限昇格ワークフロー・申請履歴 |
| `IA-04` | シークレット管理とローテーション | Critical | 認証情報がコード・ログに直書きされず、シークレット基盤で保管・定期更新 | シークレットスキャン結果、KMS/Vault設定 |
| `IA-05` | 安全な認証プロトコル | High | `scram-sha-256` / `caching_sha2_password` 等の安全な方式に統一 | DB認証設定確認結果 |
| `IA-06` | 細粒度制御（RLS・列制限・ビュー） | Medium | テナント分離（RLS等）や機微列のビュー分離が要件に応じて実装されている | RLS設定、ビュー定義、設計書 |

### 4. 保存時暗号化・項目単位暗号化・鍵管理

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `CR-01` | ストレージ・レプリカ・バックアップ暗号化 | Critical | DB本体、レプリカ、自動バックアップ、スナップショットがすべて暗号化済み | クラウドDB・スナップショット設定 |
| `CR-02` | 超高機微項目のアプリ層暗号化・トークン化 | High | 漏洩影響が極めて大きい列がアプリ層暗号化（AEAD）または外部トークン化済み | 暗号化実装コード、DB標本確認 |
| `CR-03` | パスワードの適切なハッシュ化 | Critical | Argon2id / scrypt / bcrypt 等＋レコード別ソルトを使用（MD5/SHA系禁止） | 認証コード、DB標本確認 |
| `CR-04` | KMSによる鍵分離と職務分離 | High | 鍵がデータと分離保管され、DB管理者と鍵管理・復号権限が分離されている | KMSキーポリシー、IAM権限一覧 |
| `CR-05` | 鍵ローテーションと削除保護 | Medium | 鍵の定期更新とバージョン管理があり、誤削除防止の待機期間・アラートがある | KMSローテーション・削除保護設定 |

### 5. 裏口・二次流出経路の封鎖

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `LP-01` | バックアップ・ダンプ保管先の保護 | Critical | 公開ブロック強制、他アカウント共有禁止、不変（WORM）バックアップあり | ストレージ設定、SCP/組織ポリシー |
| `LP-02` | DBログ・アプリログ・APMへの混入防止 | Critical | スロークエリログ・エラーログ・APMに平文の機微情報や認証情報が出力されない | ログ設定、実ログの標本検索結果 |
| `LP-03` | DWH・検索・キャッシュ等連携先の統制 | High | 連携前に不要な機微列を除外・仮名化、または連携先で同等の権限・暗号化を維持 | ETL/CDC定義、連携先権限一覧 |
| `LP-04` | 生成AI・RAG連携時の保護 | High | 機微データの無断送信禁止、ベクトルDB等でも元DBの権限境界を維持 | AI連携設計書、データフロー図 |
| `LP-05` | 管理画面CSVエクスポートの統制 | High | 出力権限が最小限定され、件数制限・監査ログ・異常アラートがある | 管理画面権限設計、出力監査ログ |

### 6. 監査ログ・異常検知・インシデント対応

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `AU-01` | 監査ログの網羅的取得 | Critical | 認証・権限変更・DDL・機微テーブル参照が個人特定可能な形で記録されている | `pgaudit` / クラウド監査設定、サンプルログ |
| `AU-02` | 監査ログの外部保全と改ざん防止 | High | ログがDB外部の追記専用・隔離領域へ即時転送され、DBAが消去できない | ログ転送設定、バケットWORM設定 |
| `AU-03` | 異常検知とアラート通知 | High | 大量抽出、異常元アクセス、権限変更、監査無効化を自動検知し通知できる | SIEM/監視ルール一覧、発報履歴 |
| `AU-04` | 初動対応手順（プレイブック）と訓練 | Medium | 封じ込め・証跡保全・影響特定・通知の手順書があり、定期訓練を実施 | インシデント対応手順書、訓練記録 |

### 7. 基盤堅牢化・脆弱性管理・アプリケーション境界防御

| ID | 評価項目 | 重要度 | 合格基準 | 主な証跡（エビデンス） |
| :--- | :--- | :---: | :--- | :--- |
| `HD-01` | サポート期限（EOL）とパッチ管理 | High | 全DBエンジン・OS・ドライバがサポート期限内で、計画的にパッチ適用 | バージョン一覧、自動更新設定 |
| `HD-02` | 危険機能・不要拡張・デフォルト資産の排除 | High | OSコマンド実行・外部ファイル読み書き・不要拡張・テストDBが無効/削除 | DBパラメータ、`pg_extension` 一覧 |
| `HD-03` | SQLインジェクション対策とエラー隠蔽 | Critical | パラメータ化徹底、生SQL監査、SAST導入、DBエラー詳細の外部非表示 | SAST結果、脆弱性診断報告書 |
| `HD-04` | IaC管理と継続的態勢検査（CSPM） | Medium | 設定がコード管理され、手動変更（ドリフト）やCIS違反が自動検知される | IaCリポジトリ、CSPMスコア履歴 |

### 是正ロードマップ

全部を一度に直すことはできません。次の3フェーズで進めると現実的です。

#### フェーズ1：即時止血（1〜2週間）
- **Critical の「×」をゼロにする**。
- 例: パブリック公開の閉鎖、広すぎるセキュリティグループの絞り込み、共有パスワードの変更とシークレット基盤への移管、ログへの平文機微情報出力の停止、開発環境の生本番データ削除。

#### フェーズ2：標準運用の定着（1〜3ヶ月）
- **High の項目を仕組みで解決する**。
- 例: アプリ・分析・管理アカウントの分離、本番DBへの常時直接アクセス廃止とJIT承認ワークフロー導入、監査ログの外部転送・改ざん防止、`pgaudit` や異常抽出アラートの整備、DWH連携時の機微列除外。

#### フェーズ3：高堅牢化・自動化（3〜6ヶ月）
- **Level 4 相当の多層防御と劣化防止を導入する**。
- 例: 超高機微列のアプリ層暗号化とKMS職務分離、動的認証情報（短寿命トークン）への移行、PostgreSQL RLS等によるマルチテナント強制分離、IaCとCSPMによる設定逸脱の継続的自動監視、定期的な漏洩机上訓練。

---

## 3. 典型的な4つの漏洩シナリオ

> 原本：[09_leakage_scenarios_and_command_cheatsheet.md](../09_leakage_scenarios_and_command_cheatsheet.md) 9.1

実務で繰り返し起きている事故のパターンです。「なぜ起きたか」「どの項目を満たしていれば防げた、または被害を小さくできたか」をたどります。

![典型的な4つの漏洩シナリオ](diagrams/09_four_leak_scenarios.svg)

4つに共通するのは、**どれも「ある層はきちんと守られていた」**ことです。シナリオ2はネットワークも暗号化も完璧でした。シナリオ3は本番DBへの人間のアクセスが厳格に統制されていました。それでも漏れたのは、別の層に穴があったからです。これが多層防御が必要な理由です。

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

### シナリオと防御層の対応

どのシナリオでどの層が欠けていたかを一覧にすると、次のようになります（●が欠けていた層）。

| 防御層 | 1 開発環境 | 2 SQLインジェクション | 3 DWH持ち出し | 4 ログ経由 |
| :--- | :---: | :---: | :---: | :---: |
| ① データ分類・最小化 | ● `DG-04` | | ● `DG-01` | |
| ② ネットワーク | ● `NW-01` | | | |
| ③ 認証・認可 | | ● `IA-01` | | |
| ④ 暗号化 | ● `CR-02` | ● `CR-02` | | ● `CR-02` `CR-03` |
| ⑤ 二次流出経路 | | | ● `LP-03` `LP-05` | ● `LP-02` |
| ⑥ 監査・検知 | ● `AU-01` `AU-03` | ● `AU-03` | ● `AU-03` | |
| ⑦ 堅牢化・アプリ境界 | | ● `HD-03` | | |

読み取れること：

- **項目単位暗号化（`CR-02`）** は3つのシナリオで「あれば被害を防げた」層として登場します。最後の砦として効果が大きいことが分かります。
- **異常検知（`AU-03`）** も3つに登場します。防げなくても、早く気づければ被害を小さくできます。
- 4つのうち3つ（1・3・4）は、**本番DBの外側**（開発環境、DWH、ログ）で起きています。

---

## 4. 監査コマンド早見表

> 原本：[09_leakage_scenarios_and_command_cheatsheet.md](../09_leakage_scenarios_and_command_cheatsheet.md) 9.2

実機評価に着手するとき、最初に証跡を一括収集するためのコマンドです（いずれも読み取り専用の操作）。出力をそのまま保存すれば、チェックリストの証跡になります。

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

見るポイント：`Public` が `True` のインスタンス（`NW-01`）、`Enc` が `False` のインスタンス（`CR-01`）、スナップショット属性に `all` や見覚えのないアカウントIDがないか（`LP-01`）。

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

期待する値の目安：`ssl` = `on`、`ssl_min_protocol_version` = `TLSv1.2` 以上、`password_encryption` = `scram-sha-256`、`log_parameter_max_length` と `log_parameter_max_length_on_error` = `0`、`shared_preload_libraries` に `pgaudit` を含む。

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

期待する値の目安：`require_secure_transport` = `ON`、`local_infile` = `OFF`。なお `default_authentication_plugin` は MySQL 8.4 で削除されているため、8.4 以降では `authentication_policy` を確認します（[精査メモ 5](README.md#古くなりやすい記述)）。

応用編Aにも、層ごとの確認用コマンドがあります：[クラウド設定の一括確認（2.3）](02_advanced.md#23-クラウドの実設定を一括で確認する)、[権限の棚卸しSQL（3.5）](02_advanced.md#35-権限の棚卸しsql)、[危険機能の点検（7.1）](02_advanced.md#71-危険な機能を無効にする)。

---

## 5. 3大クラウドDBのセキュリティ機能比較

> 原本：[10_cloud_vendor_features_comparison.md](../10_cloud_vendor_features_comparison.md)

**Amazon Aurora（MySQL互換中心・PostgreSQL差分含む）**、**Google Cloud SQL for MySQL**、**Azure SQL（Azure SQL Database / Azure SQL Managed Instance）** の3サービスについて、標準・オプションで提供されているセキュリティ機能を比較します。

### この節の読み方

クラウドのマネージドDBを使っても、すべてが自動で守られるわけではありません。大事なのは次の2つを分けることです。

- **クラウドの機能を有効にするだけで守れる範囲**
- **クラウドの機能だけでは埋まらず、アプリや運用で補う必要がある範囲（ギャップ）**

急ぐ場合は、先に[5.5 自社が補うべきギャップ](#55-各クラウドで自社が補うべきギャップ)を読んでください。

> クラウドの機能は更新が速い領域です。ここに載っている内容は原本の作成時点（2026年12月8日）のもので、採用判断の前に各社の最新ドキュメントで確認してください。

### 5.1 3サービス横断比較マトリクス

| 評価領域 | Amazon Aurora（MySQL / PG） | Google Cloud SQL for MySQL | Azure SQL（Database / Managed Instance） |
| :--- | :--- | :--- | :--- |
| **データ分類・検出** | 標準機能なし（外部ツール・MacieはS3対象のため連携設計が必要） | 標準機能なし（Sensitive Data Protection との別途連携が必要） | **Data Discovery & Classification**（列の機微自動検出・ラベル付け・監査連携） |
| **動的マスキング / 行レベル制御** | MySQL互換はRLS/DDM標準なし（ビュー等で代替）。PG互換はRLS対応 | MySQL標準のためRLS/DDMなし（ビュー等で代替） | **Dynamic Data Masking (DDM)**・**Row-Level Security (RLS)** をネイティブ提供 |
| **閉域ネットワーク分離** | VPC プライベートサブネット、`PubliclyAccessible=false`、Security Group | Private IP（PSA）、**Private Service Connect (PSC)**、**VPC Service Controls** | **Azure Private Link (Private Endpoint)**、パブリックアクセス無効化 |
| **外向き通信の制御** | VPC ルートテーブル・SG の Egress 制御 | VPC ファイアウォール・VPC Service Controls | **Outbound Firewall Rules**（DBからの外向き接続先をFQDN単位で制限） |
| **安全な接続プロキシ** | **Amazon RDS Proxy**（接続プール＋IAM/Secrets統合） | **Cloud SQL Auth Proxy** / 言語コネクタ（自動mTLS＋IAM認証） | Azure Bastion / Private Endpoint 経由接続 |
| **通信暗号化（TLS）** | `require_secure_transport=ON`（MySQL）/ `rds.force_ssl=1`（PG） | `sslMode=ENCRYPTED_ONLY` / クライアント証明書必須（`TRUSTED_CLIENT_CERTIFICATE_REQUIRED`） | 既定でTLS暗号化強制、Minimum TLS Version（1.2以上）指定 |
| **パスワードレス・ID基盤認証** | **IAM Database Authentication**（15分短寿命トークン）、Managed AD | **IAM database authentication**（最大1時間OAuthトークン、Googleアカウント/SA/グループ） | **Microsoft Entra ID 認証**、**Entra-only authentication**（SQL認証の完全無効化）、Managed Identity |
| **秘密情報（パスワード）管理** | **Secrets Manager 統合**（`ManageMasterUserPassword` による自動管理・ローテーション） | Secret Manager 連携（アプリ側・IaC経由） | Azure Key Vault 連携 |
| **保存時暗号化・顧客管理鍵** | AWS KMS による暗号化（**CMK**対応、クラスター作成時指定） | 既定暗号化＋**CMEK**（Cloud KMS / HSM / EKM）、**Cloud KMS Autokey** | **TDE（透過的データ暗号化）** 既定有効＋**CMK**（Azure Key Vault / Managed HSM） |
| **項目単位暗号化（DBA隠蔽）** | 標準機能なし（アプリ側で AWS Encryption SDK + KMS 等を実装） | 標準機能なし（アプリ側で Cloud KMS + AEAD 等を実装） | **Always Encrypted** / **Always Encrypted with secure enclaves**（クライアント側暗号化＋暗号文のまま検索・比較） |
| **不変バックアップ（ランサムウェア対策）** | **AWS Backup + Backup Vault Lock**（WORM・別アカウントコピー） | **Enhanced backups**（Backup and DR Service の **Backup Vault**＋保持ロック＋別プロジェクト隔離） | 長期保持（LTR）＋不変ストレージ連携・削除ロック |
| **データベース監査ログ** | **Advanced Auditing**（CloudWatch Logs転送）、**Database Activity Streams**（Kinesisへ暗号化リアルタイム配信） | Cloud Audit Logs（Admin/Data Access）＋ **`cloudsql_mysql_audit`** プラグイン（Cloud Logging転送） | **Azure SQL Auditing**（Storage / Log Analytics / Event Hubs へ転送、不変ストレージ対応） |
| **脅威検知・異常クエリ検知** | **Amazon GuardDuty RDS Protection**（ログイン監視：MySQL/PG対応、クエリ/大量抽出監視：PG対象） | **Security Command Center**（構成不備・脅威検知） | **Microsoft Defender for SQL**（**脆弱性評価 VA** ＋ **高度な脅威保護 ATP**：SQLi・異常アクセス・大量抽出検知） |
| **改ざん証明（台帳）** | 標準機能なし | 標準機能なし | **Azure SQL Ledger**（暗号学的ダイジェストによるデータ改ざん検知・証明） |

### 5.2 Amazon Aurora（MySQL互換 / PostgreSQL互換）の提供機能

AWS では、DBエンジン単体の機能に加えて、**IAM・KMS・Secrets Manager・GuardDuty・AWS Backup・AWS Organizations** を組み合わせて多層防御を構成する。

#### 1. ネットワーク・通信
- **VPC 閉域配置と Security Group**: `PubliclyAccessible = false` とし、インターネットゲートウェイへのルートを持たないプライベートサブネットに配置。接続元をアプリ層のセキュリティグループIDに限定する。
- **Amazon RDS Proxy**: アプリケーションとAuroraの間に挟むマネージドプロキシ。TLS強制、IAM認証の強制、Secrets Manager との連携を一元化できる。
- **TLS 強制**: パラメータグループで `require_secure_transport = ON`（Aurora MySQL）または `rds.force_ssl = 1`（Aurora PostgreSQL）を設定し、平文接続を拒否する。

#### 2. 認証・認可・秘密情報管理
- **IAM Database Authentication**: 固定パスワードの代わりに、AWS STS で署名された有効期限15分のトークンでログイン可能。ロール単位で接続可否をIAMポリシーで統制できる。
- **AWS Secrets Manager ネイティブ統合（`ManageMasterUserPassword`）**: マスターユーザーのパスワードを人間が一度も見ることなく Secrets Manager で自動生成・暗号化保管・自動ローテーションできる。
- **Kerberos / AWS Managed Microsoft AD 認証**: 既存のActive Directory基盤との統合認証が可能。

#### 3. 暗号化・鍵管理・バックアップ保護
- **AWS KMS による保存時暗号化（CMK）**: ストレージ、自動バックアップ、スナップショット、リードレプリカをカスタマー管理鍵（CMK）で暗号化。
- **AWS Backup + Backup Vault Lock**: WORM（書き込み後変更・削除不可）の保持ロック付きでバックアップを保護し、さらに別AWSアカウントへ自動コピーすることで本番アカウント侵害時にもバックアップを守れる。
- **AWS Organizations SCP**: 組織レベルで `rds:ModifyDBClusterSnapshotAttribute` によるスナップショットの公開・外部アカウント共有を禁止できる。

#### 4. 監査ログ・脅威検知・態勢管理
- **Advanced Auditing（Aurora MySQL）**: 接続・クエリ・DML・DDL・権限変更を低負荷で記録し、**Amazon CloudWatch Logs** へ直接エクスポートできる。
- **Database Activity Streams (DAS)**: DBアクティビティをエンジン層からほぼリアルタイムに **Amazon Kinesis Data Streams** へ送信する機能。KMSで暗号化され、DB管理者であってもストリーム内容を改ざんできない（職務分離・コンプライアンス用途）。同期モード（ログ欠損ゼロ優先）と非同期モード（性能優先）を選択可能。
- **Amazon GuardDuty RDS Protection**: エージェント不要で機械学習により脅威を自動検知する。
  - **ログイン活動監視（MySQL / PostgreSQL 両対応）**: 総当たり攻撃、不審な送信元や異常なプロファイルからのログイン試行を検知。
  - **データ活動監視（PostgreSQL 対象）**: 通常と異なる大量レコード抽出（データ持ち出し）や破壊的操作（`DELETE` / `DROP`）を検知。**※Aurora MySQL を評価する際は、GuardDuty のデータ活動監視の対象外である点に注意し、Advanced Auditing / DAS + SIEM 側で大量抽出検知を補う必要がある。**
- **AWS Security Hub / AWS Config**: パブリック公開、暗号化無効、削除保護無効などの設定逸脱を継続的に自動検知する。

### 5.3 Google Cloud SQL for MySQL の提供機能

Google Cloud では、**Private Service Connect・Cloud SQL Auth Proxy・IAM認証・VPC Service Controls・Enhanced backups** により、ネットワーク境界と認証のゼロトラスト化を強力に支援している。

#### 1. ネットワーク・通信
- **Private IP（Private Services Access）および Private Service Connect (PSC)**: パブリックIPを完全に無効化（`ipv4Enabled = false`）し、プライベート経路のみで接続する。特に **PSC** は従来のVPCピアリングと異なり、IPアドレス帯の競合を避けつつ複数VPC・別プロジェクト・オンプレミスからエンドポイント単位で厳格に制御できる。
- **Cloud SQL Auth Proxy / Cloud SQL Language Connectors**: 承認済みネットワーク（IP許可リスト）を開けずに、IAM認可＋自動mTLS（相互TLS暗号化）で安全に接続できる公式プロキシ・コネクタ。
- **SSL/TLS 強制**: `sslMode` を `ENCRYPTED_ONLY`（TLS必須）または `TRUSTED_CLIENT_CERTIFICATE_REQUIRED`（クライアント証明書まで必須）に設定し、平文接続を拒否する。
- **VPC Service Controls**: サービス境界（Perimeter）を定義し、認証情報が漏洩した場合でも境界外のプロジェクトや外部ストレージへ Cloud SQL のエクスポート・バックアップデータを持ち出せないようにする強力なデータ流出防止機能。

#### 2. 認証・認可・秘密情報管理
- **IAM database authentication**: Googleアカウント、サービスアカウント、GoogleグループをMySQLユーザーとして登録し、静的なパスワードではなく最大1時間有効なOAuth 2.0アクセストークンで認証する。退職・異動時にGoogle Workspace / Cloud IAM 側で無効化すれば即座にDBアクセスも遮断される。
- **Organization Policy（組織のポリシー）**: `sql.restrictPublicIp` や `sql.restrictAuthorizedNetworks` により、組織全体でパブリックIP付きインスタンスの作成を技術的に禁止できる。

#### 3. 暗号化・鍵管理・バックアップ保護
- **CMEK（Customer-Managed Encryption Keys）**: Cloud KMS（ソフトウェア鍵・Cloud HSM・外部鍵管理 Cloud EKM）を用いて、インスタンス本体・レプリカ・バックアップを顧客管理鍵で暗号化。KMS側で鍵を無効化すればデータへのアクセスを即座に遮断できる。また **Cloud KMS Autokey** による鍵のオンデマンド自動払い出しにも対応。
- **Enhanced backups（Backup and DR Service 統合）**: 標準バックアップとは異なり、**Backup Vault** にバックアップを保存し、**最小強制保持期間（保持ロック）**を設定できる。バックアップのライフサイクルが元のCloud SQLインスタンスやプロジェクトから分離されるため、元プロジェクトが侵害・削除されても管理者を含め誰もバックアップを改ざん・削除できない。

#### 4. 監査ログ・脅威検知・態勢管理
- **Cloud Audit Logs**: インスタンス構成変更やエクスポート等のAPI操作を記録する「管理アクティビティ監査ログ（既定有効）」および「データアクセス監査ログ」を Cloud Logging へ出力。
- **MySQL データベース監査プラグイン（`cloudsql_mysql_audit`）**: MySQLエンジン内部でのクエリ実行、テーブル更新・参照、権限変更を記録し、Cloud Logging のデータアクセス監査ログとして一元収集できる。
- **Security Command Center (SCC)**: パブリックIP公開、SSL未強制、過剰権限などの設定不備（CSPM）や脅威を継続監視する。

### 5.4 Azure SQL（Azure SQL Database / Managed Instance）の提供機能

Azure SQL は、3クラウドの中で**データベースエンジン自体に組み込まれた機微情報保護機能（分類・動的マスキング・クライアント側暗号化・改ざん証明台帳・ネイティブ脆弱性評価/脅威検知）が最も充実している**点が最大の特徴である。

#### 1. データ分類・マスキング・行レベル制御・改ざん証明
- **Data Discovery & Classification**: テーブル・列から個人情報や金融情報などの機微列を自動検出し、機密ラベル（Confidential、Highly Confidential - GDPR 等）を付与してメタデータ管理する。ラベル付き列へのアクセスは監査ログと連携して追跡できる。
- **Dynamic Data Masking (DDM)**: DB内の実データを書き換えることなく、権限のないユーザーへのクエリ結果に対してメールアドレスや番号をリアルタイムに伏せ字化（`aXXX@XXXX.com` 等）して返す。
- **Row-Level Security (RLS)**: SQL Server エンジン標準の行レベルセキュリティにより、マルチテナント分離や部署別閲覧制御をDB層で強制できる。
- **Azure SQL Ledger（SQL台帳）**: ブロックチェーンの概念を用い、履歴テーブルと暗号学的ハッシュダイジェストによって、特権管理者によるデータ改ざん・削除であっても外部から暗号学的に検知・証明できる。

#### 2. ネットワーク・通信
- **Azure Private Link（Private Endpoint）**: パブリックネットワークアクセスを完全に無効化し、仮想ネットワーク（VNet）内のプライベートIP経由のみで接続する。
- **Outbound Firewall Rules**: Azure SQL サーバーから外部へ向けた通信（外部ストレージへのエクスポートや外部テーブル接続等）を、許可リストに登録したFQDNのみに制限し、データ持ち出し経路を塞ぐ。
- **TLS 強制**: 既定で通信暗号化が有効であり、`Minimum TLS Version` を `1.2` 以上に強制できる。

#### 3. 認証・認可・秘密情報管理
- **Microsoft Entra ID 認証 & Entra-only authentication**: Microsoft Entra ID（旧 Azure AD）による個人認証・MFA・条件付きアクセスに対応。さらに **Entra-only authentication** を有効化すると、従来のSQLユーザー名／パスワード認証を完全に無効化でき、パスワード漏洩リスクを根本から排除できる。
- **Managed Identity**: Azure上のアプリケーション（App Service、AKS、VM等）からパスワード・接続秘密情報を一切持たずに Azure SQL へ認証接続できる。

#### 4. 暗号化・鍵管理
- **TDE（Transparent Data Encryption）with CMK**: 保存時暗号化が既定で有効。さらに **Azure Key Vault / Managed HSM** 上のカスタマー管理鍵（BYOK）を使うことで、鍵のローテーションや即時失効を自社で統制できる。
- **Always Encrypted / Always Encrypted with secure enclaves**:
  - クライアントドライバ側で機微列を暗号化してからDBへ送信するため、**DB管理者（DBA）やMicrosoftの運用者であっても復号鍵を持たない限り平文を見られない（職務分離のネイティブ実現）**。
  - **Secure Enclaves（セキュアエンクレーブ）**を併用すると、ハードウェア保護された隔離メモリ領域内で暗号化列に対するパターン一致（`LIKE`）や範囲検索（`>` / `<`）・インプレース暗号化が可能になり、利便性と最高水準の機密性を両立できる。

#### 5. 監査ログ・脅威検知・脆弱性評価
- **Azure SQL Auditing**: ログイン、クエリ、権限変更、分類済み機微列へのアクセスを記録し、Azure Storage（不変ストレージ設定可）、Log Analytics、Event Hubs へ転送できる。
- **Microsoft Defender for SQL**:
  - **脆弱性評価（Vulnerability Assessment）**: 過剰権限、危険な設定、分類漏れなどを定期スキャンし、ベースラインからの逸脱と修復手順を提示する。
  - **高度な脅威保護（Advanced Threat Protection）**: SQLインジェクションの試行、異常な場所・アプリケーションからのアクセス、総当たり攻撃、異常なデータ抽出パターンをリアルタイムに検知してアラート発報する。

### 5.5 各クラウドで自社が補うべきギャップ

クラウドベンダーの機能を最大限に活用しても、サービスごとに標準機能のカバー範囲には違いがあります。評価時は、次の「ギャップ」がアプリケーション設計や運用プロセスで補われているかを重点的に確認します。

| サービス | クラウド標準で特に強い領域 | 自社（アプリ・運用・周辺設計）で補うべき主なギャップ |
| :--- | :--- | :--- |
| **Amazon Aurora（MySQL）** | 閉域VPC＋RDS Proxy、Secrets Manager自動管理、DASによる改ざん不能な監査ストリーム、AWS Backup Vault Lock | ① **項目単位暗号化**（アプリ側でKMS＋AEAD実装が必要）<br/>② **動的マスキング・列自動分類**（台帳＋ビュー/アプリ制御が必要）<br/>③ **GuardDutyのクエリ/大量抽出検知はMySQL非対応**（Advanced Auditing / DAS＋SIEM検知ルールで補完） |
| **Google Cloud SQL for MySQL** | PSC＋Cloud SQL Auth Proxy、IAM認証（短寿命トークン）、VPC Service Controls、Enhanced backups（Vault隔離） | ① **項目単位暗号化・動的マスキング・RLS**（MySQL標準の制約。アプリ層暗号化・ビュー・データ分類台帳で補完）<br/>② **SQLi・大量抽出のクエリ単位異常検知**（`cloudsql_mysql_audit` → Cloud Logging / SIEM で独自検知ルールを構築） |
| **Azure SQL** | Always Encrypted（DBA隠蔽）、DDM・RLS・データ分類、Entra-only認証、Defender for SQL（VA＋ATP）、Ledger | ① **二次流出経路の統制**（DWH・BI・アプリログ・開発環境コピーへの持ち出しはDB外の統制が必要）<br/>② **Always Encrypted 運用時の鍵管理とアプリドライバ対応**（クライアント側の設定・鍵アクセス権限分離の徹底） |

ざっくり言うと、Aurora と Cloud SQL（MySQL）は「**項目単位の暗号化とマスキングを自分で作る**」必要があり、Azure SQL はDB内の機能が充実している代わりに「**DBの外へ出たコピーの統制**」が課題として残ります。どのクラウドでも、二次流出経路（基本編5・応用編A 5）は自社の責任です。

---

## 6. 参考にする公開標準・ガイドライン

> 原本：[README.md](../README.md) 6

原本の各評価項目は、以下の公開標準・技術資料の原則に基づいています。

- **OWASP Database Security Cheat Sheet**: アプリケーション境界およびDB設定の基本的な防御要件（`https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html`）
- **NIST SP 800-53 Rev. 5**: アクセス制御（AC）、監査と説明責任（AU）、システムおよび通信保護（SC）などの統制基準（`https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final`）
- **CIS Benchmarks（PostgreSQL / MySQL / AWS / Google Cloud / Azure）**: 製品・クラウド別の具体的な設定強化基準（`https://www.cisecurity.org/cis-benchmarks`）
- **PCI DSS v4.0**: 決済情報を扱う環境におけるネットワーク分離、暗号化、鍵管理、アクセス制御、ログ監視の厳格な要件（`https://www.pcisecuritystandards.org/`）
- **個人情報保護委員会（日本）ガイドライン（通則編・安全管理措置）**: 組織的・人的・物理的・技術的安全管理措置の枠組み（`https://www.ppc.go.jp/`）

---

## まとめ：評価の最短ルート

時間が限られているときの進め方です。

1. [基本編 8](01_basics.md#8-最初に確認する8つの致命的な不備) の8項目と、追加の4項目を確認する
2. この編の[監査コマンド早見表](#4-監査コマンド早見表)で実設定を取得し、証跡として保存する
3. [チェックリスト](#2-統合チェックリスト全34項目)の Critical 14項目を ○△× で判定する
4. Critical の「×」を1〜2週間で潰す（フェーズ1）
5. High、Medium の順に計画を立てて進める（フェーズ2・3）
