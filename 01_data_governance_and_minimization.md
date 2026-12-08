# 1. データ分類・最小化・ライフサイクル管理

[← 目次へ戻る](README.md) | [次へ: 2. ネットワーク分離と通信暗号化 →](02_network_and_transport.md)

情報漏洩対策の出発点は、**「そもそも何を守っているかを正確に把握すること」**と**「不要な機微情報を持たない・残さないこと」**である。どれほどネットワークや認証を堅牢にしても、存在を把握していない列に機微情報が混入していたり、退会済みユーザーのデータが永久に蓄積されていたりすれば、漏洩時の被害は不必要に拡大する。

---

## 1.1 機微情報の棚卸しと分類台帳

### 評価観点
- **機密区分の定義**: 組織内でデータの機密レベルが明確に定義されているか（例: `public` / `internal` / `confidential` / `restricted_pii` / `prohibited`）。
- **列単位の台帳化（データカタログ）**: どのデータベースの、どのテーブルの、どの列に機微情報が含まれているかが台帳（YAMLファイル、データカタログ基盤、メタデータ管理ツール等）に記録されているか。
- **スキーマ変更との同期**: 新しいテーブルや列が追加される際、マイグレーション（スキーマ変更手順）のレビューやCI（継続的インテグレーション）検査で分類台帳の更新が強制されているか。
- **汎用列（自由記述・JSON列）の把握**: `memo`、`note`、`metadata`、`payload` などの自由記述文字列や JSON/JSONB 列に、想定外の個人情報や認証情報が混入していないか定期的に検査しているか。

### 機微情報の代表カテゴリと保護強度

| カテゴリ | 具体例 | 漏洩時の主なリスク | 求められる標準的な扱い |
| :--- | :--- | :--- | :--- |
| **認証情報・秘密鍵** | パスワード、APIキー、OAuthトークン、秘密鍵、セッションID | 不正ログイン、アカウント乗っ取り、他システムへの連鎖侵害 | パスワードは不可逆ハッシュ化。トークン・鍵はアプリ層暗号化＋短寿命化 |
| **決済・金融情報** | クレジットカード番号、口座番号、取引履歴 | 金銭的被害、PCI DSS違反、決済代行契約の停止 | 原則自社DBに保持しない（決済代行へトークン化委譲）。CVV等は保存禁止 |
| **要配慮個人情報・法定識別番号** | 病歴・診療情報、マイナンバー、運転免許証・パスポート番号 | 重大なプライバシー侵害、法定の報告義務・行政処分 | 厳格なアクセス分離、項目単位暗号化、閲覧監査、最短保持期間 |
| **一般の個人情報（PII）** | 氏名、住所、電話番号、メールアドレス、生年月日、IPアドレス（照合可能な場合） | 標的型攻撃・詐欺への悪用、信頼失墜、個人情報保護法上の報告対象 | 最小権限、通信・保存暗号化、持ち出し制限、マスキング |
| **企業秘密・顧客機密** | 未公開財務情報、契約条件、顧客の業務データ、ソースコード | 競争力喪失、秘密保持契約（NDA）違反、損害賠償 | テナント分離、参照権限の細分化、エクスポート統制 |

### 具体例1：列単位の分類台帳（`db/data_classification.yml`）

スキーマ定義と並べてリポジトリで管理し、CIで「新規列が台帳に未登録なら失敗」「`prohibited` パターンに一致する列名なら失敗」とすることで、無自覚な機微情報追加を防げる。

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

### 具体例2：既存DBから機微列・禁止列の候補を洗い出すSQL（PostgreSQL）

棚卸しの初動では、システムカタログ（`information_schema.columns`）を正規表現で検索し、未把握の機微列や禁止列候補を一覧化する。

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

---

## 1.2 データ最小化と保存禁止項目の徹底

### 評価観点
- **収集・保存の最小化**: 業務上必須でない機微情報（例: 不要な生年月日、本人確認完了後の身分証画像、決済処理後のカード情報）をDBに保存していないか。
- **保存禁止項目の明確化と検査**: 以下のような「保存してはならない項目」がルール化され、スキーマ検査やコードレビューで弾かれる仕組みがあるか。
  - クレジットカードのセキュリティコード（CVV / CVC）、磁気ストライプデータ、暗証番号（PIN）
  - 平文パスワード、平文の秘密の質問の回答
  - 外部サービス連携用の長寿命マスターキーの平文
- **外部トークン化の活用**: 決済情報や本人確認書類など、自社DBで持つリスクが極めて高いデータは、専門の外部サービス（決済代行事業者、eKYC事業者等）に預け、自社DBには参照用トークン（例: `cus_xxx`、`pm_xxx`）のみを保持しているか。

---

## 1.3 保持期限・削除・匿名化のライフサイクル

### 評価観点
- **保持期間（リテンションポリシー）の定義**: テーブルまたはデータ種別ごとに、「いつまで保持し、いつ消すか」が法令・業務要件に基づいて決まっているか。
- **自動削除・匿名化の仕組み**: 保持期限を過ぎたデータや退会・解約済み顧客の機微情報が、手作業任せではなく定期バッチ等で自動的に削除または匿名化（復元不能な変換）されているか。
- **論理削除の落とし穴への対処**: `deleted_at` フラグを立てるだけの「論理削除」では、機微情報がDB上にそのまま残り続け、漏洩時の被害件数を増やす。一定期間（例: 退会後30〜90日の猶予期間）後に機微列を上書き消去（スクラブ）するか、物理削除する設計になっているか。
- **バックアップ・アーカイブ上の残存把握**: 物理削除しても、過去のバックアップやスナップショットには一定期間データが残る。バックアップの保持期間が過度に長すぎないか（例: 業務要件上35日で十分なのに無期限保持になっていないか）、またバックアップから復元した際に削除済みデータが復活しない手順があるか。

### 具体例3：論理削除後の機微列物理スクラブ（PostgreSQL）

外部キー参照の都合でレコード自体を `DELETE` できない場合でも、機微列を不可逆な値で上書きし、あわせて `VACUUM` による物理領域の回収を考慮する。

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

---

## 1.4 非本番環境（開発・検証・ステージング）の分離

実務の漏洩事故では、「本番DBは堅牢だったが、本番ダンプをそのまま復元した開発環境やテスト環境、あるいは開発者のローカルPCから漏洩した」という事例が少なくない。

### 評価観点
- **本番データの直接コピー禁止**: 本番DBのダンプやスナップショットを、開発・検証・ローカル環境へそのまま復元することが技術的・運用的に禁止されているか。
- **合成データ・匿名化データの利用**: 開発・検証環境には、合成データ（実在しない架空の値）または本番データから機微情報を不可逆的に変換・マスキング（伏せ字化・ダミー置換）したデータのみを投入しているか。
- **変換パイプラインの隔離**: 本番データから匿名化データを生成する処理自体は、本番と同等の隔離環境（一時的な専用スナップショット復元環境）で実行し、匿名化が完了した出力だけを非本番環境へ渡しているか。
- **準本番（ステージング）環境の統制**: 性能試験や障害再現のためにどうしても本番に近いデータを扱う必要がある場合、その環境は**本番と同等のネットワーク分離・アクセス制御・暗号化・監査ログ**が適用され、利用終了後に速やかに破棄されるか。

### 具体例4：非本番環境へ渡す前の匿名化処理（隔離環境での実行例）

本番スナップショットを隔離された一時DBに復元し、以下の匿名化を実行・検証してから開発環境へエクスポートする（本番DB上で直接実行しないこと）。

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

---

## 1.5 よくある不備（アンチパターン）

1. **「とりあえず全部保存」の放置**: 将来分析に使うかもしれないという理由で、不要な個人情報やアクセスログを無期限に蓄積している。
2. **JSON列への丸投げ**: APIリクエストや外部Webhookのペイロード（本文全体）をそのまま `jsonb` 列に保存し、認証ヘッダ（`Authorization: Bearer ...`）や個人情報が無自覚に蓄積している。
3. **論理削除のみの運用**: 退会ユーザーのデータが何年分も生きたまま残っており、漏洩発生時に「退会済みを含む数十万件」と被害が膨らむ。
4. **開発環境での本番データ利用**: デバッグのしやすさを優先して本番DBのコピーを開発者全員が見られる環境に置いている。
5. **不完全なマスキング**: メールアドレスだけダミー化したが、自由記述の `inquiry_body`（問い合わせ本文）や `memo` 列に実在の氏名・電話番号・口座番号がそのまま残っている。

---

## 1.6 確認方法と収集すべき証跡

| 確認項目 | 主な確認方法・証跡 |
| :--- | :--- |
| 機微情報の所在把握 | データ分類台帳（YAML等）、ER図、スキーマ定義（`schema.rb`、`structure.sql`、DDL）と分類一覧の突合 |
| 保存禁止列の有無 | 全テーブルの列名・コメント一覧（`information_schema.columns`）の検査結果、CIの静的チェック設定 |
| 保持期限と自動削除 | データ保持ポリシー文書、削除・スクラブバッチの実行履歴および処理件数ログ |
| 非本番環境の分離 | 開発・ステージング環境へのデータ投入スクリプト（匿名化コード）、本番スナップショットの共有設定、非本番DBの標本値確認 |
