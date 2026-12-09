# 12. ファイルストレージ（オブジェクトストレージ・共有ファイルシステム）の保護と固有の評価観点

[← 前へ: 11. 検索エンジン（Elasticsearch / OpenSearch 等）の保護と固有の評価観点](11_search_engine_security.md) | [目次](README.md) | [次へ: 13. Webサーバーへのログイン認証管理 →](13_web_server_authentication.md)

Amazon S3・Google Cloud Storage（GCS）・Azure Blob Storage などの**オブジェクトストレージ**や、Amazon EFS・NFS・Azure Files・SMB などの**共有ファイルシステム**も、**1章〜7章の「7つの防御層」の基本原則はデータベース（DB）と共通**である。

一方で、ファイルストレージは**非構造化データ（画像・PDF・Office文書・CSV・動画・バックアップ等）**を扱い、**HTTP（ブラウザ直接配信・署名付きURL）やOSレベルのファイルプロトコル（NFS/SMB）**でやり取りされる。そのため、DBにはない固有の脅威（バケット公開ミス、署名付きURLの漏洩、マルウェア混入、Stored XSS、パストラバーサル、EXIFメタデータ漏洩、外部バケットへのデータ持ち出し、POSIX/SMB権限昇格）に対する専用の評価観点が必要になる。

---

## 12.1 DBとの共通点とファイルストレージ固有のリスク構造

```mermaid
flowchart TB
    USER["ユーザー / ブラウザ"] -->|"アップロード<br/>(マルウェア / パストラバーサル / EXIF)"| APP["アプリ / API"]
    APP -->|"一時隔離・検査<br/>(AV / CDR / マジックバイト検証)"| QUAR["隔離バケット<br/>(Quarantine)"]
    QUAR -->|"無害化・検査通過後"| PROD["本番オブジェクトストレージ<br/>(S3 / GCS / Blob)"]
    PROD -->|"署名付きURL / 分離ドメイン配信<br/>(XSS防止・短TTL・TLS強制)"| USER
    WORKLOAD["アプリ基盤 / コンテナ"] -->|"VPC Endpoint / PrivateLink<br/>(ResourceOrgID で外部バケット持ち出し禁止)"| PROD
    WORKLOAD -->|"NFS(TLS+IAM) / SMB 3.1.1<br/>(Access Points / root_squash)"| FS["共有ファイルシステム<br/>(EFS / Azure Files / NFS)"]
    PROD -->|"Data Access ログ / DSPM"| SEC["監査ログ / Macie・Purview・SCC"]
```

### RDB・オブジェクトストレージ・共有ファイルシステムの比較

| 観点 | RDB | オブジェクトストレージ（S3 / GCS / Blob） | 共有ファイルシステム（EFS / NFS / SMB） |
| :--- | :--- | :--- | :--- |
| **データ形式** | 構造化（テーブル・列） | **非構造化**（任意バイナリ・文書・画像・ダンプ） | **非構造化**（階層ディレクトリ・ファイル・シンボリックリンク） |
| **主な露出事故** | パブリックIP＋広範なSG | **バケット公開設定・レガシーACL・署名付きURL漏洩** | 認証なしマウント・広範なエクスポート設定 |
| **スキーマと機微検出** | 列名・型で所在を把握しやすい | スキーマがないため機微ファイルの混入に気づきにくい（**DSPM**が必要） | 同左（ディレクトリ配下に一時ファイルやダンプが放置されやすい） |
| **アプリ境界の固有攻撃** | SQLインジェクション | **マルウェア、Stored XSS（SVG/HTML）、パストラバーサル、ZIPボム、EXIF漏洩** | **パストラバーサル、シンボリックリンク攻撃、クライアント側 `root` 権限昇格** |
| **データ持ち出し対策** | エクスポート権限・クエリ監査 | **VPC Endpoint＋`aws:ResourceOrgID` / VPC Service Controls** で外部バケットへのコピーを遮断 | ネットワーク分離＋マウント単位の認可（Access Points / 共有ACL） |
| **監査ログの落とし穴** | エンジン監査ログの有効化が必要 | 既定では管理操作のみ記録が多く、**データプレーン（`GetObject` 等）の監査が別途必要** | OS・マウントクライアント側のファイル操作ログがクラウド側に自動で残らないことが多い |

---

## 12.2 パブリック公開防止・アクセス制御・データ持ち出し対策

### 評価観点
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

### 具体例1：AWS S3 バケットポリシー（平文拒否・自社組織外アクセス拒否）と VPC Endpoint ポリシー（外部バケットへの持ち出し拒否）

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

---

## 12.3 署名付きURL（Presigned URL / Signed URL / SAS Token）の安全な運用

オブジェクトストレージでは、認証済みユーザーへファイルを直接ダウンロード／アップロードさせるために、AWS S3 の **Presigned URL**、GCS の **Signed URL**、Azure の **SAS（Shared Access Signature）トークン** が広く使われる。これらは**「有効期限内はIAM認可をバイパスする持参人払い（Bearer）トークン」**であり、URLが1行でも漏洩すれば誰でもファイルを取得・上書きできる。

### 評価観点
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

---

## 12.4 アップロード・配信時のアプリ境界防御（ファイル固有の攻撃対策）

DBにおける SQLインジェクション対策に相当するのが、ファイルストレージにおける**「悪意あるファイルのアップロード・配信・展開」への防御**である。

### 評価観点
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

---

## 12.5 暗号化・不変性（ランサムウェア対策）・ライフサイクル・DSPM

### 評価観点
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

---

## 12.6 共有ファイルシステム（Amazon EFS / NFS / Azure Files / SMB）固有の観点

コンテナやレガシーアプリでよく使われる共有ファイルシステム（NFS / SMB）は、オブジェクトストレージよりも**「OS権限・ネットワークプロトコル・共有マウント」**に起因するリスクが大きい。

### 評価観点
- **プロトコルレベルの通信暗号化**:
  - **Amazon EFS（NFS）**: マウント時に EFS マウントヘルパーの TLS オプション（`-o tls`）を使用し、さらに EFS ファイルシステムポリシーで `aws:SecureTransport: false` を拒否しているか。
  - **Azure Files（SMB）**: ストレージアカウントで「安全な転送が必須」を有効化し、**SMB 3.0 / 3.1.1 の暗号化（AES-256-GCM 等）**を強制して、非暗号化クライアント（SMB 2.1 等）を拒否しているか。
- **IP依存からの脱却（IDベース認証）**:
  - 従来の NFS はIPアドレス信頼のみになりやすい。EFS では **IAM 認可（`-o iam,tls`）** を併用し、Azure Files ではストレージアカウントキーの常用をやめ **Microsoft Entra Kerberos / AD DS 認証＋Azure RBAC＋NTFS ACL** で認証・認可しているか。
- **特権昇格とディレクトリ逸脱の防止**:
  - **NFS の `root_squash`**: クライアント側で `root`（UID 0）権限を奪われた際、NFS サーバー上のファイルに対しても `root` 権限が通用しないよう、`root_squash`（または EFS ポリシーでの `ClientRootAccess` 拒否）を有効にしているか。
  - **マルチテナント・アプリ別分離（EFS Access Points）**: 複数のコンテナ／アプリが同一の EFS を共有する場合、**EFS Access Points** を作成してアプリごとに強制的なルートディレクトリ（例: `/app-a`）と POSIX UID/GID を固定し、上位ディレクトリや他アプリ領域への参照を構造的に遮断しているか。
  - **シンボリックリンク攻撃（Symlink Traversal）対策**: 共有ディレクトリ内に悪意あるシンボリックリンク（例: `/etc/shadow` や別テナント領域を指すリンク）を配置されても、アプリやバックアップバッチがリンク先を辿らないよう、`O_NOFOLLOW` や実パス解決後のベースディレクトリ検証を行っているか。

### 具体例2：Amazon EFS ファイルシステムポリシー（TLS強制・rootアクセス拒否・Access Point経由の強制）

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

---

## 12.7 製品別の固有観点（Cloudflare R2 / MinIO 等の S3 互換ストレージ）

S3 互換 API を持つ製品は「S3 と同じ書き方で使える」反面、**S3 と同じ防御機能があるとは限らない**。AWS のバケットポリシー例をそのまま持ち込んでも、条件キーが解釈されない・機能自体がない、ということが起こる。

| 製品 | 固有の落とし穴 | 確認すること |
| :--- | :--- | :--- |
| **Cloudflare R2** | バケットごとに **`r2.dev` の開発用公開URL** を有効化できる。これは開発用で、アクセス制御・WAF・Bot 対策が効かない。カスタムドメインに Cloudflare Access／WAF をかけても、**`r2.dev` を有効のままにすると、そちらから素通しで読める** | 本番バケットで `r2.dev` 公開が無効か。公開が必要な場合はカスタムドメイン経由に限定し、Access／WAF を適用しているか。API トークンをバケット単位・読み取り専用等に絞っているか。重要データにバケットロック（保持期間ルール）を設定しているか |
| **MinIO（セルフホスト）** | 初期のルート認証情報（`minioadmin` / `minioadmin`）のまま公開される事故が多い。管理コンソール（既定 9001 番）も同じ認証情報で入れる。2023年には、クラスター構成で**環境変数（ルートパスワードを含む）を未認証で取得できる脆弱性（CVE-2023-28432）**が悪用された。さらに、**コミュニティ版は 2025年12月にメンテナンスモードへ移行し、ビルド済みバイナリの配布も停止**しており、今後のセキュリティ修正の提供元を確認する必要がある | ルート認証情報を変更し、日常操作はポリシーを絞ったユーザー／サービスアカウントで行っているか。コンソール・API を閉域に置き TLS を有効化しているか。使用中のエディション・バージョンとパッチ提供元（商用版への移行、フォーク、他製品への置き換え計画）を把握しているか。サーバー側暗号化（KES 連携）とオブジェクトロック（**バケット作成時にしか有効化できない**）を設定しているか |
| **その他の S3 互換（Wasabi / Backblaze B2 / Ceph RGW 等）** | バケットポリシーの条件キー（`aws:PrincipalOrgID`、`aws:SourceVpce` 等）、Object Lock、データイベントログの対応範囲が製品ごとに異なる | 「S3 互換」の範囲を製品ドキュメントで確認し、効かない統制は別手段（ネットワーク制限・キーの分割・外部ログ）で補っているか |

---

## 12.8 監査ログ（データプレーンログ）と異常検知

クラウドのオブジェクトストレージでは、**デフォルトで記録されるのはコントロールプレーン（バケット作成やポリシー変更）のみ**であることが多い。機微ファイルへの「誰が・いつ・どのファイルをダウンロードしたか」を追跡するには、データプレーンログの明示的な有効化が不可欠である。

### 評価観点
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

---

## 12.9 ファイルストレージ固有の評価チェックリスト

DB向けの統合チェックリスト（[8章](08_assessment_checklist_and_evidence.md)）に加え、ファイルストレージを評価する際は以下を追加確認する。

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

[← 前へ: 11. 検索エンジン（Elasticsearch / OpenSearch 等）の保護と固有の評価観点](11_search_engine_security.md) | [目次](README.md) | [次へ: 13. Webサーバーへのログイン認証管理 →](13_web_server_authentication.md)
