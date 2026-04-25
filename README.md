# Sentinel Port Misuse Deep-Dive — Logic App

Microsoft Sentinel Playbook（ロジックアプリ）です。ポート不正利用インシデントに対して 10 本の KQL クエリを並列実行し、構造化された HTML レポートをインシデントコメントとして自動投稿します。

## 目的

Microsoft Sentinel の組み込み分析ルール **「Detect port misuse by anomaly based detection (ASIM Network Session schema)」** は、ポート別トラフィックの統計的異常を検知しますが、**生成されるアラート・インシデントの情報量が極めて限定的**です。

SOC アナリストはインシデントを受け取った後、手動で複数の KQL クエリを実行して以下を調査する必要があります:

- 異常の原因となったユーザー・デバイスは誰か
- トラフィックの増減トレンドはどうなっているか
- 関連するアラートや脅威インテリジェンスとの一致はあるか
- 通信先の地理的分布に不審な点はないか

**本 Logic App はこの調査プロセスを完全に自動化します。**

## 何が解決するか

| SOC の課題 | 本 Logic App による解決 |
|---|---|
| **アラートに Total / Baseline / Score しかなく、誰が原因かわからない** | Q2 (User ID) / Q3 (Device ID) で通信元を自動特定 |
| **一時的なスパイクか継続的な異常か判別できない** | Q4 (14-Day Trend) で過去2週間のトレンドを自動分析 |
| **関連アラート（Lateral Movement 等）との相関を手動で確認する必要がある** | Q5 (Related Alerts) で SecurityAlert テーブルと自動相関 |
| **C2 サーバーなど脅威インテリジェンスとの照合が漏れる** | Q6 (Threat Intelligence) で TI インジケーターと自動マッチ |
| **通信先の国・地域の確認に別ツールが必要** | Q7 (GeoIP) で国別分布を自動取得 |
| **業務時間外の異常通信の判定が煩雑** | Q8 (Time Pattern) で業務時間 vs 時間外の比率を自動算出 |
| **調査結果がアナリスト個人の手元に留まり、チームで共有されない** | 全結果を **インシデントコメントに HTML レポートとして自動投稿** — チーム全員が閲覧可能 |
| **調査に 15〜30 分かかる** | **10 クエリを並列実行し、数十秒で完了** |

## 概要

Automation Rule からトリガーされると、本 Logic App は以下を実行します:

1. インシデントのアラート Custom Details から **ポート番号** と **プロトコル** を抽出
2. Log Analytics に対して **10 本の KQL クエリを並列実行**（Managed Identity 経由）
3. カテゴリ別リスク評価を含む **構造化 HTML レポート** を生成
4. レポートを **インシデントコメント** として Microsoft Sentinel に投稿

### 10 本の分析クエリ

| # | クエリ | 分析内容 |
|---|---|---|
| 1 | Traffic Overview | 通信量、許可/拒否比率、方向分析 |
| 2 | User Identification | セッション数上位 10 ユーザーの特定 |
| 3 | Device Identification | 送信元デバイス上位 10 台の特定 |
| 4 | 14-Day Trend | 過去 14 日間の日次トラフィック推移と異常スパイク検出 |
| 5 | Related Alerts | SecurityAlert テーブルとのエンティティ相関 |
| 6 | Threat Intelligence | TI インジケーターとの IP マッチング |
| 7 | GeoIP | 通信先の国・地域別分布 |
| 8 | Time Pattern | 業務時間 vs 時間外の比率（JST） |
| 9 | Top Talkers | 送信元-宛先ペア上位 10 組 |
| 10 | Alert History | 過去 30 日間のポート関連アラート履歴 |

インシデントコメントには **Risk Summary テーブル**（HIGH / MEDIUM / LOW / NONE のカテゴリ別リスクレベル）が含まれ、即座にトリアージに活用できます。

## 前提条件

- Log Analytics ワークスペース上で **Microsoft Sentinel** が有効であること
- **ASIM Network Session パーサー** がインストール済みであること
  - Content Hub → **「Network Session Essentials」** を検索してインストール
  - `_Im_NetworkSession` 関数が利用可能であること
- **Azure CLI** がインストール・認証済みであること
- 対象リソースグループに対する **Contributor** または **Owner** ロール

### 対応データソース（1 つ以上必要）

| ソース | テーブル | 備考 |
|---|---|---|
| Microsoft Defender for Endpoint | `DeviceNetworkEvents` | 推奨データソース |
| Azure Firewall | `AzureDiagnostics` | ASIM パーサー経由 |
| Palo Alto / Fortinet 等 | 各種 | ASIM パーサー経由 |

## クイックスタート

```powershell
git clone https://github.com/thyme87l-star/sentinel-port-misuse-logicapp.git
cd sentinel-port-misuse-logicapp

.\deploy.ps1 `
    -SubscriptionId "your-subscription-id" `
    -ResourceGroup "your-sentinel-rg" `
    -WorkspaceName "your-sentinel-workspace"
```

### デプロイされるリソース

| リソース | 種類 | 用途 |
|---|---|---|
| `LA-PortMisuse-DeepDive` | Logic App (Consumption) | 10 クエリ深掘り分析 + HTML コメント投稿 |
| API Connection | `azuresentinel` | Sentinel コネクタ（Managed Identity） |
| RBAC | Log Analytics Reader | `api.loganalytics.io` 経由の KQL クエリ実行用 |
| RBAC | Sentinel Responder | インシデントコメント投稿用 |

### デプロイ後に必要な設定

本リポジトリは **Logic App（Playbook）のみ** をデプロイします。インシデントパイプラインとの接続は別途設定が必要です:

#### 方法 A: Automation Rule を新規作成

Sentinel ポータルで:
1. **Automation → 作成 → Automation rule** を選択
2. トリガー: **When incident is created**
3. 条件: 分析ルール名に対象ルール名を含む（例: "Port Misuse"）
4. アクション: **Run playbook** → `LA-PortMisuse-DeepDive`

#### 方法 B: 既存の Automation Rule に追加

1. **Automation → 既存ルールを選択 → 編集**
2. アクションを追加: **Run playbook** → `LA-PortMisuse-DeepDive`

### Alert Custom Details の要件

本 Logic App は、トリガーとなる分析ルールに以下の **Custom Details** が含まれていることを前提としています:

| キー | 説明 | 例 |
|---|---|---|
| `DstPortNumber` | 対象ポート番号 | `445`, `3389` |
| `NetworkProtocols` | プロトコル | `TCP`, `UDP` |

Custom Details が存在しない場合、Logic App はデフォルト値（Port 0 / TCP）を使用します。

## 手動デプロイ

スクリプトを使わずに手動でデプロイする場合:

### 1. Logic App のデプロイ

```powershell
az deployment group create `
    -g "YourRG" `
    --template-file templates/logic-app.json `
    --parameters workspaceId="your-workspace-customer-id" `
                 workspaceResourceId="/subscriptions/.../workspaces/YourWS"
```

### 2. RBAC の割り当て

```powershell
$principalId = (az logic workflow show -g "YourRG" -n "LA-PortMisuse-DeepDive" `
    --query identity.principalId -o tsv)

$wsId = "/subscriptions/.../workspaces/YourWS"

# Log Analytics Reader
az role assignment create --assignee-object-id $principalId `
    --assignee-principal-type ServicePrincipal `
    --role "Log Analytics Reader" --scope $wsId

# Sentinel Responder
az role assignment create --assignee-object-id $principalId `
    --assignee-principal-type ServicePrincipal `
    --role "Microsoft Sentinel Responder" --scope $wsId
```

### 3. API Connection の承認

Azure Portal で:
1. リソースグループを開く → `azuresentinel-LA-PortMisuse-DeepDive` を選択
2. **Edit API connection** → **Authorize** → **Save** をクリック

または Managed Identity を使用（`deploy.ps1` で自動設定済み）。

## アーキテクチャ

```
┌──────────────────────────────┐
│ 分析ルール                    │
│ (Custom Details に             │
│  DstPortNumber + Protocol)    │
└──────────────┬───────────────┘
               │ インシデント作成
               v
┌──────────────────────────────┐
│ Automation Rule              │
│ (利用者が設定)                │
│                              │
│ トリガー: インシデント作成     │
│ アクション: Playbook 実行     │
└──────────────┬───────────────┘
               │
               v
┌──────────────────────────────────────────────┐
│ LA-PortMisuse-DeepDive (本 Logic App)        │
│                                              │
│ 1. TargetPort + Protocol を抽出              │
│ 2. 10 本の KQL クエリを並列実行               │
│    → api.loganalytics.io (Managed Identity)  │
│ 3. Risk Summary 付き HTML レポートを生成      │
│ 4. Sentinel インシデントにコメント投稿         │
└──────────────────────────────────────────────┘
```

## カスタマイズ

### 業務時間タイムゾーン

Time Pattern クエリ（Q8）は **JST（UTC+9）**、業務時間 **09:00-18:00** をデフォルトとしています。変更する場合:

1. Azure Portal で Logic App を開く → **Logic app designer**
2. `Query_8_Time_Pattern` を選択
3. `hourofday(TimeGenerated+9h)` のオフセットを変更

### ルックバック期間

デフォルトのルックバック期間は **24 時間** です。変更する場合:

1. Logic App designer を開く
2. `Initialize_LookbackHours` の値を変更

### Logic App 名のカスタマイズ

```powershell
.\deploy.ps1 -SubscriptionId "xxx" -ResourceGroup "RG" -WorkspaceName "WS" `
    -LogicAppName "My-Custom-Playbook-Name"
```

## トラブルシューティング

| 症状 | 原因 | 対処法 |
|---|---|---|
| インシデントにコメントが投稿されない | Logic App がトリガーされていない | 分析ルールと本 Playbook を紐づける Automation Rule を作成・確認する |
| Logic App が 403 エラーで失敗する | RBAC が不足 | Managed Identity にワークスペーススコープで **Log Analytics Reader** + **Sentinel Responder** が付与されているか確認 |
| Logic App で認証エラーが発生する | API Connection が未承認 | `azuresentinel-*` API Connection を開く → Edit → Authorize → Save |
| KQL が空の結果を返す | ASIM パーサーが未構成 | Content Hub から「Network Session Essentials」をインストール |
| Custom Details がパースされない | 分析ルールのフィールド不足 | 分析ルールの Custom Details に `DstPortNumber` と `NetworkProtocols` が含まれているか確認 |

## 関連リソース

- **Anomaly Detection Workbook**: Sentinel Workbook による可視化ダッシュボード（6 パネル対話型ドリルダウン）。本 Logic App と組み合わせて使用することで、リアルタイム通知（Logic App）と対話的分析（Workbook）の両方をカバーできます。
- **Detect port misuse by anomaly based detection (ASIM)**: Microsoft 提供の組み込み分析ルール。Content Hub「Network Session Essentials」に含まれます。

## ライセンス

MIT
