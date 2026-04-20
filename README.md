# Sentinel Port Misuse Deep-Dive — Logic App

Microsoft Sentinel Playbook that automatically enriches port misuse incidents with 10 parallel KQL deep-dive analyses, posting a structured HTML comment directly on the incident.

## Overview

When triggered by an automation rule, this Logic App:

1. Extracts **port number** and **protocol** from the incident's alert Custom Details
2. Executes **10 parallel KQL queries** against Log Analytics (via Managed Identity)
3. Generates a **structured HTML report** with per-category risk assessment
4. Posts the report as an **incident comment** in Microsoft Sentinel

### 10 Analysis Queries

| # | Query | Purpose |
|---|---|---|
| 1 | Traffic Overview | Volume, allow/deny ratio, direction analysis |
| 2 | User Identification | Top 10 users by session count |
| 3 | Device Identification | Top 10 source devices |
| 4 | 14-Day Trend | Daily traffic with anomaly spike detection |
| 5 | Related Alerts | Entity correlation with SecurityAlert |
| 6 | Threat Intelligence | IP matching against TI indicators |
| 7 | GeoIP | Destination country/region distribution |
| 8 | Time Pattern | Business hours vs off-hours ratio (JST) |
| 9 | Top Talkers | Top 10 source-destination pairs |
| 10 | Alert History | 30-day port-related alert history |

The incident comment includes a **Risk Summary** table with per-category risk levels (HIGH / MEDIUM / LOW / NONE) for instant triage.

## Prerequisites

- **Microsoft Sentinel** enabled on a Log Analytics workspace
- **ASIM Network Session parsers** installed
  - Install via Content Hub → search **"Network Session Essentials"**
  - Must have `_Im_NetworkSession` function available
- **Azure CLI** installed and authenticated
- **Contributor** or **Owner** role on the target resource group

### Supported Data Sources (at least one required)

| Source | Table | Notes |
|---|---|---|
| Microsoft Defender for Endpoint | `DeviceNetworkEvents` | Primary recommended source |
| Azure Firewall | `AzureDiagnostics` | Via ASIM parser |
| Palo Alto / Fortinet / etc. | Various | Via ASIM parser |

## Quick Start

```powershell
git clone https://github.com/thyme87l-star/sentinel-port-misuse-logicapp.git
cd sentinel-port-misuse-logicapp

.\deploy.ps1 `
    -SubscriptionId "your-subscription-id" `
    -ResourceGroup "your-sentinel-rg" `
    -WorkspaceName "your-sentinel-workspace"
```

### What Gets Deployed

| Resource | Type | Purpose |
|---|---|---|
| `LA-PortMisuse-DeepDive` | Logic App (Consumption) | 10-query deep-dive + HTML comment |
| API Connection | `azuresentinel` | Sentinel connector (Managed Identity) |
| RBAC | Log Analytics Reader | For KQL queries via `api.loganalytics.io` |
| RBAC | Sentinel Responder | For posting incident comments |

### What You Need to Configure After Deployment

This repository deploys **only the Logic App (Playbook)**. You need to connect it to your incident pipeline:

#### Option A: Create a New Automation Rule

In Sentinel portal:
1. Go to **Automation → Create → Automation rule**
2. Trigger: **When incident is created**
3. Condition: Analytic rule name contains your target rule (e.g., "Port Misuse")
4. Action: **Run playbook** → `LA-PortMisuse-DeepDive`

#### Option B: Add to Existing Automation Rule

1. Go to **Automation → select existing rule → Edit**
2. Add action: **Run playbook** → `LA-PortMisuse-DeepDive`

### Alert Custom Details Requirement

The Logic App expects the triggering analytics rule to include these **Custom Details**:

| Key | Description | Example |
|---|---|---|
| `DstPortNumber` | Target port number | `445`, `3389` |
| `NetworkProtocols` | Protocol | `TCP`, `UDP` |

If these Custom Details are not present, the Logic App will use defaults (Port 0 / TCP).

## Manual Deployment

If you prefer step-by-step deployment without the script:

### 1. Deploy Logic App

```powershell
az deployment group create `
    -g "YourRG" `
    --template-file templates/logic-app.json `
    --parameters workspaceId="your-workspace-customer-id" `
                 workspaceResourceId="/subscriptions/.../workspaces/YourWS"
```

### 2. Assign RBAC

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

### 3. Authorize API Connection

In Azure Portal:
1. Open Resource Group → find `azuresentinel-LA-PortMisuse-DeepDive`
2. Click **Edit API connection** → **Authorize** → **Save**

Or use Managed Identity (auto-configured by `deploy.ps1`).

## Architecture

```
┌──────────────────────────────┐
│ Your Analytics Rule          │
│ (any rule with Custom Details│
│  DstPortNumber + Protocol)   │
└──────────────┬───────────────┘
               │ Incident Created
               v
┌──────────────────────────────┐
│ Automation Rule              │
│ (customer-configured)        │
│                              │
│ Trigger: Incident Created    │
│ Action: Run Playbook         │
└──────────────┬───────────────┘
               │
               v
┌──────────────────────────────────────────────┐
│ LA-PortMisuse-DeepDive (this Logic App)      │
│                                              │
│ 1. Extract TargetPort + Protocol             │
│ 2. Run 10 parallel KQL queries               │
│    → api.loganalytics.io (Managed Identity)  │
│ 3. Build HTML report with Risk Summary       │
│ 4. Post comment to Sentinel incident         │
└──────────────────────────────────────────────┘
```

## Customization

### Business Hours Timezone

The Time Pattern query (Q8) uses **JST (UTC+9)** with business hours **09:00-18:00**. To change:

1. Open the Logic App in Azure Portal → **Logic app designer**
2. Find `Query_8_Time_Pattern`
3. Modify `hourofday(TimeGenerated+9h)` to your timezone offset

### Lookback Period

Default lookback is **24 hours**. To change:

1. Open the Logic App designer
2. Find `Initialize_LookbackHours` → change the value

### Custom Logic App Name

```powershell
.\deploy.ps1 -SubscriptionId "xxx" -ResourceGroup "RG" -WorkspaceName "WS" `
    -LogicAppName "My-Custom-Playbook-Name"
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| No comment on incident | Logic App not triggered | Create/check Automation Rule linking your analytics rule to this playbook |
| Logic App fails with 403 | RBAC missing | Verify Managed Identity has **Log Analytics Reader** + **Sentinel Responder** on workspace |
| Logic App auth error | API connection not authorized | Open `azuresentinel-*` API connection → Edit → Authorize → Save |
| KQL returns empty | ASIM parser not configured | Install "Network Session Essentials" from Content Hub |
| Custom Details not parsed | Analytics rule missing fields | Ensure your rule includes `DstPortNumber` and `NetworkProtocols` in Custom Details |

## Related

- **Full solution** (Analytics Rule + Automation + Watchlist + Workbook + Logic App): [sentinel-port-misuse-deepdive](https://github.com/thyme87l-star/sentinel-port-misuse-deepdive)

## License

MIT
