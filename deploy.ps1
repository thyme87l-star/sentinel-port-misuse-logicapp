<#
.SYNOPSIS
    Deploy LA-PortMisuse-DeepDive Logic App to a Microsoft Sentinel workspace.

.DESCRIPTION
    Deploys the Logic App (Playbook) that automatically performs 10 parallel KQL deep-dive
    queries on port misuse incidents and posts a structured HTML analysis comment.

    This script deploys ONLY the Logic App and required RBAC. It does NOT deploy
    analytics rules, automation rules, watchlists, or workbooks.

    After deployment, connect the Logic App to your existing automation rule or create
    a new automation rule in Sentinel to trigger the playbook on relevant incidents.

.PARAMETER SubscriptionId
    Target Azure subscription ID.

.PARAMETER ResourceGroup
    Resource group containing the Sentinel workspace.

.PARAMETER WorkspaceName
    Name of the Log Analytics workspace (Sentinel-enabled).

.PARAMETER Location
    Azure region (default: resource group location).

.PARAMETER LogicAppName
    Name for the Logic App (default: LA-PortMisuse-DeepDive).

.EXAMPLE
    # Basic deployment
    .\deploy.ps1 -SubscriptionId "xxxx" -ResourceGroup "MyRG" -WorkspaceName "MySentinelWS"

.EXAMPLE
    # Custom Logic App name
    .\deploy.ps1 -SubscriptionId "xxxx" -ResourceGroup "MyRG" -WorkspaceName "MySentinelWS" -LogicAppName "MyCustomName"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$WorkspaceName,
    [string]$Location,
    [string]$LogicAppName = "LA-PortMisuse-DeepDive"
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ── Helper ──
function Write-Step($msg) { Write-Host "`n===== $msg =====" -ForegroundColor Cyan }
function Write-OK($msg) { Write-Host "  [OK] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow }

# ── Validate prerequisites ──
Write-Step "Step 1/5: Validating prerequisites"
$azVer = az version 2>$null | ConvertFrom-Json
if (-not $azVer) { throw "Azure CLI not found. Install from https://aka.ms/installazurecli" }
Write-OK "Azure CLI $($azVer.'azure-cli')"

$acct = az account show --subscription $SubscriptionId -o json 2>$null | ConvertFrom-Json
if (-not $acct) { throw "Not logged in or subscription not found. Run: az login" }
Write-OK "Subscription: $($acct.name) ($SubscriptionId)"

az account set --subscription $SubscriptionId

# ── Check ASIM parser ──
Write-Step "Step 2/5: Checking ASIM Network Session parser"
$asimCheck = az monitor log-analytics query --workspace-name $WorkspaceName -g $ResourceGroup `
    --analytics-query "_Im_NetworkSession | take 1" -o json 2>&1
if ($LASTEXITCODE -ne 0 -or $asimCheck -match 'not a defined function') {
    Write-Warn "ASIM parser '_Im_NetworkSession' not found!"
    Write-Host "  This Logic App requires ASIM Network Session parsers."
    Write-Host "  Install from Content Hub: search 'Network Session Essentials'"
    Write-Host ""
    $continue = Read-Host "  Continue deployment anyway? (y/N)"
    if ($continue -ne 'y') { Write-Host "Aborted."; exit 1 }
} else {
    Write-OK "ASIM parser '_Im_NetworkSession' is available"
}

# ── Get workspace info ──
$ws = az monitor log-analytics workspace show -g $ResourceGroup -n $WorkspaceName -o json | ConvertFrom-Json
if (-not $ws) { throw "Workspace '$WorkspaceName' not found in RG '$ResourceGroup'" }
$workspaceId = $ws.customerId
$workspaceResourceId = $ws.id
if (-not $Location) { $Location = $ws.location }
Write-OK "Workspace ID: $workspaceId"
Write-OK "Location: $Location"

# ── Step 3: Deploy Logic App ──
Write-Step "Step 3/5: Deploying Logic App"
$laResult = az deployment group create `
    -g $ResourceGroup `
    --template-file "$scriptDir\templates\logic-app.json" `
    --parameters logicAppName=$LogicAppName `
                 workspaceId=$workspaceId `
                 workspaceResourceId=$workspaceResourceId `
                 location=$Location `
    -o json | ConvertFrom-Json

if ($laResult.properties.provisioningState -ne "Succeeded") {
    throw "Logic App deployment failed: $($laResult.properties.provisioningState)"
}
$principalId = $laResult.properties.outputs.logicAppPrincipalId.value
Write-OK "Logic App '$LogicAppName' deployed"
Write-OK "Managed Identity Principal ID: $principalId"

# ── Step 4: RBAC assignments ──
Write-Step "Step 4/5: Configuring RBAC for Managed Identity"

# Log Analytics Reader (for KQL queries via api.loganalytics.io)
$existingLA = az role assignment list --assignee $principalId --scope $workspaceResourceId --role "Log Analytics Reader" -o json | ConvertFrom-Json
if ($existingLA.Count -eq 0) {
    az role assignment create --assignee-object-id $principalId --assignee-principal-type ServicePrincipal `
        --role "Log Analytics Reader" --scope $workspaceResourceId -o none
    Write-OK "Log Analytics Reader assigned"
} else {
    Write-OK "Log Analytics Reader already assigned"
}

# Microsoft Sentinel Responder (for adding incident comments)
$existingSR = az role assignment list --assignee $principalId --scope $workspaceResourceId --role "Microsoft Sentinel Responder" -o json | ConvertFrom-Json
if ($existingSR.Count -eq 0) {
    az role assignment create --assignee-object-id $principalId --assignee-principal-type ServicePrincipal `
        --role "Microsoft Sentinel Responder" --scope $workspaceResourceId -o none
    Write-OK "Sentinel Responder assigned"
} else {
    Write-OK "Sentinel Responder already assigned"
}

# ── Step 5: Authorize API Connection ──
Write-Step "Step 5/5: Authorizing Sentinel API connection"
$connName = "azuresentinel-$LogicAppName"
$connResourceId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Web/connections/$connName"
try {
    $connBody = @{
        properties = @{
            parameterValueType = "Alternative"
        }
    } | ConvertTo-Json -Depth 5
    $connPath = "$env:TEMP\conn-auth-la.json"
    $connBody | Out-File -Encoding utf8 $connPath
    az rest --method PUT --url "https://management.azure.com${connResourceId}?api-version=2016-06-01" --body "@$connPath" -o none 2>$null
    Write-OK "API Connection '$connName' configured for Managed Identity"
} catch {
    Write-Warn "API Connection auto-auth failed. Manual authorization may be needed:"
    Write-Host "  1. Azure Portal -> Resource Group '$ResourceGroup'"
    Write-Host "  2. Open API Connection '$connName' -> Edit -> Authorize -> Save"
}

# ── Verify deployment ──
Write-Step "Verifying deployment"

# Check Logic App state
$laState = az logic workflow show -g $ResourceGroup -n $LogicAppName --query state -o tsv 2>$null
if ($laState -eq "Enabled") { Write-OK "Logic App: Enabled" } else { Write-Warn "Logic App state: $laState" }

# Check RBAC
$rbacCount = (az role assignment list --assignee $principalId --scope $workspaceResourceId -o json | ConvertFrom-Json).Count
Write-OK "RBAC assignments on workspace: $rbacCount"

# ── Summary ──
Write-Step "Deployment Complete"
Write-Host ""
Write-Host "  Logic App:       $LogicAppName" -ForegroundColor White
Write-Host "  Resource Group:  $ResourceGroup" -ForegroundColor White
Write-Host "  Workspace:       $WorkspaceName ($workspaceId)" -ForegroundColor White
Write-Host "  Principal ID:    $principalId" -ForegroundColor White
Write-Host ""
Write-Host "  RBAC Roles Assigned:" -ForegroundColor Yellow
Write-Host "    - Log Analytics Reader (KQL queries)"
Write-Host "    - Microsoft Sentinel Responder (incident comments)"
Write-Host ""
Write-Host "  Next Steps:" -ForegroundColor Yellow
Write-Host "    1. Create or update an Automation Rule in Sentinel:"
Write-Host "       Sentinel -> Automation -> Create -> Automation rule"
Write-Host "       - Trigger: 'When incident is created'"
Write-Host "       - Condition: Match your target analytics rule"
Write-Host "       - Action: Run playbook -> '$LogicAppName'"
Write-Host ""
Write-Host "    2. Alternatively, attach to existing automation:"
Write-Host "       Sentinel -> Automation -> Edit existing rule -> Add action"
Write-Host ""
Write-Host "    3. Verify ASIM parsers are configured:"
Write-Host "       Run: _Im_NetworkSession | take 10"
Write-Host ""
Write-Host "  Troubleshooting:" -ForegroundColor Yellow
Write-Host "    - No comment posted:  Check Logic App run history in Azure Portal"
Write-Host "    - Auth errors:        Verify Managed Identity RBAC on workspace"
Write-Host "    - KQL returns empty:  Ensure ASIM data sources are connected"
Write-Host ""
Write-OK "Done!"
