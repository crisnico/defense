<#
.SYNOPSIS
  Spectrum InfoSec — Read-Only Microsoft Azure Exposure Collector (Apache 2.0)
.DESCRIPTION
  Collects read-only App Service, Key Vault, RBAC, and NSG metadata from the
  active Azure subscription into a local JSON file. Zero outbound telemetry.
#>
param(
    [string]$OutFile = "azure_snapshot.json"
)

$ErrorActionPreference = "Stop"
$ctx = Get-AzContext
if (-not $ctx) { throw "Please run Connect-AzAccount first." }
Write-Host "[Spectrum Azure Collector] Reading subscription: $($ctx.Subscription.Name) (read-only)..."

$webApps = Get-AzWebApp | ForEach-Object {
    [PSCustomObject]@{
        name = $_.Name
        resourceGroup = $_.ResourceGroup
        publicNetworkAccess = if ($_.PublicNetworkAccess) { $_.PublicNetworkAccess } else { "Enabled" }
        httpsOnly = [bool]$_.HttpsOnly
        managedIdentityPrincipalId = $_.Identity.PrincipalId
    }
}

$keyVaults = Get-AzKeyVault | ForEach-Object {
    $kv = Get-AzKeyVault -VaultName $_.VaultName -ResourceGroupName $_.ResourceGroupName
    [PSCustomObject]@{
        name = $kv.VaultName
        location = $kv.Location
        publicNetworkAccess = if ($kv.PublicNetworkAccess) { $kv.PublicNetworkAccess } else { "Enabled" }
        defaultAction = if ($kv.NetworkAcls) { $kv.NetworkAcls.DefaultAction } else { "Allow" }
    }
}

$privRoles = @("Owner","Contributor","User Access Administrator","Key Vault Administrator","Key Vault Secrets Officer","Key Vault Secrets User")
$roles = Get-AzRoleAssignment | Where-Object { $privRoles -contains $_.RoleDefinitionName } | ForEach-Object {
    [PSCustomObject]@{
        principalId = $_.ObjectId
        principalName = if ($_.DisplayName) { $_.DisplayName } else { $_.ObjectId }
        roleDefinitionName = $_.RoleDefinitionName
        scope = $_.Scope
    }
}

$openNsg = @()
Get-AzNetworkSecurityGroup | ForEach-Object {
    $nsgName = $_.Name
    $_.SecurityRules | Where-Object {
        $_.Direction -eq "Inbound" -and $_.Access -eq "Allow" -and
        ($_.SourceAddressPrefix -in @("*","Internet","0.0.0.0/0"))
    } | ForEach-Object {
        $openNsg += [PSCustomObject]@{
            nsgName = $nsgName
            target = $nsgName
            destinationPortRange = ($_.DestinationPortRange -join ",")
        }
    }
}

$snapshot = [PSCustomObject]@{
    subscriptionName = $ctx.Subscription.Name
    collectedAt = (Get-Date).ToUniversalTime().ToString("o")
    web_apps = @($webApps)
    key_vaults = @($keyVaults)
    role_assignments = @($roles)
    open_nsg_rules = @($openNsg)
    partner_tenants = @()
}

$snapshot | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "[Spectrum Azure Collector] Snapshot saved locally to $OutFile"
