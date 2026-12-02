#!/usr/bin/env bash
# Spectrum InfoSec — Read-Only Microsoft Azure Exposure Collector (Apache 2.0)
# Requires: Azure CLI (`az login`) + Subscription `Reader` role. Zero mutations.
set -euo pipefail

OUT_FILE="${1:-azure_snapshot.json}"
SUB_NAME=$(az account show --query name -o tsv)

echo "[Spectrum Azure Collector] Reading subscription: $SUB_NAME (read-only)..."

WEB_APPS=$(az webapp list --query "[].{name:name, resourceGroup:resourceGroup, publicNetworkAccess:publicNetworkAccess, httpsOnly:httpsOnly, managedIdentityPrincipalId:identity.principalId}" -o json)
KEY_VAULTS=$(az keyvault list --query "[].{name:name, location:location, publicNetworkAccess:properties.publicNetworkAccess, defaultAction:properties.networkAcls.defaultAction}" -o json)
ROLE_ASSIGNMENTS=$(az role assignment list --all --query "[?roleDefinitionName=='Owner' || roleDefinitionName=='Contributor' || roleDefinitionName=='User Access Administrator' || roleDefinitionName=='Key Vault Administrator' || roleDefinitionName=='Key Vault Secrets Officer' || roleDefinitionName=='Key Vault Secrets User'].{principalId:principalId, principalName:principalName, roleDefinitionName:roleDefinitionName, scope:scope}" -o json)
NSG_RULES=$(az network nsg list --query "[].{nsgName:name, rules:securityRules[?direction=='Inbound' && access=='Allow' && (sourceAddressPrefix=='*' || sourceAddressPrefix=='Internet' || sourceAddressPrefix=='0.0.0.0/0')].{destinationPortRange:destinationPortRange}}" -o json)

python3 - "$SUB_NAME" "$WEB_APPS" "$KEY_VAULTS" "$ROLE_ASSIGNMENTS" "$NSG_RULES" "$OUT_FILE" << 'EOF'
import json, sys
from datetime import datetime, timezone

sub_name, apps_s, kvs_s, roles_s, nsgs_s, out_file = sys.argv[1:]
open_nsg = []
for n in json.loads(nsgs_s):
    for r in n.get("rules", []):
        open_nsg.append({
            "nsgName": n["nsgName"],
            "target": n["nsgName"],
            "destinationPortRange": r.get("destinationPortRange", "*")
        })

snapshot = {
    "subscriptionName": sub_name,
    "collectedAt": datetime.now(timezone.utc).isoformat(),
    "web_apps": json.loads(apps_s),
    "key_vaults": json.loads(kvs_s),
    "role_assignments": json.loads(roles_s),
    "open_nsg_rules": open_nsg,
    "partner_tenants": []
}
with open(out_file, "w", encoding="utf-8") as f:
    json.dump(snapshot, f, indent=2)
print(f"[Spectrum Azure Collector] Snapshot saved locally to {out_file}")
EOF
