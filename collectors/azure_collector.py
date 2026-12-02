"""Read-only Microsoft Azure & Entra ID snapshot normalizer (Apache 2.0).

Converts raw JSON snapshots produced by azure/collect-azure.sh or
azure/Invoke-SpectrumAzureCollect.ps1 into the Spectrum Exposure Graph schema.
Zero outbound calls; 100% local execution.
"""
import json
from datetime import datetime, timezone
from typing import Dict, Any, List

HIGH_PRIV_ROLES = {
    "owner": "critical",
    "contributor": "high",
    "user access administrator": "critical",
    "key vault administrator": "critical",
    "key vault secrets officer": "critical",
    "key vault secrets user": "high",
    "storage blob data contributor": "high",
}


def normalize_azure_snapshot(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Convert an Azure subscription snapshot dict into Spectrum graph JSON."""
    if "schema_version" in raw and "nodes" in raw and "edges" in raw:
        return raw

    nodes_map: Dict[str, Dict[str, Any]] = {
        "azure-internet": {
            "id": "azure-internet",
            "label": "Azure Public Edge",
            "type": "external_entry",
            "crown_jewel": False,
        }
    }
    edges: List[Dict[str, Any]] = []
    edge_seq = 1

    def add_edge(src: str, dst: str, rel: str, risk: str) -> None:
        nonlocal edge_seq
        edges.append({
            "id": f"az-e{edge_seq}",
            "source": src,
            "target": dst,
            "relation": rel,
            "risk_level": risk,
        })
        edge_seq += 1

    # 1. Public Web Apps / APIs / Function Apps
    for app in raw.get("web_apps", []):
        aid = app.get("name") or app.get("id", f"app-{edge_seq}")
        public_enabled = str(app.get("publicNetworkAccess", "Enabled")).lower() != "disabled"
        nodes_map[aid] = {
            "id": aid,
            "label": app.get("name", aid),
            "type": "api",
            "crown_jewel": False,
            "metadata": {"resource_group": app.get("resourceGroup", ""), "https_only": app.get("httpsOnly", True)},
        }
        if public_enabled:
            risk = "critical" if not app.get("httpsOnly", True) or app.get("unauthenticated", False) else "high"
            add_edge("azure-internet", aid, "azure_public_app_ingress", risk)

        # Link Managed Identity if present
        mi_id = app.get("managedIdentityPrincipalId")
        if mi_id:
            if mi_id not in nodes_map:
                nodes_map[mi_id] = {
                    "id": mi_id,
                    "label": f"MI: {aid}",
                    "type": "identity",
                    "crown_jewel": False,
                }
            add_edge(aid, mi_id, "managed_identity_token_endpoint", "critical")

    # 2. Public IPs / Open NSG Rules
    for nsg in raw.get("open_nsg_rules", []):
        target_id = nsg.get("target", nsg.get("nsgName", f"vm-subnet-{edge_seq}"))
        if target_id not in nodes_map:
            nodes_map[target_id] = {
                "id": target_id,
                "label": target_id,
                "type": "host",
                "crown_jewel": False,
            }
        port = str(nsg.get("destinationPortRange", "*"))
        risk = "critical" if port in ("*", "22", "3389", "5985") else "high"
        add_edge("azure-internet", target_id, f"nsg_open_port_{port}", risk)

    # 3. Azure Key Vaults & Sensitive Data Stores (Crown Jewels)
    for kv in raw.get("key_vaults", []):
        kid = kv.get("name") or kv.get("id", f"kv-{edge_seq}")
        nodes_map[kid] = {
            "id": kid,
            "label": f"Key Vault: {kv.get('name', kid)}",
            "type": "data_store",
            "crown_jewel": True,
            "metadata": {"location": kv.get("location", "canadacentral")},
        }
        if str(kv.get("publicNetworkAccess", "Enabled")).lower() == "enabled" and kv.get("defaultAction", "Allow") == "Allow":
            add_edge("azure-internet", kid, "keyvault_public_firewall_allow", "high")

    # 4. External / Partner Tenants (Azure Lighthouse / B2B Trust)
    for partner in raw.get("partner_tenants", []):
        pid = partner.get("id", f"partner-{edge_seq}")
        nodes_map[pid] = {
            "id": pid,
            "label": partner.get("name", pid),
            "type": "partner_tenant",
            "crown_jewel": True,
        }

    # 5. Entra ID Service Principals & Azure RBAC Role Assignments
    for ra in raw.get("role_assignments", []):
        principal = ra.get("principalName") or ra.get("principalId", f"sp-{edge_seq}")
        role = str(ra.get("roleDefinitionName", "Reader")).lower()
        target = ra.get("targetResource", "")
        if role not in HIGH_PRIV_ROLES:
            continue

        if principal not in nodes_map:
            nodes_map[principal] = {
                "id": principal,
                "label": principal,
                "type": "identity",
                "crown_jewel": False,
            }

        # If target matches a specific resource or subscription-wide scope
        if target and target in nodes_map:
            add_edge(principal, target, f"rbac:{ra.get('roleDefinitionName')}", HIGH_PRIV_ROLES[role])
        else:
            # Subscription-wide high-privilege role reaches all crown jewels in subscription
            for nid, ndata in list(nodes_map.items()):
                if ndata.get("crown_jewel"):
                    add_edge(principal, nid, f"sub_rbac:{ra.get('roleDefinitionName')}", HIGH_PRIV_ROLES[role])

        # Flag principals with password credentials / external auth exposure
        if ra.get("hasClientSecret", False):
            # Connect exposed APIs or edge to compromised secret path if no upstream exists
            if not any(e["target"] == principal for e in edges):
                add_edge("azure-internet", principal, "entra_app_client_secret_auth", "high")

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "azure_collector",
        "organization_profile": raw.get("subscriptionName", "Microsoft Azure Subscription (Canada)"),
        "nodes": list(nodes_map.values()),
        "edges": edges,
    }


def ingest_azure_file(file_path: str) -> Dict[str, Any]:
    with open(file_path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return normalize_azure_snapshot(raw)
