"""Open Exposure Graph JSON schema & validator (Apache 2.0)."""
from typing import Dict, Any, List, Tuple

REQUIRED_TOP_KEYS = {"schema_version", "nodes", "edges"}
VALID_NODE_TYPES = {
    "external_entry", "api", "host", "identity",
    "cloud_role", "data_store", "partner_tenant",
}


def validate_graph(graph: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errors: List[str] = []
    missing = REQUIRED_TOP_KEYS - set(graph.keys())
    if missing:
        errors.append(f"Missing required keys: {sorted(missing)}")
        return False, errors

    node_ids = set()
    for idx, n in enumerate(graph.get("nodes", [])):
        if "id" not in n or "type" not in n:
            errors.append(f"Node index {idx} missing 'id' or 'type'")
            continue
        if n["type"] not in VALID_NODE_TYPES:
            errors.append(f"Node '{n['id']}' has unsupported type '{n['type']}'")
        node_ids.add(n["id"])

    for idx, e in enumerate(graph.get("edges", [])):
        s, t = e.get("source"), e.get("target")
        if s not in node_ids or t not in node_ids:
            errors.append(f"Edge {idx} references unknown node: {s} -> {t}")

    return len(errors) == 0, errors
