"""Read-only vulnerability scanner CSV normalizer (Apache 2.0)."""
import csv
from datetime import datetime, timezone
from typing import Dict, Any, List


def ingest_scanner_csv(file_path: str) -> Dict[str, Any]:
    with open(file_path, "r", encoding="utf-8") as f:
        return parse_scanner_csv_text(f.read(), source_name=file_path)


def parse_scanner_csv_text(text: str, source_name: str = "scanner.csv") -> Dict[str, Any]:
    lines = [l for l in text.splitlines() if l.strip()]
    reader = csv.DictReader(lines)
    headers = [h.strip().lower() for h in (reader.fieldnames or [])]

    nodes_map: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    seq = 1

    if "source" in headers and "target" in headers:
        for row in reader:
            r = {k.strip().lower(): (v or "").strip() for k, v in row.items()}
            src, dst = r["source"], r["target"]
            if src not in nodes_map:
                nodes_map[src] = {
                    "id": src,
                    "label": src,
                    "type": "external_entry" if ("edge" in src.lower() or "internet" in src.lower()) else "host",
                    "crown_jewel": False,
                }
            if dst not in nodes_map:
                is_cj = r.get("crown_jewel", "false").lower() == "true"
                nodes_map[dst] = {
                    "id": dst,
                    "label": dst,
                    "type": "data_store" if is_cj else "identity",
                    "crown_jewel": is_cj,
                }
            edges.append({
                "id": f"csv-e{seq}",
                "source": src,
                "target": dst,
                "relation": r.get("relation") or "access",
                "risk_level": (r.get("risk_level") or "high").lower(),
            })
            seq += 1
    else:
        nodes_map["internet"] = {
            "id": "internet",
            "label": "External Edge",
            "type": "external_entry",
            "crown_jewel": False,
        }
        hosts = []
        for row in reader:
            r = {k.strip().lower(): (v or "").strip() for k, v in row.items()}
            host = r.get("host") or r.get("asset") or f"asset-{seq}"
            svc = r.get("service", "http")
            sev = r.get("severity", "medium").lower()
            is_cj = r.get("crown_jewel", "false").lower() == "true"
            is_ext = r.get("internet_facing", "true").lower() == "true"

            if host not in nodes_map:
                ntype = "data_store" if is_cj else ("api" if "api" in svc.lower() else ("identity" if "iam" in svc.lower() or "oauth" in svc.lower() else "host"))
                nodes_map[host] = {
                    "id": host,
                    "label": host,
                    "type": ntype,
                    "crown_jewel": is_cj,
                }
                hosts.append(nodes_map[host])
            if is_ext:
                edges.append({
                    "id": f"csv-e{seq}",
                    "source": "internet",
                    "target": host,
                    "relation": f"exposed:{svc}",
                    "risk_level": sev if sev in ("critical", "high", "medium", "low") else "medium",
                })
                seq += 1
        for h in hosts:
            if not h["crown_jewel"]:
                for cj in [x for x in hosts if x["crown_jewel"]]:
                    edges.append({
                        "id": f"csv-e{seq}",
                        "source": h["id"],
                        "target": cj["id"],
                        "relation": "internal_lateral_reach",
                        "risk_level": "high",
                    })
                    seq += 1

    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": "scanner_collector",
        "organization_profile": source_name,
        "nodes": list(nodes_map.values()),
        "edges": edges,
    }
