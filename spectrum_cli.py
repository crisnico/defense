#!/usr/bin/env python3
"""Spectrum InfoSec Community CLI (Open Collectors + Opaque Compiled Engine)."""
import argparse
import json
import os
import sys

from collectors.azure_collector import ingest_azure_file
from collectors.scanner_collector import ingest_scanner_csv
from collectors.schema import validate_graph
from engine.loader import analyze_graph, engine_info
from spectrum_server import run_server


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Spectrum InfoSec Community Edition (MS Azure & Local CTEM)"
    )
    parser.add_argument("--sample", action="store_true", help="Analyze built-in MS Azure sample subscription")
    parser.add_argument("--azure-snapshot", type=str, help="Path to read-only Azure snapshot JSON")
    parser.add_argument("--scanner-csv", type=str, help="Path to Qualys/Nessus/Nmap CSV export")
    parser.add_argument("--out", type=str, default="output/exposure_report.json", help="Output JSON report path")
    parser.add_argument("--serve", action="store_true", help="Start local/Azure web analyzer server")
    parser.add_argument("--port", type=int, default=8080, help="HTTP server port (default: 8080)")
    args = parser.parse_args()

    graph = None
    if args.sample:
        sample = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples", "azure_sample_snapshot.json")
        graph = ingest_azure_file(sample)
    elif args.azure_snapshot:
        graph = ingest_azure_file(args.azure_snapshot)
    elif args.scanner_csv:
        graph = ingest_scanner_csv(args.scanner_csv)

    if graph is not None:
        ok, errs = validate_graph(graph)
        if not ok:
            print("[Spectrum] Validation error:", errs, file=sys.stderr)
            return 1
        res = analyze_graph(graph)
        out_dir = os.path.dirname(args.out)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"graph": graph, "analysis": res}, f, indent=2)

        print(f"[Spectrum] Engine: {res['engine_version']} | Cap: {res['community_max_nodes']} nodes")
        print(f"[Spectrum] Environment: {graph.get('organization_profile', 'Custom')}")
        print(f"[Spectrum] Exposure Score: {res['exposure_score']} / 100 | Open Paths: {res['open_attack_paths']}")
        print(f"[Spectrum] Est. Autonomous Breakout: {res['estimated_agent_breakout_mins']} min (Human: {res['estimated_human_breakout_hours']} hrs)")
        if res["ranked_remediations"]:
            top = res["ranked_remediations"][0]
            print(f"[Spectrum] #1 Priority Fix: {top['source']} -> {top['target']} ({top['relation']}) [-{top['exposure_reduction']} pts -> {top['post_fix_score']}/100]")
        print(f"[Spectrum] Report saved to {args.out}")

    if args.serve:
        run_server(args.port)
    elif graph is None:
        print(json.dumps(engine_info(), indent=2))
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
