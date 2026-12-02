#!/usr/bin/env python3
"""Spectrum InfoSec Local & MS Azure Server.

Serves the interactive web UI and runs all exposure analysis strictly server-side
inside the compiled opaque binary (`engine/libspectrum_core.*`).
"""
import http.server
import json
import os
import socketserver
from urllib.parse import urlparse

from collectors.azure_collector import normalize_azure_snapshot
from collectors.scanner_collector import parse_scanner_csv_text
from collectors.schema import validate_graph
from engine.loader import analyze_graph, engine_info

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
SAMPLE_PATH = os.path.join(BASE_DIR, "samples", "azure_sample_snapshot.json")


class SpectrumHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WEB_DIR, **kwargs)

    def _send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok", **engine_info()})
            return
        if parsed.path == "/api/sample/azure":
            with open(SAMPLE_PATH, "r", encoding="utf-8") as f:
                snap = json.load(f)
            graph = normalize_azure_snapshot(snap)
            self._send_json(200, {"graph": graph, "analysis": analyze_graph(graph)})
            return
        super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path not in ("/api/analyze", "/api/ingest/csv"):
            self._send_json(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")

            if parsed.path == "/api/ingest/csv":
                payload = json.loads(body)
                graph = parse_scanner_csv_text(payload.get("csv", ""), payload.get("filename", "scan.csv"))
                result = analyze_graph(graph)
                self._send_json(200, {"graph": graph, "analysis": result})
                return

            payload = json.loads(body)
            raw_graph = payload.get("graph", payload)
            disabled = set(payload.get("disabled_edge_ids", []))

            # Auto-normalize raw MS Azure snapshots if uploaded directly
            if "web_apps" in raw_graph or "key_vaults" in raw_graph or "role_assignments" in raw_graph:
                graph = normalize_azure_snapshot(raw_graph)
            else:
                graph = raw_graph

            ok, errors = validate_graph(graph)
            if not ok:
                self._send_json(400, {"error": "Invalid graph schema", "details": errors})
                return

            baseline = analyze_graph(graph, disabled_edge_ids=set())
            current = analyze_graph(graph, disabled_edge_ids=disabled) if disabled else baseline
            self._send_json(200, {
                "graph": graph,
                "baseline_score": baseline["exposure_score"],
                "analysis": current,
            })
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})


def run_server(port: int = 8080) -> None:
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", port), SpectrumHandler) as httpd:
        info = engine_info()
        print(f"[Spectrum] Engine {info['version']} (Community cap: {info['community_max_nodes']} nodes)")
        print(f"[Spectrum] Listening on http://0.0.0.0:{port} (Health check: /healthz)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[Spectrum] Shutting down cleanly.")


if __name__ == "__main__":
    p = int(os.environ.get("SPECTRUM_PORT", "8080"))
    run_server(p)
