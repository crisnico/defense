import json
import os
import threading
import unittest
import urllib.request

from collectors.azure_collector import ingest_azure_file
from collectors.schema import validate_graph
from engine.loader import analyze_graph, engine_info
import spectrum_server


class TestSpectrumAzureCommunity(unittest.TestCase):
    def test_engine_metadata_and_cap(self):
        info = engine_info()
        self.assertEqual(info["community_max_nodes"], 50)
        self.assertEqual(info["mode"], "compiled_opaque_binary")

    def test_azure_snapshot_and_opaque_scoring(self):
        sample = os.path.join(os.path.dirname(__file__), "..", "samples", "azure_sample_snapshot.json")
        graph = ingest_azure_file(sample)
        ok, errs = validate_graph(graph)
        self.assertTrue(ok, f"Schema validation failed: {errs}")

        res = analyze_graph(graph)
        self.assertGreater(res["exposure_score"], 75.0)
        self.assertGreater(res["open_attack_paths"], 0)
        self.assertGreater(res["estimated_agent_breakout_mins"], 0.0)
        self.assertGreater(len(res["ranked_remediations"]), 0)
        self.assertFalse(res["community_cap_exceeded"])

        # Applying top remediation should strictly reduce exposure
        top_cut = res["ranked_remediations"][0]
        after = analyze_graph(graph, disabled_edge_ids={top_cut["edge_id"]})
        self.assertLess(after["exposure_score"], res["exposure_score"])

    def test_community_50_node_cap_enforced_in_binary(self):
        nodes = [{"id": f"n{i}", "label": f"Node {i}", "type": "host", "crown_jewel": False} for i in range(55)]
        nodes[0]["type"] = "external_entry"
        nodes[10]["crown_jewel"] = True
        edges = [{"id": "e1", "source": "n0", "target": "n10", "relation": "direct", "risk_level": "critical"}]
        res = analyze_graph({"schema_version": "1.0", "nodes": nodes, "edges": edges})
        self.assertTrue(res["community_cap_exceeded"])

    def test_http_server_health_and_analyze_api(self):
        server = spectrum_server.socketserver.TCPServer(("127.0.0.1", 0), spectrum_server.SpectrumHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz") as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sample/azure") as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertIn("analysis", data)
                self.assertGreater(data["analysis"]["exposure_score"], 75.0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
