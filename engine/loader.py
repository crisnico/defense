"""Opaque native engine loader (Proprietary Community Edition binary bridge)."""
import ctypes
import os
import platform
from typing import Dict, Any, List, Set

RISK_TO_INT = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class _SpEdge(ctypes.Structure):
    _fields_ = [
        ("src", ctypes.c_int),
        ("dst", ctypes.c_int),
        ("risk", ctypes.c_int),
    ]


class _SpEvalResult(ctypes.Structure):
    _fields_ = [
        ("node_count", ctypes.c_int),
        ("edge_count", ctypes.c_int),
        ("path_count", ctypes.c_int),
        ("reachable_targets", ctypes.c_int),
        ("exposure_score", ctypes.c_double),
        ("median_agent_mins", ctypes.c_double),
        ("median_human_hours", ctypes.c_double),
        ("cap_exceeded", ctypes.c_int),
    ]


class _SpCutResult(ctypes.Structure):
    _fields_ = [
        ("edge_index", ctypes.c_int),
        ("score_reduction", ctypes.c_double),
        ("post_fix_score", ctypes.c_double),
    ]


def _load_library() -> ctypes.CDLL:
    here = os.path.dirname(os.path.abspath(__file__))
    sys_name = platform.system()
    if sys_name == "Linux":
        fname = "libspectrum_core.so"
    elif sys_name == "Windows":
        fname = "spectrum_core.dll"
    elif sys_name == "Darwin":
        fname = "libspectrum_core.dylib"
    else:
        raise RuntimeError(f"Unsupported OS: {sys_name}")

    path = os.path.join(here, fname)
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Compiled engine binary '{fname}' not found for {sys_name}. "
            "Run via Docker (`docker compose up --build`) or Microsoft Azure Container Apps, "
            "which include the Linux x86_64 binary."
        )

    lib = ctypes.CDLL(path)
    lib.sp_version.restype = ctypes.c_char_p
    lib.sp_max_nodes.restype = ctypes.c_int
    lib.sp_evaluate.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
        ctypes.POINTER(_SpEdge),
        ctypes.POINTER(_SpEvalResult),
    ]
    lib.sp_evaluate.restype = ctypes.c_int
    lib.sp_rank_remediations.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
        ctypes.POINTER(_SpEdge),
        ctypes.POINTER(_SpCutResult),
        ctypes.c_int,
    ]
    lib.sp_rank_remediations.restype = ctypes.c_int
    return lib


_LIB = None


def _get_lib() -> ctypes.CDLL:
    global _LIB
    if _LIB is None:
        _LIB = _load_library()
    return _LIB


def engine_info() -> Dict[str, Any]:
    lib = _get_lib()
    return {
        "version": lib.sp_version().decode("utf-8"),
        "community_max_nodes": int(lib.sp_max_nodes()),
        "mode": "compiled_opaque_binary",
    }


def _pack_graph(graph: Dict[str, Any], disabled_edge_ids: Set[str] = None):
    disabled = disabled_edge_ids or set()
    nodes = graph.get("nodes", [])
    raw_edges = [e for e in graph.get("edges", []) if e.get("id") not in disabled]

    id_to_idx = {n["id"]: i for i, n in enumerate(nodes)}
    n_nodes = len(nodes)
    flags_arr = (ctypes.c_int * max(1, n_nodes))()
    for i, n in enumerate(nodes):
        fl = 0
        if n.get("type") == "external_entry":
            fl |= 1
        if n.get("crown_jewel"):
            fl |= 2
        if n.get("type") in ("identity", "cloud_role"):
            fl |= 4
        flags_arr[i] = fl

    valid_edges = []
    for e in raw_edges:
        s, t = e.get("source"), e.get("target")
        if s in id_to_idx and t in id_to_idx:
            valid_edges.append(e)

    n_edges = len(valid_edges)
    edges_arr = (_SpEdge * max(1, n_edges))()
    for i, e in enumerate(valid_edges):
        edges_arr[i] = _SpEdge(
            id_to_idx[e["source"]],
            id_to_idx[e["target"]],
            RISK_TO_INT.get(str(e.get("risk_level", "medium")).lower(), 1),
        )

    return n_nodes, flags_arr, n_edges, edges_arr, valid_edges


def analyze_graph(graph: Dict[str, Any], disabled_edge_ids: Set[str] = None) -> Dict[str, Any]:
    """Run full exposure scoring and ranked remediation analysis via the opaque binary."""
    lib = _get_lib()
    n_nodes, flags_arr, n_edges, edges_arr, valid_edges = _pack_graph(graph, disabled_edge_ids)

    res = _SpEvalResult()
    rc = lib.sp_evaluate(n_nodes, flags_arr, n_edges, edges_arr, ctypes.byref(res))
    if rc != 0:
        raise RuntimeError("Engine evaluation failed")

    max_cuts = max(1, n_edges)
    cuts_arr = (_SpCutResult * max_cuts)()
    n_cuts = lib.sp_rank_remediations(n_nodes, flags_arr, n_edges, edges_arr, cuts_arr, max_cuts)

    ranked = []
    for i in range(max(0, n_cuts)):
        eidx = cuts_arr[i].edge_index
        if 0 <= eidx < len(valid_edges):
            edge = valid_edges[eidx]
            ranked.append({
                "edge_id": edge.get("id", f"e-{eidx}"),
                "source": edge["source"],
                "target": edge["target"],
                "relation": edge.get("relation", "access"),
                "risk_level": edge.get("risk_level", "medium"),
                "exposure_reduction": cuts_arr[i].score_reduction,
                "post_fix_score": cuts_arr[i].post_fix_score,
            })

    return {
        "engine_version": lib.sp_version().decode("utf-8"),
        "community_cap_exceeded": bool(res.cap_exceeded),
        "community_max_nodes": int(lib.sp_max_nodes()),
        "node_count": int(res.node_count),
        "active_edge_count": int(res.edge_count),
        "open_attack_paths": int(res.path_count),
        "reachable_crown_jewels": int(res.reachable_targets),
        "exposure_score": float(res.exposure_score),
        "estimated_agent_breakout_mins": float(res.median_agent_mins),
        "estimated_human_breakout_hours": float(res.median_human_hours),
        "ranked_remediations": ranked,
    }
