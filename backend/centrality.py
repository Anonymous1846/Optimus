"""
Graph Centrality Module

Implements betweenness centrality (Brandes' algorithm) for remediation ranking.
Replaces naive degree-centrality with true chokepoint detection — nodes that
appear on the most cost-weighted attack paths.
"""

import logging
from collections import defaultdict
import heapq

logger = logging.getLogger("optimus.centrality")


def compute_betweenness_centrality(
    nodes: list[dict],
    edges: list[dict],
    excluded_nodes: set[str] | None = None,
    excluded_edges: set[str] | None = None,
) -> dict[str, float]:
    """
    Brandes' algorithm for betweenness centrality on a directed graph.

    Returns a dict mapping node_id → normalized betweenness score (0.0–1.0).
    A score of 1.0 means every shortest path between every pair passes through this node.
    """
    if excluded_nodes is None:
        excluded_nodes = set()
    if excluded_edges is None:
        excluded_edges = set()

    # Build node set and adjacency
    node_ids = [n["id"] for n in nodes if n["id"] not in excluded_nodes]
    node_set = set(node_ids)

    adj: dict[str, list[str]] = defaultdict(list)
    for edge in edges:
        if edge.get("id", "") in excluded_edges:
            continue
        src = edge["source"]
        tgt = edge["target"]
        if src in node_set and tgt in node_set:
            adj[src].append(tgt)

    # Initialize betweenness
    CB: dict[str, float] = {v: 0.0 for v in node_ids}

    for s in node_ids:
        # Single-source shortest paths from s (BFS for unweighted)
        S: list[str] = []  # Stack of nodes in order of non-decreasing distance
        P: dict[str, list[str]] = {w: [] for w in node_ids}  # Predecessors
        sigma: dict[str, int] = {t: 0 for t in node_ids}  # Number of shortest paths
        sigma[s] = 1
        d: dict[str, int] = {t: -1 for t in node_ids}  # Distance
        d[s] = 0

        Q: list[str] = [s]  # BFS queue

        while Q:
            v = Q.pop(0)
            S.append(v)
            for w in adj.get(v, []):
                # Path discovery
                if d[w] < 0:
                    Q.append(w)
                    d[w] = d[v] + 1
                # Path counting
                if d[w] == d[v] + 1:
                    sigma[w] += sigma[v]
                    P[w].append(v)

        # Accumulation
        delta: dict[str, float] = {v: 0.0 for v in node_ids}
        while S:
            w = S.pop()
            for v in P[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                CB[w] += delta[w]

    # Normalize: divide by (n-1)(n-2) for directed graphs
    n = len(node_ids)
    if n > 2:
        norm = (n - 1) * (n - 2)
        for v in CB:
            CB[v] /= norm

    return CB


def compute_weighted_betweenness(
    mem_nodes: dict[str, dict],
    mem_edges: dict[str, dict],
    cost_fn,
    excluded_nodes: set[str] | None = None,
    excluded_edges: set[str] | None = None,
) -> dict[str, float]:
    """
    Weighted betweenness centrality using Dijkstra for shortest paths.
    Uses the risk-weighted cost function from path_cost module.

    Identifies nodes that appear on the most *cheapest* (most-likely) attack paths.
    """
    if excluded_nodes is None:
        excluded_nodes = set()
    if excluded_edges is None:
        excluded_edges = set()

    # Build active node/edge sets
    node_ids = [nid for nid in mem_nodes if nid not in excluded_nodes]
    node_set = set(node_ids)

    # Build weighted adjacency
    adj: dict[str, list[tuple[str, float, str]]] = defaultdict(list)  # node → [(neighbor, cost, edge_id)]
    for edge_id, edge in mem_edges.items():
        if edge_id in excluded_edges:
            continue
        src = edge["source"]
        tgt = edge["target"]
        if src not in node_set or tgt not in node_set:
            continue

        src_node = mem_nodes.get(src, {})
        tgt_node = mem_nodes.get(tgt, {})
        cost = cost_fn(src_node, tgt_node, edge)
        adj[src].append((tgt, cost, edge_id))

    CB: dict[str, float] = {v: 0.0 for v in node_ids}

    for s in node_ids:
        # Single-source Dijkstra
        S: list[str] = []
        P: dict[str, list[str]] = {w: [] for w in node_ids}
        sigma: dict[str, int] = {t: 0 for t in node_ids}
        sigma[s] = 1
        dist: dict[str, float] = {t: float("inf") for t in node_ids}
        dist[s] = 0.0

        pq: list[tuple[float, str]] = [(0.0, s)]

        while pq:
            d_v, v = heapq.heappop(pq)
            if d_v > dist[v]:
                continue
            S.append(v)

            for w, cost, _ in adj.get(v, []):
                new_dist = dist[v] + cost
                # Path discovery
                if new_dist < dist[w]:
                    dist[w] = new_dist
                    sigma[w] = sigma[v]
                    P[w] = [v]
                    heapq.heappush(pq, (new_dist, w))
                elif abs(new_dist - dist[w]) < 1e-10:
                    # Equal-cost path
                    sigma[w] += sigma[v]
                    P[w].append(v)

        # Accumulation
        delta: dict[str, float] = {v: 0.0 for v in node_ids}
        while S:
            w = S.pop()
            for v in P[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                CB[w] += delta[w]

    # Normalize
    n = len(node_ids)
    if n > 2:
        norm = (n - 1) * (n - 2)
        for v in CB:
            CB[v] /= norm

    return CB


def compute_path_severance_impact(
    mem_nodes: dict[str, dict],
    mem_edges: dict[str, dict],
    node_id: str,
    start_id: str | None,
    target_id: str | None,
    cost_fn,
    excluded_nodes: set[str] | None = None,
    excluded_edges: set[str] | None = None,
) -> dict:
    """
    Computes the impact of removing a node: what percentage of cheapest
    attack paths between start and target are eliminated.

    Returns: {
        "paths_before": int,
        "paths_after": int,
        "paths_eliminated_pct": float,
        "cost_increase": float | None
    }
    """
    from backend.path_cost import find_cheapest_path

    if excluded_nodes is None:
        excluded_nodes = set()
    if excluded_edges is None:
        excluded_edges = set()

    result = {
        "paths_before": 0,
        "paths_after": 0,
        "paths_eliminated_pct": 0.0,
        "cost_increase": None,
    }

    if not start_id or not target_id:
        return result

    # Path BEFORE removing node
    path_before = find_cheapest_path(
        mem_nodes, mem_edges, start_id, target_id,
        excluded_nodes, excluded_edges,
    )

    if not path_before.reachable:
        result["paths_before"] = 0
        return result

    result["paths_before"] = 1
    cost_before = path_before.total_cost

    # Path AFTER removing node
    new_excluded = excluded_nodes | {node_id}
    path_after = find_cheapest_path(
        mem_nodes, mem_edges, start_id, target_id,
        new_excluded, excluded_edges,
    )

    if path_after.reachable:
        result["paths_after"] = 1
        result["cost_increase"] = path_after.total_cost - cost_before
        result["paths_eliminated_pct"] = 0.0
    else:
        result["paths_after"] = 0
        result["paths_eliminated_pct"] = 100.0

    return result


def rank_remediation_targets(
    centrality: dict[str, float],
    mem_nodes: dict[str, dict],
    top_n: int = 50,
) -> list[dict]:
    """
    Combines betweenness centrality with severity to produce a ranked
    remediation priority list. Higher score = higher priority to fix.

    Score = betweenness * severity_weight
    """
    SEVERITY_WEIGHT = {
        "CRITICAL": 10.0,
        "HIGH": 7.0,
        "MEDIUM": 4.0,
        "LOW": 1.0,
    }

    ranked = []
    for node_id, betweenness in centrality.items():
        if betweenness == 0.0:
            continue
        node = mem_nodes.get(node_id, {})
        props = node.get("properties", {})
        severity = props.get("severity", "LOW")
        weight = SEVERITY_WEIGHT.get(severity, 1.0)
        score = betweenness * weight

        ranked.append({
            "node_id": node_id,
            "label": props.get("label", node_id),
            "betweenness": round(betweenness, 6),
            "severity": severity,
            "remediation_score": round(score, 6),
        })

    ranked.sort(key=lambda x: x["remediation_score"], reverse=True)
    return ranked[:top_n]
