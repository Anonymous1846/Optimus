"""
Risk-Weighted Path Cost Engine

Replaces unweighted BFS with Dijkstra using a composite cost function that
combines exploit-maturity signals (EPSS probability, CISA KEV status, CVSS)
with target-asset criticality and edge confidence.

Cost semantics: LOWER cost = EASIER for attacker = MORE LIKELY path.
The "cheapest path" is the one an attacker would most likely take.
"""

import heapq
import logging
from dataclasses import dataclass, field

logger = logging.getLogger("optimus.path_cost")

# ─────────────────────────────────────────────
# Asset Criticality Tiers
# ─────────────────────────────────────────────

CRITICALITY_WEIGHTS: dict[str, float] = {
    "CROWN_JEWEL": 0.1,   # Attacker's top prize — cheapest to "want" to reach
    "HIGH":        0.3,
    "MEDIUM":      0.6,
    "LOW":         1.0,
}


@dataclass
class PathResult:
    """Result of a cost-weighted path search."""
    edges: list[str] = field(default_factory=list)
    total_cost: float = float("inf")
    path_nodes: list[str] = field(default_factory=list)
    reachable: bool = False


def compute_edge_cost(
    source_node: dict,
    target_node: dict,
    edge: dict
) -> float:
    """
    Computes the traversal cost of an edge from the attacker's perspective.

    Lower cost = easier/more likely for the attacker to exploit.

    Factors (multiplicative on base cost of 1.0):
      1. Exploit maturity:  EPSS score, CISA KEV flag, CVSS fallback
      2. Asset criticality: target node's criticality tier
      3. Edge confidence:   auto-linked edges with low confidence are "expensive"
    """
    cost = 1.0
    target_props = target_node.get("properties", {})
    source_props = source_node.get("properties", {})
    edge_props = edge.get("properties", {})

    # ── Factor 1: Exploit Maturity (on the TARGET node) ──
    # Check EPSS first (most granular), then KEV, then CVSS
    epss_score = target_props.get("epss_score")
    cisa_kev = target_props.get("cisa_kev", False)
    cvss = target_props.get("cvss")

    if epss_score is not None and epss_score > 0:
        # High EPSS → low cost (easy to exploit)
        # EPSS 0.97 → cost *= 0.03;  EPSS 0.01 → cost *= 0.99
        cost *= max(1.0 - float(epss_score), 0.01)
    elif cisa_kev:
        # Known-exploited vulnerability = very cheap for attacker
        cost *= 0.1
    elif cvss is not None and float(cvss) > 0:
        # Higher CVSS → lower cost
        # CVSS 9.8 → cost *= 0.02;  CVSS 4.0 → cost *= 0.60
        cost *= max((10.0 - float(cvss)) / 10.0, 0.01)

    # Also check source node exploit maturity (for vuln→asset edges)
    src_epss = source_props.get("epss_score")
    src_kev = source_props.get("cisa_kev", False)
    src_cvss = source_props.get("cvss")

    if src_epss is not None and src_epss > 0:
        cost *= max(1.0 - float(src_epss), 0.01)
    elif src_kev:
        cost *= 0.1
    elif src_cvss is not None and float(src_cvss) > 0:
        cost *= max((10.0 - float(src_cvss)) / 10.0, 0.01)

    # ── Factor 2: Asset Criticality (on the TARGET node) ──
    criticality = target_props.get("criticality", "LOW")
    criticality_weight = CRITICALITY_WEIGHTS.get(criticality, 1.0)
    cost *= criticality_weight

    # ── Factor 3: Edge Confidence ──
    confidence = edge_props.get("confidence", 1.0)
    if confidence and float(confidence) > 0:
        # Low confidence → high cost (uncertain edges are "expensive")
        cost *= (1.0 / float(confidence))
    else:
        cost *= 10.0  # Unknown confidence treated as very uncertain

    # ── Floor: prevent zero-cost edges ──
    return max(cost, 0.001)


def find_cheapest_path(
    mem_nodes: dict[str, dict],
    mem_edges: dict[str, dict],
    start_id: str,
    target_id: str,
    excluded_nodes: set[str] | None = None,
    excluded_edges: set[str] | None = None,
) -> PathResult:
    """
    Dijkstra-based cheapest path from start_id to target_id.

    Returns a PathResult with the edge IDs, total cost, and node sequence.
    If no path exists, returns PathResult with reachable=False.
    """
    if excluded_nodes is None:
        excluded_nodes = set()
    if excluded_edges is None:
        excluded_edges = set()

    if start_id in excluded_nodes or target_id in excluded_nodes:
        return PathResult()

    if start_id not in mem_nodes or target_id not in mem_nodes:
        return PathResult()

    # Build adjacency list from active edges
    adj: dict[str, list[tuple[str, str, float]]] = {}  # node_id → [(neighbor, edge_id, cost)]

    for node_id in mem_nodes:
        if node_id not in excluded_nodes:
            adj[node_id] = []

    for edge_id, edge in mem_edges.items():
        if edge_id in excluded_edges:
            continue
        src = edge["source"]
        tgt = edge["target"]
        if src in excluded_nodes or tgt in excluded_nodes:
            continue
        if src not in adj or tgt not in adj:
            continue

        src_node = mem_nodes.get(src, {})
        tgt_node = mem_nodes.get(tgt, {})
        cost = compute_edge_cost(src_node, tgt_node, edge)
        adj[src].append((tgt, edge_id, cost))

    # Dijkstra
    # Priority queue: (cumulative_cost, node_id, counter)
    counter = 0
    dist: dict[str, float] = {start_id: 0.0}
    parent: dict[str, tuple[str, str]] = {}  # node → (parent_node, edge_id)
    pq: list[tuple[float, int, str]] = [(0.0, counter, start_id)]

    while pq:
        current_cost, _, current = heapq.heappop(pq)

        if current == target_id:
            # Reconstruct path
            edges_in_path = []
            nodes_in_path = [target_id]
            curr = target_id
            while curr in parent:
                p_node, e_id = parent[curr]
                edges_in_path.append(e_id)
                nodes_in_path.append(p_node)
                curr = p_node
            edges_in_path.reverse()
            nodes_in_path.reverse()
            return PathResult(
                edges=edges_in_path,
                total_cost=current_cost,
                path_nodes=nodes_in_path,
                reachable=True,
            )

        if current_cost > dist.get(current, float("inf")):
            continue

        for neighbor, edge_id, edge_cost in adj.get(current, []):
            new_cost = current_cost + edge_cost
            if new_cost < dist.get(neighbor, float("inf")):
                dist[neighbor] = new_cost
                parent[neighbor] = (current, edge_id)
                counter += 1
                heapq.heappush(pq, (new_cost, counter, neighbor))

    return PathResult()


def find_cheapest_paths_multi_target(
    mem_nodes: dict[str, dict],
    mem_edges: dict[str, dict],
    start_ids: list[str],
    target_ids: list[str],
    excluded_nodes: set[str] | None = None,
    excluded_edges: set[str] | None = None,
    max_paths: int = 10,
) -> list[PathResult]:
    """
    Finds cheapest paths from any start to any target.
    Returns up to max_paths results, sorted by total cost (cheapest first).
    """
    results: list[PathResult] = []

    for start in start_ids:
        for target in target_ids:
            if start == target:
                continue
            result = find_cheapest_path(
                mem_nodes, mem_edges, start, target,
                excluded_nodes, excluded_edges,
            )
            if result.reachable:
                results.append(result)

    # Sort by cost and limit
    results.sort(key=lambda r: r.total_cost)
    return results[:max_paths]
