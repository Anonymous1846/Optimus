import logging
import uuid
import re
from collections import deque
from neo4j import GraphDatabase
from backend.config import NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD

logger = logging.getLogger("optimus.db")


class GraphStore:
    def __init__(self):
        self.driver = None
        self.use_neo4j = False

        # In-memory database fallback
        self.mem_nodes: dict[str, dict] = {}
        self.mem_edges: dict[str, dict] = {}

        self.try_connect_neo4j()

    def try_connect_neo4j(self):
        try:
            logger.info(f"Connecting to Neo4j at {NEO4J_URI}...")
            self.driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
            self.driver.verify_connectivity()
            self.use_neo4j = True
            logger.info("Successfully connected to Neo4j. Using graph DB backend.")
        except Exception as e:
            self.use_neo4j = False
            self.driver = None
            logger.warning(f"Could not connect to Neo4j ({e}). Falling back to in-memory graph engine.")

    def reconnect(self) -> bool:
        """
        Attempts to reconnect to Neo4j.
        Returns True if successful, False otherwise.
        """
        if self.driver:
            try:
                self.driver.close()
            except Exception:
                pass
            self.driver = None
            self.use_neo4j = False

        self.try_connect_neo4j()
        return self.use_neo4j

    def clear(self):
        if self.use_neo4j:
            try:
                with self.driver.session() as session:
                    session.run("MATCH (n) DETACH DELETE n")
            except Exception as e:
                logger.error(f"Neo4j clear failed: {e}. Clearing in-memory data.")

        self.mem_nodes = {}
        self.mem_edges = {}

    def add_node(self, node_id: str, label: str, properties: dict) -> str:
        if not node_id:
            node_id = str(uuid.uuid4())

        # Ensure standard keys are present
        properties.setdefault("label", node_id)
        properties.setdefault("domain", "NETWORK")
        properties.setdefault("severity", "LOW")

        # Deduplicate Endpoint nodes by path and method
        if label == "Endpoint" and "path" in properties:
            target_path = properties["path"]
            target_method = properties.get("method")
            for existing_id, existing_node in self.mem_nodes.items():
                if existing_node["label"] == "Endpoint":
                    existing_props = existing_node["properties"]
                    if existing_props.get("path") == target_path:
                        if not target_method or not existing_props.get("method") or target_method == existing_props.get("method"):
                            node_id = existing_id
                            merged_props = existing_props.copy()
                            merged_props.update(properties)
                            properties = merged_props
                            break

        # Sanitize: remove None values so they don't pollute Neo4j
        properties = {k: v for k, v in properties.items() if v is not None}

        # In-memory storage
        self.mem_nodes[node_id] = {
            "id": node_id,
            "label": label,
            "properties": properties
        }

        if self.use_neo4j:
            try:
                query = (
                    f"MERGE (n:{label} {{id: $id}}) "
                    f"SET n += $props"
                )
                with self.driver.session() as session:
                    session.run(query, id=node_id, props=properties)
            except Exception as e:
                logger.error(f"Neo4j add_node failed: {e}")

        return node_id

    def add_edge(self, from_id: str, to_id: str, rel_type: str, properties: dict = None) -> str:
        if properties is None:
            properties = {}

        # Ensure both nodes exist before adding edge
        if from_id not in self.mem_nodes or to_id not in self.mem_nodes:
            logger.debug(f"Skipping edge {from_id}->{to_id}: one or both nodes missing.")
            return ""

        edge_id = f"{from_id}->{to_id}:{rel_type}"

        self.mem_edges[edge_id] = {
            "id": edge_id,
            "source": from_id,
            "target": to_id,
            "type": rel_type,
            "properties": properties
        }

        if self.use_neo4j:
            try:
                query = (
                    f"MATCH (a {{id: $from_id}}), (b {{id: $to_id}}) "
                    f"MERGE (a)-[r:{rel_type}]->(b) "
                    f"SET r += $props"
                )
                with self.driver.session() as session:
                    session.run(query, from_id=from_id, to_id=to_id, props=properties)
            except Exception as e:
                logger.error(f"Neo4j add_edge failed: {e}")

        return edge_id

    # ─────────────────────────────────────────────
    # Cross-Domain Auto Linker
    # ─────────────────────────────────────────────

    def run_cross_domain_linker(self) -> int:
        """
        Scans all existing nodes and creates cross-domain edges where shared
        IP addresses or hostnames are detected between NETWORK and WEB_API/INFRA nodes.
        Returns the number of new edges created.
        """
        new_edges = 0

        # Build IP/hostname index from NETWORK nodes
        network_index: dict[str, str] = {}  # ip/hostname -> node_id
        for node_id, node in self.mem_nodes.items():
            props = node["properties"]
            if props.get("domain") != "NETWORK":
                continue

            # Extract IPs from label, description, or explicit ip field
            label = props.get("label", "")
            description = props.get("description", "")
            ip_field = props.get("ip", "")

            candidates = _extract_ips_and_hosts(f"{label} {description} {ip_field}")
            for candidate in candidates:
                network_index[candidate] = node_id

        if not network_index:
            return 0

        # Now search WEB_API and INFRA nodes for matching IPs
        for node_id, node in self.mem_nodes.items():
            props = node["properties"]
            domain = props.get("domain", "")
            if domain not in ("WEB_API", "LOGICAL", "INFRA"):
                continue

            label = props.get("label", "")
            description = props.get("description", "")
            path = props.get("path", "")
            arn = props.get("arn", "")

            search_text = f"{label} {description} {path} {arn}"
            candidates = _extract_ips_and_hosts(search_text)

            for candidate in candidates:
                if candidate in network_index:
                    network_node_id = network_index[candidate]
                    if network_node_id == node_id:
                        continue  # skip self-links

                    # Determine relationship type by domain
                    if domain == "WEB_API":
                        rel = "HOSTED_ON"
                        src, tgt = node_id, network_node_id
                    elif domain == "INFRA":
                        rel = "RUNS_ON"
                        src, tgt = node_id, network_node_id
                    else:
                        rel = "LINKED_TO"
                        src, tgt = node_id, network_node_id

                    edge_id = f"{src}->{tgt}:{rel}"
                    if edge_id not in self.mem_edges:
                        # Temporarily allow adding edges even if nodes aren't in mem_nodes
                        # (they should be at this point)
                        self.mem_edges[edge_id] = {
                            "id": edge_id,
                            "source": src,
                            "target": tgt,
                            "type": rel,
                            "properties": {"auto_linked": True}
                        }
                        new_edges += 1
                        logger.info(f"Auto-linked: {src} -[{rel}]-> {tgt} (matched IP: {candidate})")

                        if self.use_neo4j:
                            try:
                                query = (
                                    f"MATCH (a {{id: $from_id}}), (b {{id: $to_id}}) "
                                    f"MERGE (a)-[r:{rel}]->(b) "
                                    "SET r.auto_linked = true"
                                )
                                with self.driver.session() as session:
                                    session.run(query, from_id=src, to_id=tgt)
                            except Exception as e:
                                logger.error(f"Neo4j auto-link failed: {e}")

        # 1. Authorization Boundary Mapping
        auth_node_id = None
        for node_id, node in self.mem_nodes.items():
            if node["label"] == "Endpoint":
                path = node["properties"].get("path", "").lower()
                label_lower = node["properties"].get("label", "").lower()
                if "auth" in path or "login" in path or "auth" in label_lower or "login" in label_lower:
                    auth_node_id = node_id
                    break

        if auth_node_id:
            for node_id, node in self.mem_nodes.items():
                if node["label"] == "Endpoint" and node_id != auth_node_id:
                    if node["properties"].get("auth_required", False):
                        rel = "GRANTS_ACCESS_TO"
                        edge_id = f"{auth_node_id}->{node_id}:{rel}"
                        if edge_id not in self.mem_edges:
                            self.mem_edges[edge_id] = {
                                "id": edge_id,
                                "source": auth_node_id,
                                "target": node_id,
                                "type": rel,
                                "properties": {"auto_linked": True}
                            }
                            new_edges += 1
                            logger.info(f"Auto-linked auth path: {auth_node_id} -[{rel}]-> {node_id}")
                            
                            if self.use_neo4j:
                                try:
                                    query = (
                                        f"MATCH (a {{id: $from_id}}), (b {{id: $to_id}}) "
                                        f"MERGE (a)-[r:{rel}]->(b) "
                                        "SET r.auto_linked = true"
                                    )
                                    with self.driver.session() as session:
                                        session.run(query, from_id=auth_node_id, to_id=node_id)
                                except Exception as e:
                                    logger.error(f"Neo4j auth auto-link failed: {e}")

        # 2. Downstream Cloud Asset & Database Flow Mapping (Keyword-Based)
        for ep_id, ep_node in self.mem_nodes.items():
            if ep_node["label"] != "Endpoint":
                continue
            ep_desc = ep_node["properties"].get("description", "").lower()
            ep_label = ep_node["properties"].get("label", "").lower()
            ep_text = f"{ep_desc} {ep_label}"
            
            for asset_id, asset_node in self.mem_nodes.items():
                if asset_node["label"] not in ("CloudAsset", "IAMRole", "NetworkHost"):
                    continue
                asset_label = asset_node["properties"].get("label", "").lower()
                asset_desc = asset_node["properties"].get("description", "").lower()
                asset_text = f"{asset_label} {asset_desc}"
                
                # Check for keyword match
                keywords = ["invoice", "payment", "user", "auth", "s3", "db", "database", "active directory", "dc1"]
                for kw in keywords:
                    if kw in ep_text and kw in asset_text:
                        rel = "INTERACTS_WITH"
                        edge_id = f"{ep_id}->{asset_id}:{rel}"
                        if edge_id not in self.mem_edges:
                            self.mem_edges[edge_id] = {
                                "id": edge_id,
                                "source": ep_id,
                                "target": asset_id,
                                "type": rel,
                                "properties": {"auto_linked": True}
                            }
                            new_edges += 1
                            logger.info(f"Auto-linked web to cloud: {ep_id} -[{rel}]-> {asset_id} (keyword: {kw})")
                            
                            if self.use_neo4j:
                                try:
                                    query = (
                                        f"MATCH (a {{id: $from_id}}), (b {{id: $to_id}}) "
                                        f"MERGE (a)-[r:{rel}]->(b) "
                                        "SET r.auto_linked = true"
                                    )
                                    with self.driver.session() as session:
                                        session.run(query, from_id=ep_id, to_id=asset_id)
                                except Exception as e:
                                    logger.error(f"Neo4j asset auto-link failed: {e}")
                            break

        return new_edges

    # ─────────────────────────────────────────────
    # Graph Retrieval
    # ─────────────────────────────────────────────

    def get_nodes_and_edges(self, excluded_nodes=None, excluded_edges=None):
        if excluded_nodes is None:
            excluded_nodes = set()
        else:
            excluded_nodes = set(excluded_nodes)

        if excluded_edges is None:
            excluded_edges = set()
        else:
            excluded_edges = set(excluded_edges)

        nodes_list = []
        edges_list = []

        # Sync from Neo4j when active and no exclusions
        if self.use_neo4j and not excluded_nodes and not excluded_edges:
            try:
                with self.driver.session() as session:
                    nodes_result = session.run(
                        "MATCH (n) RETURN n.id as id, labels(n)[0] as label, properties(n) as props"
                    )
                    edges_result = session.run(
                        "MATCH (a)-[r]->(b) RETURN type(r) as type, a.id as source, b.id as target"
                    )

                    nodes_map = {}
                    for record in nodes_result:
                        n_id = record["id"]
                        nodes_map[n_id] = {
                            "id": n_id,
                            "label": record["label"],
                            "properties": dict(record["props"])
                        }

                    edges_map = {}
                    for record in edges_result:
                        source = record["source"]
                        target = record["target"]
                        rel_type = record["type"]
                        edge_id = f"{source}->{target}:{rel_type}"
                        edges_map[edge_id] = {
                            "id": edge_id,
                            "source": source,
                            "target": target,
                            "type": rel_type,
                            "properties": {}
                        }

                    self.mem_nodes = nodes_map
                    self.mem_edges = edges_map
            except Exception as e:
                logger.error(f"Neo4j fetch failed: {e}. Falling back to memory cache.")

        for n_id, node in self.mem_nodes.items():
            if n_id not in excluded_nodes:
                nodes_list.append(node)

        for e_id, edge in self.mem_edges.items():
            if (edge["source"] not in excluded_nodes
                    and edge["target"] not in excluded_nodes
                    and e_id not in excluded_edges):
                edges_list.append(edge)

        return nodes_list, edges_list

    def get_react_flow_graph(self, excluded_nodes=None, excluded_edges=None, highlighted_path_edges=None):
        nodes_data, edges_data = self.get_nodes_and_edges(excluded_nodes, excluded_edges)

        if highlighted_path_edges is None:
            highlighted_path_edges = set()

        lanes: dict[str, list] = {
            "NETWORK": [],
            "WEB_API": [],
            "LOGICAL": [],
            "INFRA": []
        }

        for n in nodes_data:
            domain = n["properties"].get("domain", "NETWORK")
            if domain not in lanes:
                domain = "NETWORK"
            lanes[domain].append(n)

        react_nodes = []

        lane_y_map = {
            "NETWORK": 80,
            "WEB_API": 280,
            "LOGICAL": 480,
            "INFRA": 680
        }

        width_spacing = 280

        for domain, list_of_nodes in lanes.items():
            y_coord = lane_y_map[domain]
            start_x = 100

            for index, node in enumerate(list_of_nodes):
                x_coord = start_x + (index * width_spacing)

                if "x" in node["properties"] and "y" in node["properties"]:
                    pos = {
                        "x": float(node["properties"]["x"]),
                        "y": float(node["properties"]["y"])
                    }
                else:
                    pos = {"x": x_coord, "y": y_coord}

                is_openapi = node["properties"].get("openapi_declared", False)
                is_scanned = node["properties"].get("scanned", False)
                if not is_scanned and node["label"] == "Endpoint":
                    is_scanned = any(
                        e["source"] == node["id"] or e["target"] == node["id"]
                        for e in edges_data
                        if e["type"] in ("EXPOSES", "SCAN_DETECTED", "VULNERABLE_TO")
                    )
                shadow_api = is_scanned and not is_openapi if node["label"] == "Endpoint" else False
                zombie_api = is_openapi and not is_scanned if node["label"] == "Endpoint" else False
                auth_required = node["properties"].get("auth_required", False)

                react_nodes.append({
                    "id": node["id"],
                    "type": "securityNode",
                    "position": pos,
                    "data": {
                        "label": node["properties"].get("label", node["id"]),
                        "domain": domain,
                        "owasp_id": node["properties"].get("owasp_id"),
                        "cve_id": node["properties"].get("cve_id"),
                        "severity": node["properties"].get("severity", "LOW"),
                        "cvss": node["properties"].get("cvss"),
                        "type": node["label"],
                        "description": node["properties"].get("description", ""),
                        "arn": node["properties"].get("arn"),
                        "path": node["properties"].get("path"),
                        "method": node["properties"].get("method"),
                        "openapi_declared": is_openapi,
                        "scanned": is_scanned,
                        "shadow_api": shadow_api,
                        "zombie_api": zombie_api,
                        "auth_required": auth_required,
                        # ── NEW: MITRE ATT&CK fields ──
                        "attck_tactic_id": node["properties"].get("attck_tactic_id"),
                        "attck_tactic_name": node["properties"].get("attck_tactic_name"),
                        "attck_tactic_phase": node["properties"].get("attck_tactic_phase"),
                        # ── NVD enrichment fields ──
                        "nvd_description": node["properties"].get("nvd_description"),
                        "nvd_published": node["properties"].get("nvd_published"),
                        "nvd_cwe_ids": node["properties"].get("nvd_cwe_ids"),
                    }
                })

        react_edges = []
        for edge in edges_data:
            is_highlighted = edge["id"] in highlighted_path_edges
            is_auto_linked = edge["properties"].get("auto_linked", False)

            if is_highlighted:
                style = {
                    "stroke": "#ef4444",
                    "strokeWidth": 4,
                    "strokeDasharray": "5",
                    "animation": "dash 1s linear infinite"
                }
            elif is_auto_linked:
                style = {
                    "stroke": "#6366f1",  # Indigo for auto-linked cross-domain edges
                    "strokeWidth": 1.5,
                    "strokeDasharray": "4 2"
                }
            else:
                style = {
                    "stroke": "#475569",
                    "strokeWidth": 2
                }

            react_edges.append({
                "id": edge["id"],
                "source": edge["source"],
                "target": edge["target"],
                "label": edge["type"],
                "animated": is_highlighted,
                "style": style,
                "data": {
                    "type": edge["type"],
                    "auto_linked": is_auto_linked
                }
            })

        return {
            "nodes": react_nodes,
            "edges": react_edges
        }

    # ─────────────────────────────────────────────
    # Path Finding
    # ─────────────────────────────────────────────

    def find_shortest_path(self, start_id: str, target_id: str, excluded_nodes=None, excluded_edges=None) -> list:
        if excluded_nodes is None:
            excluded_nodes = set()
        else:
            excluded_nodes = set(excluded_nodes)

        if excluded_edges is None:
            excluded_edges = set()
        else:
            excluded_edges = set(excluded_edges)

        if start_id in excluded_nodes or target_id in excluded_nodes:
            return []

        nodes_list, edges_list = self.get_nodes_and_edges(excluded_nodes, excluded_edges)

        adj: dict[str, list] = {}
        for n in nodes_list:
            adj[n["id"]] = []

        for edge in edges_list:
            src = edge["source"]
            tgt = edge["target"]
            if src in adj and tgt in adj:
                adj[src].append((tgt, edge["id"]))

        queue = deque([[start_id]])
        visited = {start_id}
        edge_parent: dict[str, tuple] = {}

        while queue:
            path = queue.popleft()
            node = path[-1]

            if node == target_id:
                curr = target_id
                edges_in_path = []
                while curr in edge_parent:
                    parent, e_id = edge_parent[curr]
                    edges_in_path.append(e_id)
                    curr = parent
                edges_in_path.reverse()
                return edges_in_path

            for neighbor, edge_id in adj.get(node, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    edge_parent[neighbor] = (node, edge_id)
                    queue.append(path + [neighbor])

        return []

    # ─────────────────────────────────────────────
    # Mock Data Seeding
    # ─────────────────────────────────────────────

    def seed_mock_data(self):
        """
        Seeds the database with a high-fidelity mock attack graph
        for the e-commerce staging environment, including ATT&CK tactic IDs.
        """
        self.clear()

        # ── LANE 1: Network & Perimeter ──
        self.add_node("n_ext_ip", "NetworkHost", {
            "label": "External Attacker IP",
            "domain": "NETWORK",
            "severity": "LOW",
            "description": "Origin of threat traffic (82.102.14.3)"
        })
        self.add_node("n_port_443", "Port", {
            "label": "Port 443 (HTTPS)",
            "domain": "NETWORK",
            "severity": "LOW",
            "cve_id": "OpenSSL-1.1",
            "description": "Standard secure web server entry point",
            "attck_tactic_id": "T1190",
            "attck_tactic_name": "Exploit Public-Facing Application",
            "attck_tactic_phase": "Initial Access",
        })
        self.add_node("n_port_22", "Port", {
            "label": "Port 22 (SSH)",
            "domain": "NETWORK",
            "severity": "CRITICAL",
            "cve_id": "CVE-2020-15778",
            "cvss": 7.8,
            "description": "Exposed SSH configuration on host gateway",
            "attck_tactic_id": "T1021.004",
            "attck_tactic_name": "Remote Services: SSH",
            "attck_tactic_phase": "Lateral Movement",
        })

        # ── LANE 2: Web & API Routing ──
        self.add_node("api_gateway", "Endpoint", {
            "label": "Kong API Gateway",
            "domain": "WEB_API",
            "severity": "LOW",
            "path": "/api/*",
            "description": "Directs routing to microservices",
            "attck_tactic_id": "T1190",
            "attck_tactic_name": "Exploit Public-Facing Application",
            "attck_tactic_phase": "Initial Access",
        })
        self.add_node("endpoint_auth", "Endpoint", {
            "label": "/api/v1/auth",
            "domain": "WEB_API",
            "severity": "MEDIUM",
            "path": "/api/v1/auth",
            "method": "POST",
            "description": "Handles authentication requests",
            "attck_tactic_id": "T1110",
            "attck_tactic_name": "Brute Force",
            "attck_tactic_phase": "Credential Access",
        })
        self.add_node("endpoint_invoice", "Endpoint", {
            "label": "/api/v1/invoice/debug",
            "domain": "WEB_API",
            "severity": "HIGH",
            "path": "/api/v1/invoice/debug",
            "method": "GET",
            "description": "Developer utility endpoint left exposed",
            "attck_tactic_id": "T1190",
            "attck_tactic_name": "Exploit Public-Facing Application",
            "attck_tactic_phase": "Initial Access",
        })

        # ── LANE 3: Code & Logical Application ──
        self.add_node("code_sqli", "Vulnerability", {
            "label": "SQL Injection (CWE-89)",
            "domain": "LOGICAL",
            "severity": "CRITICAL",
            "owasp_id": "OWASP-A03",
            "cvss": 9.4,
            "description": "Direct parameter interpolation in SQL query execution block",
            "attck_tactic_id": "T1190",
            "attck_tactic_name": "Exploit Public-Facing Application",
            "attck_tactic_phase": "Initial Access",
        })
        self.add_node("code_bola", "Vulnerability", {
            "label": "BOLA (API1:2023)",
            "domain": "LOGICAL",
            "severity": "HIGH",
            "owasp_id": "OWASP-API-1",
            "cvss": 8.1,
            "description": "Broken Object Level Authorization in customer invoice endpoint",
            "attck_tactic_id": "T1078",
            "attck_tactic_name": "Valid Accounts",
            "attck_tactic_phase": "Initial Access",
        })
        self.add_node("code_ssrf", "Vulnerability", {
            "label": "SSRF (CWE-918)",
            "domain": "LOGICAL",
            "severity": "MEDIUM",
            "owasp_id": "OWASP-A10",
            "cvss": 6.5,
            "description": "Server Side Request Forgery on PDF generation module",
            "attck_tactic_id": "T1090",
            "attck_tactic_name": "Proxy",
            "attck_tactic_phase": "Command and Control",
        })

        # ── LANE 4: Infrastructure & Identity ──
        self.add_node("iam_reader", "IAMRole", {
            "label": "api-invoice-reader",
            "domain": "INFRA",
            "severity": "HIGH",
            "arn": "arn:aws:iam::123456789012:role/api-invoice-reader",
            "description": "IAM Role attached to the invoice microservice container",
            "attck_tactic_id": "T1078",
            "attck_tactic_name": "Valid Accounts",
            "attck_tactic_phase": "Defense Evasion",
        })
        self.add_node("s3_invoices", "CloudAsset", {
            "label": "S3: customer-invoices",
            "domain": "INFRA",
            "severity": "CRITICAL",
            "arn": "arn:aws:s3:::customer-invoices",
            "description": "Private bucket storing customer sensitive invoice PDFs",
            "attck_tactic_id": "T1530",
            "attck_tactic_name": "Data from Cloud Storage",
            "attck_tactic_phase": "Collection",
        })
        self.add_node("ad_domain_ctrl", "CloudAsset", {
            "label": "Domain Controller (DC1)",
            "domain": "INFRA",
            "severity": "CRITICAL",
            "description": "Corporate Active Directory Domain Controller (10.10.20.5)",
            "attck_tactic_id": "T1484",
            "attck_tactic_name": "Domain Policy Modification",
            "attck_tactic_phase": "Defense Evasion",
        })

        # ── Relationships ──
        self.add_edge("n_ext_ip", "n_port_443", "SCAN_DETECTED")
        self.add_edge("n_ext_ip", "n_port_22", "EXPLOIT_SSH")
        self.add_edge("n_port_443", "api_gateway", "ROUTED_TO")
        self.add_edge("api_gateway", "endpoint_auth", "DISPATCHES")
        self.add_edge("api_gateway", "endpoint_invoice", "DISPATCHES")
        self.add_edge("endpoint_invoice", "code_sqli", "EXPOSES")
        self.add_edge("endpoint_invoice", "code_bola", "EXPOSES")
        self.add_edge("n_port_22", "code_ssrf", "CONNECTS_TO")
        self.add_edge("code_sqli", "iam_reader", "COMPROMISES_CREDENTIALS_OF")
        self.add_edge("code_bola", "s3_invoices", "EXPOSES_DATA_OF")
        self.add_edge("iam_reader", "s3_invoices", "HAS_ACCESS_TO")
        self.add_edge("iam_reader", "ad_domain_ctrl", "PRIVILEGED_ACCESS")

        logger.info("Successfully seeded mock attack path data with ATT&CK IDs.")


# ─────────────────────────────────────────────
# Utility helpers
# ─────────────────────────────────────────────

_IP_PATTERN = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
_HOST_PATTERN = re.compile(r'\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+)\b')


def _extract_ips_and_hosts(text: str) -> list[str]:
    """Extracts IPv4 addresses and hostnames from a text string."""
    found = []
    for m in _IP_PATTERN.finditer(text):
        ip = m.group(1)
        # Filter out obviously invalid IPs
        parts = [int(p) for p in ip.split(".")]
        if all(0 <= p <= 255 for p in parts) and ip not in ("0.0.0.0", "255.255.255.255"):
            found.append(ip)
    for m in _HOST_PATTERN.finditer(text):
        host = m.group(1).lower()
        if "." in host and not host[0].isdigit():
            found.append(host)
    return list(set(found))


# Singleton store instance
store = GraphStore()
