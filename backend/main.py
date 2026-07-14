from fastapi import FastAPI, UploadFile, File, Form, Query, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from typing import List, Optional
from pydantic import BaseModel
import logging
import uuid
import re
import asyncio
import nmap
import os

from backend.db import store
from backend import parsers
from backend.enrichment import enrich_cve

# Configure Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("optimus.api")

app = FastAPI(title="OPTIMUS API", version="1.0.0")

# Enable CORS for frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, lock this down to frontend origin
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class RemediationRequest(BaseModel):
    excluded_nodes: List[str] = []
    excluded_edges: List[str] = []
    start_node: Optional[str] = None
    target_node: Optional[str] = None

class NmapScanRequest(BaseModel):
    target: str
    scan_type: str = "fast"  # "fast", "default", "service"

async def ingest_nmap_xml_data(content_str: str) -> int:
    hosts = parsers.parse_nmap_xml(content_str)
    for host in hosts:
        host_node_id = f"host_{host['ip'].replace('.', '_')}"
        store.add_node(host_node_id, "NetworkHost", {
            "label": f"Host: {host['ip']}",
            "domain": "NETWORK",
            "severity": "LOW",
            "description": f"Scanned host IP address: {host['ip']}"
        })
        
        for port_data in host["ports"]:
            port_node_id = f"port_{host_node_id}_{port_data['port']}"
            port_label = f"Port {port_data['port']} ({port_data['service'] or 'unknown'})"
            
            # Estimate severity based on common risky ports
            severity = "LOW"
            if port_data["port"] in [21, 22, 23, 3389]:
                severity = "MEDIUM"
            
            # Look for CVEs in the banner/product/version text
            cve_id = None
            banner_text = f"{port_data['product']} {port_data['version']}"
            cve_match = re.search(r'(CVE-\d{4}-\d{4,7})', banner_text, re.IGNORECASE)
            nvd_props = {}
            if cve_match:
                cve_id = cve_match.group(1).upper()
                try:
                    enriched = await enrich_cve(cve_id)
                    if enriched:
                        nvd_props = {
                            "nvd_description": enriched.get("description", ""),
                            "nvd_published": enriched.get("published_date", ""),
                            "nvd_cwe_ids": enriched.get("cwe_ids", []),
                        }
                        cvss_score = enriched.get("cvss_v3")
                        if cvss_score:
                            port_data["cvss"] = cvss_score
                            if cvss_score >= 9.0:
                                severity = "CRITICAL"
                            elif cvss_score >= 7.0:
                                severity = "HIGH"
                            elif cvss_score >= 4.0:
                                severity = "MEDIUM"
                except Exception as e:
                    logger.error(f"Error enriching CVE {cve_id} for Nmap port {port_data['port']}: {e}")
            
            node_props = {
                "label": port_label,
                "domain": "NETWORK",
                "severity": severity,
                "description": f"Protocol: {port_data['protocol']}. Banner: {port_data['product']} {port_data['version']}",
                "attck_tactic_id": port_data.get("attck_tactic_id"),
                "attck_tactic_name": port_data.get("attck_tactic_name"),
                "attck_tactic_phase": port_data.get("attck_tactic_phase"),
            }
            if cve_id:
                node_props["cve_id"] = cve_id
            if "cvss" in port_data:
                node_props["cvss"] = port_data["cvss"]
            node_props.update(nvd_props)
            
            store.add_node(port_node_id, "Port", node_props)
            store.add_edge(host_node_id, port_node_id, "EXPOSES")
    return len(hosts)

def run_blocking_nmap(target: str, scan_args: str) -> str:
    """Executes the Nmap scan using python-nmap and returns the raw XML output."""
    nm = nmap.PortScanner()
    nm.scan(hosts=target, arguments=scan_args)
    return nm.get_nmap_last_output()

@app.post("/api/scan/nmap")
async def trigger_nmap_scan(req: NmapScanRequest):
    try:
        if req.scan_type == "fast":
            scan_args = "-F"
        elif req.scan_type == "service":
            scan_args = "-sV"
        else:
            scan_args = ""
            
        logger.info(f"Starting programmatic Nmap scan on target: {req.target} with args: {scan_args}")
        xml_output = await asyncio.to_thread(run_blocking_nmap, req.target, scan_args)
        
        if not xml_output:
            raise HTTPException(status_code=550, detail="Nmap scan returned empty output.")
            
        num_hosts = await ingest_nmap_xml_data(xml_output)
        return {
            "status": "success",
            "message": f"Successfully executed Nmap scan on {req.target}. Ingested {num_hosts} hosts."
        }
    except Exception as e:
        logger.error(f"Automated Nmap scan failed: {e}")
        raise HTTPException(status_code=500, detail=f"Nmap Scan Error: {str(e)}")

@app.get("/api/db-status")
def get_db_status():
    return {
        "connected": store.use_neo4j,
        "type": "Neo4j Graph DB" if store.use_neo4j else "In-Memory Fallback Graph"
    }

@app.post("/api/seed")
def seed_graph():
    try:
        store.seed_mock_data()
        return {"status": "success", "message": "Mock E-Commerce attack path seeded."}
    except Exception as e:
        logger.error(f"Seeding failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/clear")
def clear_graph():
    try:
        store.clear()
        return {"status": "success", "message": "Graph data cleared."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/graph")
def get_graph(
    start: Optional[str] = None,
    target: Optional[str] = None,
    excluded_nodes: Optional[str] = None,
    excluded_edges: Optional[str] = None
):
    ex_nodes = excluded_nodes.split(",") if excluded_nodes else []
    ex_edges = excluded_edges.split(",") if excluded_edges else []
    
    highlighted_edges = set()
    if start and target:
        path_edges = store.find_shortest_path(start, target, ex_nodes, ex_edges)
        highlighted_edges = set(path_edges)
        
    graph_data = store.get_react_flow_graph(ex_nodes, ex_edges, highlighted_edges)
    return {
        "nodes": graph_data["nodes"],
        "edges": graph_data["edges"],
        "shortest_path_edges": list(highlighted_edges),
        "path_found": len(highlighted_edges) > 0 if start and target else False
    }

ALLOWED_SCAN_EXTENSIONS = {
    "nmap": {".xml"},
    "nessus": {".nessus", ".xml"},
    "burp": {".xml"},
    "semgrep": {".sarif", ".json"},
    "bloodhound": {".json"},
    "openapi": {".json", ".yaml", ".yml"}
}
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB

@app.post("/api/upload")
async def upload_file(
    scan_type: str = Form(...),
    file: UploadFile = File(...)
):
    if scan_type not in ALLOWED_SCAN_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported scan type: '{scan_type}'. Allowed types: {list(ALLOWED_SCAN_EXTENSIONS.keys())}"
        )

    # Normalize filename to protect against path traversal
    filename = os.path.basename(file.filename or "")
    _, ext = os.path.splitext(filename.lower())
    if ext not in ALLOWED_SCAN_EXTENSIONS[scan_type]:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid file extension '{ext}' for scan type '{scan_type}'. Allowed extensions: {list(ALLOWED_SCAN_EXTENSIONS[scan_type])}"
        )

    # Enforce file size check using file.size before reading content
    if file.size and file.size > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=400,
            detail=f"File exceeds maximum allowed size of 10MB (size: {file.size} bytes)."
        )

    try:
        contents = await file.read()
        
        # Double check size after reading in case file.size was missing or faked
        if len(contents) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=400,
                detail="File content size exceeds the maximum allowed limit of 10MB."
            )

        try:
            content_str = contents.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail="Failed to decode file. Only UTF-8 encoded text files are supported.")

        if "\x00" in content_str:
            raise HTTPException(status_code=400, detail="Malicious input detected: Binary data/null bytes are not permitted.")

        # XML Security validation (Billion Laughs / custom entities / XXE protection)
        if ext in {".xml", ".nessus"}:
            if "<!entity" in content_str.lower():
                logger.warning(f"Blocked potential XML entity expansion / XXE attempt. Scan type: {scan_type}")
                raise HTTPException(
                    status_code=400,
                    detail="Invalid XML: Custom ENTITY declarations are not permitted for security reasons."
                )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to read file: {str(e)}")

    try:
        if scan_type == "nmap":
            num_hosts = await ingest_nmap_xml_data(content_str)
            return {"status": "success", "message": f"Successfully parsed Nmap scan. Loaded {num_hosts} hosts."}
            
        elif scan_type == "nessus":
            vulns = parsers.parse_nessus_xml(content_str)
            for vuln in vulns:
                host_node_id = f"host_{vuln['host'].replace('.', '_')}"
                store.add_node(host_node_id, "NetworkHost", {
                    "label": f"Host: {vuln['host']}",
                    "domain": "NETWORK",
                    "severity": "LOW",
                    "description": f"Network address: {vuln['host']}"
                })
                
                vuln_node_id = f"vuln_{uuid.uuid4().hex[:8]}"
                cve_id = vuln["cves"][0] if vuln["cves"] else None
                
                nvd_props = {}
                if cve_id:
                    try:
                        enriched = await enrich_cve(cve_id)
                        if enriched:
                            nvd_props = {
                                "nvd_description": enriched.get("description", ""),
                                "nvd_published": enriched.get("published_date", ""),
                                "nvd_cwe_ids": enriched.get("cwe_ids", []),
                            }
                            if enriched.get("cvss_v3") is not None:
                                vuln["cvss"] = enriched.get("cvss_v3")
                    except Exception as e:
                        logger.error(f"Error enriching CVE {cve_id} for Nessus vuln {vuln['title']}: {e}")
                
                node_props = {
                    "label": vuln["title"],
                    "domain": "NETWORK",
                    "severity": vuln["severity"],
                    "cvss": vuln["cvss"],
                    "cve_id": cve_id,
                    "description": vuln["description"],
                    "attck_tactic_id": vuln.get("attck_tactic_id"),
                    "attck_tactic_name": vuln.get("attck_tactic_name"),
                    "attck_tactic_phase": vuln.get("attck_tactic_phase"),
                }
                node_props.update(nvd_props)
                
                store.add_node(vuln_node_id, "Vulnerability", node_props)
                store.add_edge(host_node_id, vuln_node_id, "VULNERABLE_TO")
            return {"status": "success", "message": f"Successfully parsed Nessus scan. Loaded {len(vulns)} vulnerability findings."}
            
        elif scan_type == "burp":
            issues = parsers.parse_burp_xml(content_str)
            for issue in issues:
                host_slug = (issue["host_ip"] or issue["host_name"] or "web").replace(".", "_").replace(":", "_")
                endpoint_id = f"ep_{host_slug}_{issue['path'].replace('/', '_')}"
                
                store.add_node(endpoint_id, "Endpoint", {
                    "label": issue["path"],
                    "domain": "WEB_API",
                    "severity": "LOW",
                    "path": issue["path"],
                    "description": f"Web API Endpoint hosted at {issue['host_name']}",
                    "scanned": True
                })
                
                vuln_id = f"burpvuln_{uuid.uuid4().hex[:8]}"
                store.add_node(vuln_id, "Vulnerability", {
                    "label": issue["name"],
                    "domain": "LOGICAL",
                    "severity": issue["severity"],
                    "owasp_id": issue["owasp_id"] or ("OWASP-A03" if "inject" in issue["name"].lower() else "OWASP-A01"),
                    "description": f"Confidence: {issue['confidence']}. CWE ID: {issue['cwe']}",
                    "attck_tactic_id": issue.get("attck_tactic_id"),
                    "attck_tactic_name": issue.get("attck_tactic_name"),
                    "attck_tactic_phase": issue.get("attck_tactic_phase"),
                })
                
                store.add_edge(endpoint_id, vuln_id, "EXPOSES")
            return {"status": "success", "message": f"Successfully parsed Burp Suite scan. Loaded {len(issues)} web issues."}
            
        elif scan_type == "openapi":
            endpoints = parsers.parse_openapi(content_str)
            for ep in endpoints:
                path_slug = ep["path"].replace("/", "_")
                endpoint_id = f"ep_web_{path_slug}"
                
                store.add_node(endpoint_id, "Endpoint", {
                    "label": ep["path"],
                    "domain": "WEB_API",
                    "severity": "LOW",
                    "path": ep["path"],
                    "method": ep["method"],
                    "description": ep["description"] or ep["summary"] or f"API Endpoint: {ep['method']} {ep['path']}",
                    "auth_required": ep["auth_required"],
                    "openapi_declared": True
                })
            return {"status": "success", "message": f"Successfully parsed OpenAPI schema. Ingested {len(endpoints)} declared endpoints."}
            
        elif scan_type == "semgrep":
            vulns = parsers.parse_semgrep_sarif(content_str)
            for vuln in vulns:
                vuln_id = f"codevuln_{uuid.uuid4().hex[:8]}"
                store.add_node(vuln_id, "CodeVulnerability", {
                    "label": vuln["rule_id"].split(".")[-1],
                    "domain": "LOGICAL",
                    "severity": vuln["severity"],
                    "owasp_id": vuln["owasp"] or "OWASP-A03",
                    "description": f"File: {vuln['file_path']} (Line {vuln['line']}). Message: {vuln['message']}",
                    "attck_tactic_id": vuln.get("attck_tactic_id"),
                    "attck_tactic_name": vuln.get("attck_tactic_name"),
                    "attck_tactic_phase": vuln.get("attck_tactic_phase"),
                })
            return {"status": "success", "message": f"Successfully parsed Semgrep SARIF. Loaded {len(vulns)} code findings."}
            
        elif scan_type == "bloodhound":
            elements = parsers.parse_bloodhound_json(content_str)
            for el in elements:
                slug = el["name"].replace("@", "_").replace(".", "_")
                node_id = f"ad_{slug}"
                
                store.add_node(node_id, el["type"], {
                    "label": el["name"],
                    "domain": "INFRA",
                    "severity": "HIGH" if el["type"] in ["Computer", "DomainController"] else "MEDIUM",
                    "description": f"Active Directory node of type {el['type']}"
                })
                
                for member in el.get("members", []):
                    m_slug = member.replace("@", "_").replace(".", "_")
                    m_id = f"ad_{m_slug}"
                    store.add_node(m_id, "ADUser", {
                        "label": member,
                        "domain": "INFRA",
                        "severity": "LOW"
                    })
                    store.add_edge(m_id, node_id, "MEMBER_OF")
            return {"status": "success", "message": f"Successfully parsed BloodHound data. Loaded {len(elements)} AD nodes."}
            
        else:
            raise HTTPException(status_code=400, detail=f"Unsupported scan type: {scan_type}")
            
    except ValueError as ve:
        logger.warning(f"Validation/Parsing error during ingestion: {ve}")
        raise HTTPException(status_code=400, detail=f"Invalid file format: {str(ve)}")
    except Exception as e:
        logger.error(f"Failed to ingest file: {e}")
        raise HTTPException(status_code=500, detail=f"Ingestion Error: {str(e)}")

@app.post("/api/simulate-remediation")
def simulate_remediation(req: RemediationRequest):
    ex_nodes = req.excluded_nodes
    ex_edges = req.excluded_edges
    
    # Recompute shortest path under simulated exclusion conditions
    path_edges = []
    path_found = False
    if req.start_node and req.target_node:
        path_edges = store.find_shortest_path(req.start_node, req.target_node, ex_nodes, ex_edges)
        path_found = len(path_edges) > 0
        
    # Get updated graph representation
    graph_data = store.get_react_flow_graph(ex_nodes, ex_edges, set(path_edges))
    
    # Calculate Remediation Priorities: Rank nodes based on their connection reduction impact.
    # The impact measures how many incoming/outgoing paths are severed if the node is patched.
    nodes_list, edges_list = store.get_nodes_and_edges(ex_nodes, ex_edges)
    
    # Compute simple degree centrality (number of connected active edges) for active nodes
    degrees = {}
    for n in nodes_list:
        degrees[n["id"]] = 0
        
    for edge in edges_list:
        src = edge["source"]
        tgt = edge["target"]
        if src in degrees:
            degrees[src] += 1
        if tgt in degrees:
            degrees[tgt] += 1
            
    # Highlight top targets to remediate (excluding start/target nodes themselves if possible)
    priorities = []
    ranked_nodes = sorted(degrees.items(), key=lambda x: x[1], reverse=True)
    
    rank = 1
    for n_id, degree in ranked_nodes:
        if degree < 1:
            continue
        if req.start_node and n_id == req.start_node:
            continue
        if req.target_node and n_id == req.target_node:
            continue
            
        node_info = store.mem_nodes.get(n_id)
        if node_info:
            label = node_info["properties"].get("label", n_id)
            domain = node_info["properties"].get("domain", "NETWORK")
            severity = node_info["properties"].get("severity", "LOW")
            
            # Formulate actionable advice based on severity and node type
            advise = "Restrict access controls."
            if domain == "LOGICAL":
                advise = f"Apply security patches, input sanitization or parameter validations to neutralize CVE/OWASP vulnerability."
            elif domain == "WEB_API":
                advise = f"Apply authentication headers or rate-limiters. Require RBAC validations."
            elif domain == "INFRA":
                advise = f"Enforce principle of least privilege. Check AWS IAM policies and AD permissions."
                
            priorities.append({
                "rank": rank,
                "node_id": n_id,
                "label": label,
                "domain": domain,
                "severity": severity,
                "impact": f"Connected to {degree} active exploit channels in the current posture.",
                "remediation_action": advise
            })
            rank += 1
            if rank > 5: # Limit list of top recommendations
                break
                
    return {
        "nodes": graph_data["nodes"],
        "edges": graph_data["edges"],
        "shortest_path_edges": path_edges,
        "path_found": path_found,
        "remediation_priorities": priorities
    }

@app.get("/api/enrich/{cve_id}")
async def get_enrich_cve(cve_id: str):
    data = await enrich_cve(cve_id)
    if not data:
        raise HTTPException(status_code=404, detail="CVE not found or enrichment failed")
    return data

@app.post("/api/link")
def trigger_cross_domain_linking():
    try:
        edges_created = store.run_cross_domain_linker()
        return {
            "status": "success",
            "message": f"Cross-domain linking complete. Created {edges_created} new relationships.",
            "edges_created": edges_created
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/db-reconnect")
def db_reconnect():
    try:
        success = store.reconnect()
        return {
            "status": "success" if success else "failed",
            "connected": success,
            "message": "Reconnected to Neo4j successfully." if success else "Failed to connect to Neo4j. Operating in in-memory mode."
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/export/sarif")
def export_sarif():
    try:
        nodes_list, _ = store.get_nodes_and_edges()
        
        rules = []
        results = []
        
        def map_severity(sev):
            s = str(sev).upper()
            if s in ("CRITICAL", "HIGH"):
                return "error"
            elif s == "MEDIUM":
                return "warning"
            else:
                return "note"
        
        for node in nodes_list:
            props = node.get("properties", {})
            label = props.get("label", node.get("id"))
            domain = props.get("domain", "")
            
            if node.get("label") in ("Vulnerability", "CodeVulnerability"):
                rule_id = props.get("cve_id") or props.get("owasp_id") or node.get("id")
                
                desc = props.get("description", "")
                nvd_desc = props.get("nvd_description")
                if nvd_desc:
                    desc += f" (NVD: {nvd_desc})"
                
                level = map_severity(props.get("severity", "LOW"))
                
                uri = props.get("file_path") or props.get("path") or f"optimus://{domain.lower()}/{node.get('id')}"
                location = {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": uri
                        }
                    }
                }
                
                if "line" in props:
                    try:
                        location["physicalLocation"]["region"] = {
                            "startLine": int(props["line"])
                        }
                    except (ValueError, TypeError):
                        pass
                
                results.append({
                    "ruleId": rule_id,
                    "message": {
                        "text": f"{label}: {desc}"
                    },
                    "level": level,
                    "locations": [location]
                })
                
                rules.append({
                    "id": rule_id,
                    "shortDescription": {
                        "text": label
                    },
                    "fullDescription": {
                        "text": desc
                    }
                })
                
        sarif_data = {
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "OPTIMUS Attack Path Analyzer",
                            "version": "1.0.0",
                            "rules": rules
                        }
                    },
                    "results": results
                }
            ]
        }
        
        return JSONResponse(
            content=sarif_data,
            headers={
                "Content-Disposition": "attachment; filename=optimus-findings.sarif"
            }
        )
    except Exception as e:
        logger.error(f"SARIF export failed: {e}")
        raise HTTPException(status_code=500, detail=f"Export failed: {str(e)}")

class JwtCheckRequest(BaseModel):
    token: str

@app.get("/api/active-check/headers")
async def check_security_headers(url: str = Query(..., description="Target URL to check security headers")):
    import httpx
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "http://" + url
        
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(url, follow_redirects=True)
            headers = response.headers
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to reach URL {url}: {str(e)}")
        
    findings = []
    risk = "LOW"
    
    cors_origin = headers.get("access-control-allow-origin")
    cors_creds = headers.get("access-control-allow-credentials")
    if cors_origin == "*" and cors_creds == "true":
        findings.append({
            "header": "Access-Control-Allow-Origin",
            "status": "Vulnerable",
            "risk": "HIGH",
            "description": "Wildcard CORS origin combined with credentials allows unauthorized cross-origin requests.",
            "remediation": "Restrict Access-Control-Allow-Origin to specific trusted origins instead of wildcard '*' when credentials are enabled."
        })
        risk = "HIGH"
    
    sec_headers = {
        "Content-Security-Policy": ("Medium/High", "Protects against XSS, clickjacking, and data injection attacks.", "Implement a robust Content-Security-Policy header outlining trusted sources."),
        "Strict-Transport-Security": ("Medium", "Enforces HTTPS connections.", "Add the 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header."),
        "X-Content-Type-Options": ("Low", "Prevents MIME-type sniffing.", "Add the 'X-Content-Type-Options: nosniff' header."),
        "X-Frame-Options": ("Medium", "Protects against Clickjacking attacks.", "Add the 'X-Frame-Options: SAMEORIGIN' or 'DENY' header, or use CSP frame-ancestors."),
        "Referrer-Policy": ("Low", "Controls how much referrer information is shared.", "Add the 'Referrer-Policy: strict-origin-when-cross-origin' header.")
    }
    
    for name, (level, desc, rem) in sec_headers.items():
        if name.lower() not in [k.lower() for k in headers.keys()]:
            findings.append({
                "header": name,
                "status": "Missing",
                "risk": level.split("/")[-1].upper(),
                "description": desc,
                "remediation": rem
            })
            if risk != "HIGH" and "HIGH" in level.upper():
                risk = "HIGH"
            elif risk == "LOW" and "MEDIUM" in level.upper():
                risk = "MEDIUM"
                
    return {
        "url": url,
        "status_code": response.status_code,
        "risk_level": risk,
        "findings": findings,
        "headers_present": list(headers.keys())
    }

@app.post("/api/active-check/jwt")
def check_jwt(req: JwtCheckRequest):
    token = req.token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=400, detail="Invalid JWT token structure. A JWT must consist of three parts separated by dots.")
        
    import base64
    import json
    
    def safe_b64decode(s: str) -> dict:
        try:
            s = s.replace("-", "+").replace("_", "/")
            padded = s + "=" * (4 - len(s) % 4)
            decoded = base64.b64decode(padded)
            return json.loads(decoded.decode("utf-8"))
        except Exception as e:
            raise ValueError(f"Failed to decode segment: {str(e)}")
            
    try:
        header = safe_b64decode(parts[0])
        payload = safe_b64decode(parts[1])
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse JWT payload/header: {str(e)}")
        
    findings = []
    risk = "LOW"
    
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        findings.append({
            "test": "Algorithm Check",
            "status": "Vulnerable",
            "risk": "CRITICAL",
            "description": "The token uses 'none' algorithm. This allows an attacker to forge tokens by removing the signature and changing the payload.",
            "remediation": "Configure your JWT library to reject tokens using the 'none' algorithm and enforce signature verification."
        })
        risk = "CRITICAL"
        
    if alg.startswith("hs"):
        findings.append({
            "test": "Signature Algorithm",
            "status": "Warning",
            "risk": "MEDIUM",
            "description": "Symmetric HS256/HS384/HS512 algorithm is used. The signature is signed with a shared secret, which is vulnerable to brute-force attacks if weak.",
            "remediation": "Ensure the shared secret is at least 256 bits long and cryptographically random, or migrate to asymmetric RS256/ES256."
        })
        if risk not in ("CRITICAL", "HIGH"):
            risk = "MEDIUM"
            
    exp = payload.get("exp")
    if exp is None:
        findings.append({
            "test": "Expiration (exp) Claim",
            "status": "Vulnerable",
            "risk": "HIGH",
            "description": "The token does not have an expiration ('exp') claim. Once issued, this token will remain valid forever if not manually blacklisted.",
            "remediation": "Always include an 'exp' claim in JWT payloads and set short lifespans (e.g., 15 minutes to 1 hour)."
        })
        if risk != "CRITICAL":
            risk = "HIGH"
    else:
        import time
        now = time.time()
        try:
            exp_val = float(exp)
            if exp_val < now:
                findings.append({
                    "test": "Token Status",
                    "status": "Expired",
                    "risk": "INFO",
                    "description": f"The token has already expired at timestamp {exp_val}.",
                    "remediation": "Renew the token via auth flow."
                })
            elif exp_val - now > 31536000:
                findings.append({
                    "test": "Token Lifetime",
                    "status": "Warning",
                    "risk": "MEDIUM",
                    "description": "The token has an excessively long lifespan (over 1 year), increasing the window of exploit if compromised.",
                    "remediation": "Reduce the JWT expiration time. Implement refresh tokens for long-lived sessions."
                })
                if risk not in ("CRITICAL", "HIGH"):
                    risk = "MEDIUM"
        except Exception:
            pass
            
    sensitive_keys = ["password", "pwd", "pass", "secret", "private_key", "ssn", "credit_card", "cc"]
    leaked_keys = []
    for key in payload.keys():
        if any(sk in key.lower() for sk in sensitive_keys):
            leaked_keys.append(key)
            
    if leaked_keys:
        findings.append({
            "test": "Sensitive Claims Leakage",
            "status": "Vulnerable",
            "risk": "HIGH",
            "description": f"Sensitive keys detected in JWT payload: {', '.join(leaked_keys)}. JWT payloads are base64-encoded and fully visible to the client.",
            "remediation": "Remove passwords, secrets, or personally identifiable information (PII) from JWT payloads. Store references/session IDs instead."
        })
        if risk != "CRITICAL":
            risk = "HIGH"
            
    return {
        "header": header,
        "payload": payload,
        "risk_level": risk,
        "findings": findings
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
