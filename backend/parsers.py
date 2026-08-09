import xml.etree.ElementTree as ET
import json
import logging
from pathlib import Path

logger = logging.getLogger("optimus.parsers")

# ─────────────────────────────────────────────
# MITRE ATT&CK Mapping Tables (loaded from JSON data file)
# ─────────────────────────────────────────────

_ATTCK_DATA_FILE = Path(__file__).parent / "data" / "attck_mappings.json"

# Explicit UNMAPPED state for findings with no ATT&CK mapping
UNMAPPED_TACTIC = {
    "tactic_id": "UNMAPPED",
    "tactic_name": "No ATT&CK Mapping",
    "tactic_phase": "Unknown",
}


def _load_attck_mappings() -> tuple[dict, dict, dict, dict]:
    """Loads ATT&CK mapping tables from the JSON data file."""
    try:
        with open(_ATTCK_DATA_FILE, "r") as f:
            data = json.load(f)
        owasp = data.get("owasp_to_attck", {})
        cwe = data.get("cwe_to_attck", {})
        service = data.get("service_to_attck", {})
        ad_edge = data.get("ad_edge_to_attck", {})
        logger.info(
            f"Loaded ATT&CK mappings: {len(owasp)} OWASP, {len(cwe)} CWE, "
            f"{len(service)} service, {len(ad_edge)} AD edge mappings"
        )
        return owasp, cwe, service, ad_edge
    except FileNotFoundError:
        logger.warning(f"ATT&CK mappings file not found at {_ATTCK_DATA_FILE}, using empty tables")
        return {}, {}, {}, {}
    except Exception as e:
        logger.error(f"Failed to load ATT&CK mappings: {e}")
        return {}, {}, {}, {}


OWASP_TO_ATTCK, CWE_TO_ATTCK, SERVICE_TO_ATTCK, AD_EDGE_TO_ATTCK = _load_attck_mappings()


def resolve_attck_tactic(
    owasp_id: str | None = None,
    cwe: str | int | None = None,
    service: str | None = None
) -> dict:
    """
    Resolves the best ATT&CK tactic match from OWASP tag, CWE, or service name.
    Returns a dict with tactic_id, tactic_name, tactic_phase.
    Returns UNMAPPED_TACTIC if no mapping is found (never returns empty dict).
    """
    # Priority 1: OWASP tag (most specific for web/API vulns)
    if owasp_id:
        key = owasp_id.upper().strip()
        if key in OWASP_TO_ATTCK:
            return OWASP_TO_ATTCK[key]

    # Priority 2: CWE ID
    if cwe:
        cwe_str = f"CWE-{cwe}" if isinstance(cwe, int) else str(cwe).upper().strip()
        if not cwe_str.startswith("CWE-"):
            cwe_str = f"CWE-{cwe_str}"
        if cwe_str in CWE_TO_ATTCK:
            return CWE_TO_ATTCK[cwe_str]

    # Priority 3: Service name (for network nodes)
    if service:
        svc_key = service.lower().strip()
        if svc_key in SERVICE_TO_ATTCK:
            return SERVICE_TO_ATTCK[svc_key]

    return dict(UNMAPPED_TACTIC)


def resolve_ad_edge_tactic(edge_type: str) -> dict:
    """Resolves ATT&CK tactic for an Active Directory relationship type."""
    if edge_type in AD_EDGE_TO_ATTCK:
        return AD_EDGE_TO_ATTCK[edge_type]
    return dict(UNMAPPED_TACTIC)


# ─────────────────────────────────────────────
# Parser Functions
# ─────────────────────────────────────────────

def parse_nmap_xml(xml_content: str):
    """
    Parses Nmap XML output.
    Returns a list of dictionaries representing hosts and their open ports.
    """
    hosts_data = []
    try:
        root = ET.fromstring(xml_content)
        for host in root.findall(".//host"):
            status = host.find("status")
            if status is not None and status.attrib.get("state") != "up":
                continue
            
            addresses = {}
            for addr in host.findall("address"):
                addr_type = addr.attrib.get("addrtype")
                addresses[addr_type] = addr.attrib.get("addr")
            
            ip = addresses.get("ipv4") or addresses.get("ipv6") or "unknown"
            
            ports = []
            ports_elem = host.find("ports")
            if ports_elem is not None:
                for port in ports_elem.findall("port"):
                    state = port.find("state")
                    if state is not None and state.attrib.get("state") == "open":
                        port_id = int(port.attrib.get("portid", 0))
                        protocol = port.attrib.get("protocol", "tcp")
                        
                        service_elem = port.find("service")
                        service_name = ""
                        product = ""
                        version = ""
                        if service_elem is not None:
                            service_name = service_elem.attrib.get("name", "")
                            product = service_elem.attrib.get("product", "")
                            version = service_elem.attrib.get("version", "")

                        attck = resolve_attck_tactic(service=service_name)
                            
                        ports.append({
                            "port": port_id,
                            "protocol": protocol,
                            "service": service_name,
                            "product": product,
                            "version": version,
                            "attck_tactic_id": attck.get("tactic_id"),
                            "attck_tactic_name": attck.get("tactic_name"),
                            "attck_tactic_phase": attck.get("tactic_phase"),
                        })
            
            hosts_data.append({
                "ip": ip,
                "ports": ports
            })
    except Exception as e:
        logger.error(f"Failed to parse Nmap XML: {e}")
        raise ValueError(f"Invalid Nmap XML format: {e}")
        
    return hosts_data


def parse_nessus_xml(xml_content: str):
    """
    Parses Nessus XML (v2) output.
    Returns a list of vulnerabilities with their host information.
    """
    vulns = []
    try:
        root = ET.fromstring(xml_content)
        for host in root.findall(".//ReportHost"):
            host_name = host.attrib.get("name", "unknown")
            
            for item in host.findall(".//ReportItem"):
                severity_val = int(item.attrib.get("severity", 0))
                severity_map = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
                severity = severity_map.get(severity_val, "INFO")
                
                port = int(item.attrib.get("port", 0))
                svc_name = item.attrib.get("svc_name", "")
                protocol = item.attrib.get("protocol", "tcp")
                plugin_name = item.attrib.get("pluginName", "")
                
                cves = [c.text for c in item.findall("cve") if c.text]
                cvss_elem = item.find("cvss_base_score")
                cvss = float(cvss_elem.text) if cvss_elem is not None and cvss_elem.text else None
                
                description_elem = item.find("description")
                description = description_elem.text if description_elem is not None else ""

                attck = resolve_attck_tactic(service=svc_name)
                
                vulns.append({
                    "host": host_name,
                    "port": port,
                    "service": svc_name,
                    "protocol": protocol,
                    "title": plugin_name,
                    "severity": severity,
                    "cvss": cvss,
                    "cves": cves,
                    "description": description,
                    "attck_tactic_id": attck.get("tactic_id"),
                    "attck_tactic_name": attck.get("tactic_name"),
                    "attck_tactic_phase": attck.get("tactic_phase"),
                })
    except Exception as e:
        logger.error(f"Failed to parse Nessus XML: {e}")
        raise ValueError(f"Invalid Nessus XML format: {e}")
        
    return vulns


def parse_burp_xml(xml_content: str):
    """
    Parses Burp Suite XML output.
    Returns a list of issues found.
    """
    issues = []
    try:
        root = ET.fromstring(xml_content)
        for issue in root.findall(".//issue"):
            host_elem = issue.find("host")
            host_ip = host_elem.attrib.get("ip", "") if host_elem is not None else ""
            host_name = host_elem.text if host_elem is not None else ""
            
            path = issue.find("path").text if issue.find("path") is not None else ""
            name = issue.find("name").text if issue.find("name") is not None else ""
            severity = (issue.find("severity").text or "INFO").upper()
            confidence = issue.find("confidence").text if issue.find("confidence") is not None else ""
            
            cwe_elem = issue.find("cwe")
            cwe = int(cwe_elem.text) if cwe_elem is not None and cwe_elem.text else None

            # Infer OWASP category from vuln name keywords
            owasp_id = _infer_owasp_from_name(name)
            attck = resolve_attck_tactic(owasp_id=owasp_id, cwe=cwe)
            
            issues.append({
                "host_ip": host_ip,
                "host_name": host_name,
                "path": path,
                "name": name,
                "severity": severity,
                "confidence": confidence,
                "cwe": cwe,
                "owasp_id": owasp_id,
                "attck_tactic_id": attck.get("tactic_id"),
                "attck_tactic_name": attck.get("tactic_name"),
                "attck_tactic_phase": attck.get("tactic_phase"),
            })
    except Exception as e:
        logger.error(f"Failed to parse Burp XML: {e}")
        raise ValueError(f"Invalid Burp XML format: {e}")
        
    return issues


def parse_semgrep_sarif(sarif_content: str):
    """
    Parses Semgrep/SARIF JSON output.
    Returns a list of code vulnerabilities.
    """
    vulns = []
    try:
        data = json.loads(sarif_content)
        runs = data.get("runs", [])
        for run in runs:
            results = run.get("results", [])
            for result in results:
                rule_id = result.get("ruleId", "")
                message = result.get("message", {}).get("text", "")
                level = result.get("level", "warning").upper()
                
                severity_map = {
                    "ERROR": "HIGH",
                    "WARNING": "MEDIUM",
                    "NOTE": "LOW",
                    "NONE": "INFO"
                }
                severity = severity_map.get(level, "MEDIUM")
                
                locations = result.get("locations", [])
                file_path = "unknown"
                start_line = 0
                if locations:
                    phys_loc = locations[0].get("physicalLocation", {})
                    file_path = phys_loc.get("artifactLocation", {}).get("uri", "unknown")
                    start_line = phys_loc.get("region", {}).get("startLine", 0)
                
                owasp_tag = None
                cwe_tag = None
                
                rules = run.get("tool", {}).get("driver", {}).get("rules", [])
                for rule in rules:
                    if rule.get("id") == rule_id:
                        metadata = rule.get("properties", {}).get("metadata", {})
                        cwe_list = metadata.get("cwe", [])
                        if isinstance(cwe_list, list) and cwe_list:
                            cwe_tag = cwe_list[0]
                        elif isinstance(cwe_list, str):
                            cwe_tag = cwe_list
                        
                        owasp_list = metadata.get("owasp", [])
                        if isinstance(owasp_list, list) and owasp_list:
                            owasp_tag = owasp_list[0]
                        elif isinstance(owasp_list, str):
                            owasp_tag = owasp_list
                        break

                attck = resolve_attck_tactic(owasp_id=owasp_tag, cwe=cwe_tag)
                
                vulns.append({
                    "rule_id": rule_id,
                    "message": message,
                    "severity": severity,
                    "file_path": file_path,
                    "line": start_line,
                    "owasp": owasp_tag,
                    "cwe": cwe_tag,
                    "attck_tactic_id": attck.get("tactic_id"),
                    "attck_tactic_name": attck.get("tactic_name"),
                    "attck_tactic_phase": attck.get("tactic_phase"),
                })
    except Exception as e:
        logger.error(f"Failed to parse Semgrep SARIF: {e}")
        raise ValueError(f"Invalid SARIF JSON format: {e}")
        
    return vulns


def parse_bloodhound_json(bh_content: str):
    """
    Parses BloodHound CE JSON v5 format with native edge types.
    Supports: Users, Groups, Computers, Domains, GPOs, OUs, Containers.
    Creates properly typed AD entities with native relationship types.
    """
    elements = []

    # Supported BloodHound CE relationship types
    NATIVE_EDGE_TYPES = {
        "MemberOf", "AdminTo", "HasSession", "CanRDP", "CanPSRemote",
        "ExecuteDCOM", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner",
        "ForceChangePassword", "AddMember", "ReadLAPSPassword", "ReadGMSAPassword",
        "DCSync", "GPLink", "AllowedToDelegate", "AllowedToAct", "HasSIDHistory",
        "Contains", "Owns", "TrustedBy", "SQLAdmin",
        "AZResetPassword", "AZGlobalAdmin", "AZPrivilegedRoleAdmin",
    }

    try:
        data = json.loads(bh_content)

        # Handle BloodHound CE v5 format: {"data": [...], "meta": {...}}
        if "data" in data and isinstance(data["data"], list):
            for entry in data["data"]:
                properties = entry.get("Properties", entry.get("properties", {}))
                object_id = properties.get("objectid", properties.get("ObjectIdentifier", ""))
                name = properties.get("name", properties.get("distinguishedname", "unknown"))
                label = entry.get("label", entry.get("type", "ADEntity"))

                # Map label to proper AD type
                ad_type_map = {
                    "User": "ADUser", "Group": "ADGroup", "Computer": "ADComputer",
                    "Domain": "ADDomain", "GPO": "ADGPO", "OU": "ADOU",
                    "Container": "ADContainer", "Base": "ADEntity",
                }
                node_type = ad_type_map.get(label, "ADEntity")

                # Extract members (BloodHound v4/CE format)
                members = entry.get("Members", entry.get("members", []))
                parsed_members = []
                for m in members:
                    if isinstance(m, dict):
                        parsed_members.append({
                            "object_id": m.get("ObjectIdentifier", m.get("objectid", "")),
                            "type": m.get("ObjectType", m.get("type", "Unknown")),
                        })
                    elif isinstance(m, str):
                        parsed_members.append({"object_id": m, "type": "Unknown"})

                # Extract ACEs with native types
                aces = entry.get("Aces", entry.get("aces", []))
                parsed_aces = []
                for ace in aces:
                    if isinstance(ace, dict):
                        right_name = ace.get("RightName", ace.get("right", ""))
                        principal_sid = ace.get("PrincipalSID", ace.get("principalSID", ""))
                        principal_type = ace.get("PrincipalType", ace.get("principalType", ""))
                        is_inherited = ace.get("IsInherited", ace.get("isInherited", False))

                        # Map to native BloodHound edge type
                        edge_type = right_name
                        if edge_type not in NATIVE_EDGE_TYPES:
                            edge_type = right_name  # Keep as-is for unknown types

                        attck = resolve_ad_edge_tactic(edge_type)
                        parsed_aces.append({
                            "right_name": edge_type,
                            "principal_sid": principal_sid,
                            "principal_type": principal_type,
                            "is_inherited": is_inherited,
                            "is_ace_based": True,
                            "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
                            "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
                            "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
                        })

                # Extract additional properties
                enabled = properties.get("enabled", True)
                admin_count = properties.get("admincount", False)
                has_spn = properties.get("hasspn", False)
                unconstrained = properties.get("unconstraineddelegation", False)
                pwd_never_expires = properties.get("pwdneverexpires", False)
                sensitive = properties.get("sensitive", False)
                dontreqpreauth = properties.get("dontreqpreauth", False)

                elements.append({
                    "name": name,
                    "type": node_type,
                    "object_id": object_id,
                    "label": label,
                    "members": parsed_members,
                    "aces": parsed_aces,
                    "properties": {
                        "enabled": enabled,
                        "admin_count": admin_count,
                        "has_spn": has_spn,
                        "unconstrained_delegation": unconstrained,
                        "pwd_never_expires": pwd_never_expires,
                        "sensitive": sensitive,
                        "dont_req_preauth": dontreqpreauth,
                    }
                })

        # Handle flat array format
        elif isinstance(data, list):
            for entry in data:
                if isinstance(entry, dict):
                    name = entry.get("name", entry.get("Name", "unknown"))
                    elements.append({
                        "name": name,
                        "type": entry.get("type", entry.get("label", "ADEntity")),
                        "object_id": entry.get("objectid", entry.get("ObjectIdentifier", "")),
                        "members": entry.get("Members", entry.get("members", [])),
                        "aces": entry.get("Aces", entry.get("aces", [])),
                        "properties": {},
                    })
        elif isinstance(data, dict):
            elements = [data]

    except Exception as e:
        logger.error(f"Failed to parse BloodHound JSON: {e}")
        raise ValueError(f"Invalid BloodHound JSON format: {e}")

    return elements


def parse_openapi(content_str: str):
    """
    Parses OpenAPI Spec (JSON or YAML) and returns a list of endpoints.
    """
    import yaml
    try:
        data = json.loads(content_str)
    except Exception:
        try:
            data = yaml.safe_load(content_str)
        except Exception as e:
            raise ValueError(f"Invalid OpenAPI JSON/YAML: {e}")

    if not isinstance(data, dict) or "paths" not in data:
        raise ValueError("Invalid OpenAPI format: 'paths' root element missing")

    endpoints = []
    global_security = data.get("security", [])
    
    for path, path_item in data.get("paths", {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, op in path_item.items():
            if method.lower() not in ("get", "post", "put", "delete", "patch", "options", "head"):
                continue
            
            summary = op.get("summary", "")
            description = op.get("description", "")
            
            op_security = op.get("security", None)
            auth_required = False
            if op_security is not None:
                auth_required = len(op_security) > 0
            else:
                auth_required = len(global_security) > 0

            endpoints.append({
                "path": path,
                "method": method.upper(),
                "summary": summary,
                "description": description,
                "auth_required": auth_required
            })
            
    return endpoints


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _infer_owasp_from_name(name: str) -> str | None:
    """Infers an OWASP category from a vulnerability name string."""
    n = name.lower()
    if any(k in n for k in ["sql", "injection", "ldap inj", "xpath", "command inj"]):
        return "OWASP-A03"
    if any(k in n for k in ["xss", "cross-site script"]):
        return "OWASP-A03"
    if any(k in n for k in ["broken access", "idor", "bola", "authorization"]):
        return "OWASP-A01"
    if any(k in n for k in ["csrf", "cross-site request"]):
        return "OWASP-A01"
    if any(k in n for k in ["sensitive data", "information disclosure", "exposed"]):
        return "OWASP-A02"
    if any(k in n for k in ["ssrf", "server-side request"]):
        return "OWASP-A10"
    if any(k in n for k in ["deserialization", "unsafe"]):
        return "OWASP-A08"
    if any(k in n for k in ["path traversal", "directory traversal", "lfi", "rfi"]):
        return "OWASP-A01"
    if any(k in n for k in ["authentication", "login", "session"]):
        return "OWASP-A07"
    return None
