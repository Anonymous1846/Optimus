import xml.etree.ElementTree as ET
import json
import logging

logger = logging.getLogger("optimus.parsers")

# ─────────────────────────────────────────────
# MITRE ATT&CK Mapping Tables
# ─────────────────────────────────────────────

# Maps OWASP category IDs → primary ATT&CK Technique
OWASP_TO_ATTCK: dict[str, dict] = {
    # OWASP Web Top 10 (2021)
    "OWASP-A01": {"tactic_id": "T1078",  "tactic_name": "Valid Accounts",                      "tactic_phase": "Initial Access"},
    "OWASP-A02": {"tactic_id": "T1552",  "tactic_name": "Unsecured Credentials",               "tactic_phase": "Credential Access"},
    "OWASP-A03": {"tactic_id": "T1190",  "tactic_name": "Exploit Public-Facing Application",  "tactic_phase": "Initial Access"},
    "OWASP-A04": {"tactic_id": "T1548",  "tactic_name": "Abuse Elevation Control Mechanism",  "tactic_phase": "Privilege Escalation"},
    "OWASP-A05": {"tactic_id": "T1548",  "tactic_name": "Abuse Elevation Control Mechanism",  "tactic_phase": "Privilege Escalation"},
    "OWASP-A06": {"tactic_id": "T1195",  "tactic_name": "Supply Chain Compromise",             "tactic_phase": "Initial Access"},
    "OWASP-A07": {"tactic_id": "T1110",  "tactic_name": "Brute Force",                         "tactic_phase": "Credential Access"},
    "OWASP-A08": {"tactic_id": "T1059",  "tactic_name": "Command and Scripting Interpreter",  "tactic_phase": "Execution"},
    "OWASP-A09": {"tactic_id": "T1562",  "tactic_name": "Impair Defenses",                     "tactic_phase": "Defense Evasion"},
    "OWASP-A10": {"tactic_id": "T1090",  "tactic_name": "Proxy",                               "tactic_phase": "Command and Control"},
    # OWASP API Top 10 (2023)
    "OWASP-API-1":  {"tactic_id": "T1078",  "tactic_name": "Valid Accounts",                      "tactic_phase": "Initial Access"},
    "OWASP-API-2":  {"tactic_id": "T1548",  "tactic_name": "Abuse Elevation Control Mechanism",  "tactic_phase": "Privilege Escalation"},
    "OWASP-API-3":  {"tactic_id": "T1552",  "tactic_name": "Unsecured Credentials",               "tactic_phase": "Credential Access"},
    "OWASP-API-4":  {"tactic_id": "T1498",  "tactic_name": "Network Denial of Service",           "tactic_phase": "Impact"},
    "OWASP-API-5":  {"tactic_id": "T1548",  "tactic_name": "Abuse Elevation Control Mechanism",  "tactic_phase": "Privilege Escalation"},
    "OWASP-API-6":  {"tactic_id": "T1190",  "tactic_name": "Exploit Public-Facing Application",  "tactic_phase": "Initial Access"},
    "OWASP-API-7":  {"tactic_id": "T1190",  "tactic_name": "Exploit Public-Facing Application",  "tactic_phase": "Initial Access"},
    "OWASP-API-8":  {"tactic_id": "T1059",  "tactic_name": "Command and Scripting Interpreter",  "tactic_phase": "Execution"},
    "OWASP-API-9":  {"tactic_id": "T1562",  "tactic_name": "Impair Defenses",                     "tactic_phase": "Defense Evasion"},
    "OWASP-API-10": {"tactic_id": "T1078",  "tactic_name": "Valid Accounts",                      "tactic_phase": "Initial Access"},
}

# Maps CWE IDs → ATT&CK Technique (fallback when no OWASP tag)
CWE_TO_ATTCK: dict[str, dict] = {
    "CWE-89":  {"tactic_id": "T1190",  "tactic_name": "Exploit Public-Facing Application",  "tactic_phase": "Initial Access"},
    "CWE-79":  {"tactic_id": "T1059",  "tactic_name": "Command and Scripting Interpreter",  "tactic_phase": "Execution"},
    "CWE-22":  {"tactic_id": "T1083",  "tactic_name": "File and Directory Discovery",       "tactic_phase": "Discovery"},
    "CWE-78":  {"tactic_id": "T1059",  "tactic_name": "Command and Scripting Interpreter",  "tactic_phase": "Execution"},
    "CWE-918": {"tactic_id": "T1090",  "tactic_name": "Proxy",                              "tactic_phase": "Command and Control"},
    "CWE-611": {"tactic_id": "T1059",  "tactic_name": "Command and Scripting Interpreter",  "tactic_phase": "Execution"},
    "CWE-200": {"tactic_id": "T1552",  "tactic_name": "Unsecured Credentials",              "tactic_phase": "Credential Access"},
    "CWE-287": {"tactic_id": "T1110",  "tactic_name": "Brute Force",                        "tactic_phase": "Credential Access"},
    "CWE-502": {"tactic_id": "T1059",  "tactic_name": "Command and Scripting Interpreter",  "tactic_phase": "Execution"},
    "CWE-434": {"tactic_id": "T1105",  "tactic_name": "Ingress Tool Transfer",              "tactic_phase": "Command and Control"},
}

# Maps common network service names / CVE patterns → ATT&CK (for Nmap/Nessus nodes)
SERVICE_TO_ATTCK: dict[str, dict] = {
    "ssh":    {"tactic_id": "T1021.004", "tactic_name": "Remote Services: SSH",             "tactic_phase": "Lateral Movement"},
    "ftp":    {"tactic_id": "T1021.002", "tactic_name": "Remote Services: SMB/FTP",         "tactic_phase": "Lateral Movement"},
    "rdp":    {"tactic_id": "T1021.001", "tactic_name": "Remote Services: RDP",             "tactic_phase": "Lateral Movement"},
    "smb":    {"tactic_id": "T1021.002", "tactic_name": "Remote Services: SMB",             "tactic_phase": "Lateral Movement"},
    "http":   {"tactic_id": "T1190",     "tactic_name": "Exploit Public-Facing Application","tactic_phase": "Initial Access"},
    "https":  {"tactic_id": "T1190",     "tactic_name": "Exploit Public-Facing Application","tactic_phase": "Initial Access"},
    "mysql":  {"tactic_id": "T1190",     "tactic_name": "Exploit Public-Facing Application","tactic_phase": "Initial Access"},
    "mssql":  {"tactic_id": "T1190",     "tactic_name": "Exploit Public-Facing Application","tactic_phase": "Initial Access"},
    "ldap":   {"tactic_id": "T1087.002", "tactic_name": "Account Discovery: Domain Account","tactic_phase": "Discovery"},
    "kerberos":{"tactic_id":"T1558.003", "tactic_name": "Steal or Forge Kerberos Tickets",  "tactic_phase": "Credential Access"},
}


def resolve_attck_tactic(
    owasp_id: str | None = None,
    cwe: str | int | None = None,
    service: str | None = None
) -> dict:
    """
    Resolves the best ATT&CK tactic match from OWASP tag, CWE, or service name.
    Returns a dict with tactic_id, tactic_name, tactic_phase (or empty dict if no match).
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

    return {}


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
    Parses Active Directory / BloodHound style JSON relationships.
    """
    elements = []
    try:
        data = json.loads(bh_content)
        if "data" in data and isinstance(data["data"], list):
            for entry in data["data"]:
                properties = entry.get("Properties", {})
                name = properties.get("name", properties.get("distinguishedname", "unknown"))
                label = entry.get("label", "ADEntity")
                members = entry.get("Members", [])
                aces = entry.get("Aces", [])
                
                elements.append({
                    "name": name,
                    "type": label,
                    "members": members,
                    "aces": aces
                })
        else:
            if isinstance(data, list):
                elements = data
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
