"""
Extended Scanner Parsers

Additional parser functions for scanner formats not covered by the core parsers:
Nikto, OpenVAS, Trivy (container/SCA), Checkov (IaC), Prowler (cloud posture), Grype (SCA).
"""

import json
import logging
import xml.etree.ElementTree as ET
from backend.parsers import resolve_attck_tactic

logger = logging.getLogger("optimus.parsers_extended")


def parse_nikto_xml(xml_content: str) -> list[dict]:
    """
    Parses Nikto XML output.
    Expected structure: <niktoscan><scandetails><item ...>...</item></scandetails></niktoscan>
    """
    findings = []
    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        raise ValueError(f"Invalid Nikto XML: {e}")

    for scan in root.findall(".//scandetails"):
        host_ip = scan.get("targetip", "")
        host_name = scan.get("targethostname", host_ip)
        port = scan.get("targetport", "80")

        for item in scan.findall("item"):
            osvdb_id = item.get("osvdbid", "")
            osvdb_link = item.get("osvdblink", "")
            method = item.get("method", "GET")

            desc_el = item.find("description")
            description = desc_el.text if desc_el is not None and desc_el.text else ""

            uri_el = item.find("uri")
            uri = uri_el.text if uri_el is not None and uri_el.text else "/"

            name_el = item.find("namelink")
            name = name_el.text if name_el is not None and name_el.text else description[:80]

            # Infer severity from OSVDB presence and description keywords
            severity = "LOW"
            desc_lower = description.lower()
            if any(kw in desc_lower for kw in ["remote code", "rce", "injection", "execute"]):
                severity = "CRITICAL"
            elif any(kw in desc_lower for kw in ["xss", "cross-site", "redirect", "disclosure"]):
                severity = "MEDIUM"
            elif any(kw in desc_lower for kw in ["directory listing", "default file", "backup"]):
                severity = "LOW"

            attck = resolve_attck_tactic(owasp_id="", cwe="", service="http")
            finding = {
                "host_ip": host_ip,
                "host_name": host_name,
                "port": port,
                "path": uri,
                "method": method,
                "name": name or description[:80],
                "description": description,
                "severity": severity,
                "osvdb_id": osvdb_id,
                "osvdb_link": osvdb_link,
                "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
                "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
                "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
            }
            findings.append(finding)

    return findings


def parse_openvas_xml(xml_content: str) -> list[dict]:
    """
    Parses OpenVAS XML report.
    Expected structure: <report><results><result>...</result></results></report>
    """
    findings = []
    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError as e:
        raise ValueError(f"Invalid OpenVAS XML: {e}")

    for result in root.findall(".//result"):
        host_el = result.find("host")
        host_ip = host_el.text.strip() if host_el is not None and host_el.text else ""

        port_el = result.find("port")
        port_str = port_el.text.strip() if port_el is not None and port_el.text else ""
        # Port format: "443/tcp"
        port = port_str.split("/")[0] if "/" in port_str else port_str

        name_el = result.find("name")
        name = name_el.text if name_el is not None and name_el.text else "Unknown"

        desc_el = result.find("description")
        description = desc_el.text if desc_el is not None and desc_el.text else ""

        threat_el = result.find("threat")
        threat = threat_el.text if threat_el is not None and threat_el.text else "Low"

        severity_map = {
            "High": "HIGH",
            "Medium": "MEDIUM",
            "Low": "LOW",
            "Log": "LOW",
            "Alarm": "CRITICAL",
        }
        severity = severity_map.get(threat, "LOW")

        # Extract CVEs from description
        import re
        cves = re.findall(r'CVE-\d{4}-\d{4,}', description)

        # CVSS from severity element
        severity_el = result.find("severity")
        cvss = None
        if severity_el is not None and severity_el.text:
            try:
                cvss = float(severity_el.text)
            except ValueError:
                pass

        nvt = result.find("nvt")
        cwe = ""
        if nvt is not None:
            refs = nvt.find("refs")
            if refs is not None:
                for ref in refs.findall("ref"):
                    ref_type = ref.get("type", "")
                    ref_id = ref.get("id", "")
                    if ref_type == "cwe":
                        cwe = f"CWE-{ref_id}" if not ref_id.startswith("CWE-") else ref_id

        service = "http" if port in ("80", "443", "8080", "8443") else ""
        attck = resolve_attck_tactic(owasp_id="", cwe=cwe, service=service)

        finding = {
            "host": host_ip,
            "port": port,
            "service": service,
            "title": name,
            "description": description,
            "severity": severity,
            "cvss": cvss,
            "cves": cves,
            "cwe": cwe,
            "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
            "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
            "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
        }
        findings.append(finding)

    return findings


def parse_trivy_json(json_content: str) -> list[dict]:
    """
    Parses Trivy JSON output (container image and filesystem scanning).
    Expected: {"Results": [{"Target": "...", "Vulnerabilities": [...]}]}
    """
    findings = []
    try:
        data = json.loads(json_content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid Trivy JSON: {e}")

    results = data.get("Results", [])
    if not results and isinstance(data, list):
        results = data

    for result in results:
        target = result.get("Target", "unknown")
        target_type = result.get("Type", "")

        for vuln in result.get("Vulnerabilities", []):
            vuln_id = vuln.get("VulnerabilityID", "")
            pkg_name = vuln.get("PkgName", "")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "")
            title = vuln.get("Title", vuln_id)
            description = vuln.get("Description", "")
            severity = vuln.get("Severity", "LOW").upper()
            cvss_score = None

            # Extract CVSS from Trivy's CVSS data
            cvss_data = vuln.get("CVSS", {})
            for source in ["nvd", "redhat", "ghsa"]:
                if source in cvss_data:
                    cvss_score = cvss_data[source].get("V3Score")
                    if cvss_score:
                        break

            # CWE IDs
            cwes = vuln.get("CweIDs", [])
            cwe = cwes[0] if cwes else ""

            attck = resolve_attck_tactic(owasp_id="", cwe=cwe, service="")

            finding = {
                "target": target,
                "target_type": target_type,
                "vuln_id": vuln_id,
                "pkg_name": pkg_name,
                "installed_version": installed,
                "fixed_version": fixed,
                "title": title,
                "description": description,
                "severity": severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "LOW",
                "cvss": cvss_score,
                "cves": [vuln_id] if vuln_id.startswith("CVE-") else [],
                "cwe": cwe,
                "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
                "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
                "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
            }
            findings.append(finding)

    return findings


def parse_checkov_json(json_content: str) -> list[dict]:
    """
    Parses Checkov IaC scanner JSON output.
    Expected: {"results": {"passed_checks": [...], "failed_checks": [...]}}
    or [{"results": {...}}]
    """
    findings = []
    try:
        data = json.loads(json_content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid Checkov JSON: {e}")

    # Handle array wrapper
    if isinstance(data, list):
        all_results = data
    else:
        all_results = [data]

    for entry in all_results:
        results = entry.get("results", entry)
        failed = results.get("failed_checks", [])

        for check in failed:
            check_id = check.get("check_id", "")
            check_name = check.get("check", check.get("name", ""))
            check_result = check.get("check_result", {})
            result_status = check_result.get("result", "FAILED") if isinstance(check_result, dict) else "FAILED"

            file_path = check.get("file_path", "")
            resource = check.get("resource", "")
            guideline = check.get("guideline", "")

            # Severity from Checkov
            severity = check.get("severity", "MEDIUM")
            if isinstance(severity, str):
                severity = severity.upper()
                if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                    severity = "MEDIUM"

            # Map common IaC misconfigurations
            attck = resolve_attck_tactic(owasp_id="", cwe="", service="")

            finding = {
                "check_id": check_id,
                "title": check_name,
                "description": f"{check_name}. Resource: {resource}",
                "severity": severity,
                "file_path": file_path,
                "resource": resource,
                "guideline": guideline,
                "result": result_status,
                "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
                "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
                "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
            }
            findings.append(finding)

    return findings


def parse_prowler_json(json_content: str) -> list[dict]:
    """
    Parses Prowler cloud security posture assessment JSON output.
    Expected: Array of check results or {"findings": [...]}
    """
    findings = []
    try:
        data = json.loads(json_content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid Prowler JSON: {e}")

    if isinstance(data, dict):
        items = data.get("findings", data.get("results", [data]))
    elif isinstance(data, list):
        items = data
    else:
        items = [data]

    for item in items:
        status = item.get("status", item.get("Status", ""))
        if status.upper() in ("PASS", "INFO"):
            continue

        check_id = item.get("check_id", item.get("CheckID", ""))
        check_title = item.get("check_title", item.get("CheckTitle", ""))
        service = item.get("service_name", item.get("ServiceName", ""))
        region = item.get("region", item.get("Region", ""))
        resource_arn = item.get("resource_arn", item.get("ResourceArn", ""))
        resource_id = item.get("resource_id", item.get("ResourceId", ""))
        status_extended = item.get("status_extended", item.get("StatusExtended", ""))
        risk = item.get("risk", item.get("Risk", ""))
        remediation_text = item.get("remediation", {})
        if isinstance(remediation_text, dict):
            remediation_text = remediation_text.get("recommendation", {}).get("text", "")

        severity = item.get("severity", item.get("Severity", "medium")).upper()
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            severity = "MEDIUM"

        attck = resolve_attck_tactic(owasp_id="", cwe="", service=service.lower())

        finding = {
            "check_id": check_id,
            "title": check_title,
            "description": status_extended or risk,
            "severity": severity,
            "service": service,
            "region": region,
            "resource_arn": resource_arn,
            "resource_id": resource_id,
            "remediation": remediation_text,
            "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
            "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
            "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
        }
        findings.append(finding)

    return findings


def parse_grype_json(json_content: str) -> list[dict]:
    """
    Parses Grype SCA scanner JSON output.
    Expected: {"matches": [{"vulnerability": {...}, "artifact": {...}}]}
    """
    findings = []
    try:
        data = json.loads(json_content)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid Grype JSON: {e}")

    matches = data.get("matches", [])

    for match in matches:
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})

        vuln_id = vuln.get("id", "")
        severity = vuln.get("severity", "Low")
        severity_map = {
            "Critical": "CRITICAL",
            "High": "HIGH",
            "Medium": "MEDIUM",
            "Low": "LOW",
            "Negligible": "LOW",
        }
        severity = severity_map.get(severity, severity.upper())
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            severity = "LOW"

        description = vuln.get("description", "")
        fix_versions = vuln.get("fix", {}).get("versions", [])
        fix_state = vuln.get("fix", {}).get("state", "")

        cvss_list = vuln.get("cvss", [])
        cvss_score = None
        for c in cvss_list:
            if c.get("version") == "3.1" or c.get("version") == "3.0":
                metrics = c.get("metrics", {})
                cvss_score = metrics.get("baseScore")
                if cvss_score:
                    break
        if not cvss_score and cvss_list:
            cvss_score = cvss_list[0].get("metrics", {}).get("baseScore")

        pkg_name = artifact.get("name", "")
        pkg_version = artifact.get("version", "")
        pkg_type = artifact.get("type", "")

        cwes = []
        for related in vuln.get("relatedVulnerabilities", []):
            for cwe_id in related.get("cwes", []):
                cwes.append(cwe_id if isinstance(cwe_id, str) else f"CWE-{cwe_id}")

        cwe = cwes[0] if cwes else ""
        attck = resolve_attck_tactic(owasp_id="", cwe=cwe, service="")

        finding = {
            "vuln_id": vuln_id,
            "pkg_name": pkg_name,
            "pkg_version": pkg_version,
            "pkg_type": pkg_type,
            "title": f"{vuln_id} in {pkg_name}@{pkg_version}",
            "description": description,
            "severity": severity,
            "cvss": cvss_score,
            "cves": [vuln_id] if vuln_id.startswith("CVE-") else [],
            "cwe": cwe,
            "fix_versions": fix_versions,
            "fix_state": fix_state,
            "attck_tactic_id": attck.get("tactic_id", "UNMAPPED"),
            "attck_tactic_name": attck.get("tactic_name", "No ATT&CK Mapping"),
            "attck_tactic_phase": attck.get("tactic_phase", "Unknown"),
        }
        findings.append(finding)

    return findings
