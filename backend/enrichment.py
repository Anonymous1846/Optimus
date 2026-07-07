"""
CVE NVD Enrichment Module
Queries the NIST National Vulnerability Database API v2.0 to fetch live
CVSS v3 scores, descriptions, and CWE references for a given CVE ID.

Rate limits:
  - Without API key: 5 requests per 30 seconds
  - With API key:   50 requests per 30 seconds
"""

import asyncio
import logging
import httpx

logger = logging.getLogger("optimus.enrichment")

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Module-level cache: cve_id → enriched data dict
_cache: dict[str, dict] = {}

# Optional: set NVD_API_KEY environment variable for higher rate limits
import os
NVD_API_KEY = os.getenv("NVD_API_KEY", None)


async def enrich_cve(cve_id: str) -> dict:
    """
    Fetches live CVE data from NVD API for a given CVE ID.
    Returns a dict with: cvss_v3, description, cwe_ids, published_date, references.
    Returns empty dict on failure or if CVE ID is invalid.
    """
    if not cve_id or not cve_id.upper().startswith("CVE-"):
        return {}

    cve_id = cve_id.upper().strip()

    # Return from cache if already fetched
    if cve_id in _cache:
        logger.debug(f"CVE cache hit for {cve_id}")
        return _cache[cve_id]

    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    params = {"cveId": cve_id}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(NVD_API_BASE, params=params, headers=headers)
            response.raise_for_status()
            data = response.json()
    except httpx.TimeoutException:
        logger.warning(f"NVD API timeout for {cve_id}")
        return {}
    except httpx.HTTPStatusError as e:
        logger.warning(f"NVD API HTTP error for {cve_id}: {e.response.status_code}")
        return {}
    except Exception as e:
        logger.warning(f"NVD API request failed for {cve_id}: {e}")
        return {}

    vulnerabilities = data.get("vulnerabilities", [])
    if not vulnerabilities:
        logger.warning(f"No NVD data found for {cve_id}")
        return {}

    cve_data = vulnerabilities[0].get("cve", {})
    result = _parse_nvd_response(cve_id, cve_data)

    # Store in cache
    _cache[cve_id] = result
    logger.info(f"Enriched {cve_id}: CVSS={result.get('cvss_v3')}, CWEs={result.get('cwe_ids')}")

    # Respect NVD rate limit: ~0.6s between requests (5 req / 30s)
    await asyncio.sleep(0.6)

    return result


def _parse_nvd_response(cve_id: str, cve_data: dict) -> dict:
    """Parses the raw NVD CVE response into a normalized enrichment dict."""
    result: dict = {
        "cve_id": cve_id,
        "cvss_v3": None,
        "cvss_v2": None,
        "description": "",
        "cwe_ids": [],
        "published_date": cve_data.get("published", ""),
        "last_modified": cve_data.get("lastModified", ""),
        "references": [],
    }

    # Description (English preferred)
    for desc in cve_data.get("descriptions", []):
        if desc.get("lang") == "en":
            result["description"] = desc.get("value", "")
            break

    # CVSS v3 score
    metrics = cve_data.get("metrics", {})
    cvss_v3_list = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
    if cvss_v3_list:
        cvss_data = cvss_v3_list[0].get("cvssData", {})
        result["cvss_v3"] = cvss_data.get("baseScore")
        result["cvss_v3_vector"] = cvss_data.get("vectorString", "")
        result["cvss_v3_severity"] = cvss_data.get("baseSeverity", "")

    # CVSS v2 (fallback)
    cvss_v2_list = metrics.get("cvssMetricV2", [])
    if cvss_v2_list:
        cvss_data = cvss_v2_list[0].get("cvssData", {})
        result["cvss_v2"] = cvss_data.get("baseScore")

    # CWE IDs
    for weakness in cve_data.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-") and val not in result["cwe_ids"]:
                result["cwe_ids"].append(val)

    # References (top 3)
    for ref in cve_data.get("references", [])[:3]:
        result["references"].append(ref.get("url", ""))

    return result


async def enrich_cve_batch(cve_ids: list[str]) -> dict[str, dict]:
    """
    Enriches a list of CVE IDs sequentially (respects rate limits).
    Returns a dict mapping cve_id → enrichment result.
    """
    results = {}
    for cve_id in cve_ids:
        data = await enrich_cve(cve_id)
        if data:
            results[cve_id] = data
    return results


def get_cached_enrichment(cve_id: str) -> dict:
    """Returns cached NVD enrichment data synchronously, or empty dict."""
    return _cache.get(cve_id.upper().strip(), {})
