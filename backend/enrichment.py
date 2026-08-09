"""
CVE Enrichment Module (NVD + EPSS + CISA KEV)

Queries:
  1. NIST NVD API v2.0 — CVSS scores, descriptions, CWE references
  2. FIRST.org EPSS API — Exploit Prediction Scoring System probability
  3. CISA KEV Catalog — Known Exploited Vulnerabilities list

Rate limits:
  - NVD without API key: 5 requests per 30 seconds
  - NVD with API key:   50 requests per 30 seconds
  - EPSS: public, no documented rate limit (uses same 0.6s delay)
  - CISA KEV: single download on first use, cached in-memory
"""

import asyncio
import logging
import httpx

from backend.config import NVD_API_KEY

logger = logging.getLogger("optimus.enrichment")

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_BASE = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Module-level caches
_cache: dict[str, dict] = {}
_epss_cache: dict[str, float | None] = {}
_cisa_kev_set: set[str] | None = None  # Loaded lazily on first use


# ─────────────────────────────────────────────
# EPSS (Exploit Prediction Scoring System)
# ─────────────────────────────────────────────

async def fetch_epss_score(cve_id: str) -> float | None:
    """
    Queries the FIRST.org EPSS API for a CVE's exploit probability score.
    Returns a float (0.0-1.0) or None on failure.
    """
    if not cve_id:
        return None

    cve_id = cve_id.upper().strip()
    if cve_id in _epss_cache:
        return _epss_cache[cve_id]

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(EPSS_API_BASE, params={"cve": cve_id})
            response.raise_for_status()
            data = response.json()

        epss_data = data.get("data", [])
        if epss_data:
            score = float(epss_data[0].get("epss", 0.0))
            _epss_cache[cve_id] = score
            logger.debug(f"EPSS score for {cve_id}: {score}")
            return score
        else:
            _epss_cache[cve_id] = None
            return None

    except Exception as e:
        logger.warning(f"EPSS API request failed for {cve_id}: {e}")
        _epss_cache[cve_id] = None
        return None


async def fetch_epss_batch(cve_ids: list[str]) -> dict[str, float | None]:
    """Fetches EPSS scores for multiple CVEs in a single API call."""
    if not cve_ids:
        return {}

    # Filter out already-cached
    to_fetch = [c.upper().strip() for c in cve_ids if c.upper().strip() not in _epss_cache]

    if to_fetch:
        try:
            # EPSS API supports comma-separated CVE IDs
            cve_param = ",".join(to_fetch)
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(EPSS_API_BASE, params={"cve": cve_param})
                response.raise_for_status()
                data = response.json()

            for entry in data.get("data", []):
                cve = entry.get("cve", "").upper()
                score = float(entry.get("epss", 0.0))
                _epss_cache[cve] = score

        except Exception as e:
            logger.warning(f"EPSS batch request failed: {e}")

    # Return all requested results (from cache)
    return {c.upper().strip(): _epss_cache.get(c.upper().strip()) for c in cve_ids}


# ─────────────────────────────────────────────
# CISA KEV (Known Exploited Vulnerabilities)
# ─────────────────────────────────────────────

async def load_cisa_kev_catalog() -> set[str]:
    """
    Downloads the full CISA KEV JSON catalog (~2MB) and caches the CVE ID set.
    Called lazily on first use.
    """
    global _cisa_kev_set

    if _cisa_kev_set is not None:
        return _cisa_kev_set

    _cisa_kev_set = set()

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(CISA_KEV_URL)
            response.raise_for_status()
            data = response.json()

        for vuln in data.get("vulnerabilities", []):
            cve_id = vuln.get("cveID", "").upper()
            if cve_id:
                _cisa_kev_set.add(cve_id)

        logger.info(f"Loaded CISA KEV catalog: {len(_cisa_kev_set)} known-exploited CVEs")

    except Exception as e:
        logger.warning(f"Failed to load CISA KEV catalog: {e}")
        _cisa_kev_set = set()

    return _cisa_kev_set


async def is_cisa_kev(cve_id: str) -> bool:
    """Checks if a CVE is in the CISA Known Exploited Vulnerabilities catalog."""
    if not cve_id:
        return False
    kev_set = await load_cisa_kev_catalog()
    return cve_id.upper().strip() in kev_set


# ─────────────────────────────────────────────
# NVD CVE Enrichment (with EPSS + KEV integration)
# ─────────────────────────────────────────────

async def enrich_cve(cve_id: str) -> dict:
    """
    Fetches live CVE data from NVD API, EPSS score, and CISA KEV status.
    Returns a dict with: cvss_v3, epss_score, cisa_kev, description, cwe_ids,
                         published_date, references.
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

    # ── Enrich with EPSS score ──
    try:
        epss = await fetch_epss_score(cve_id)
        result["epss_score"] = epss
    except Exception as e:
        logger.warning(f"EPSS enrichment failed for {cve_id}: {e}")
        result["epss_score"] = None

    # ── Enrich with CISA KEV status ──
    try:
        kev = await is_cisa_kev(cve_id)
        result["cisa_kev"] = kev
    except Exception as e:
        logger.warning(f"CISA KEV check failed for {cve_id}: {e}")
        result["cisa_kev"] = False

    # Store in cache
    _cache[cve_id] = result
    logger.info(
        f"Enriched {cve_id}: CVSS={result.get('cvss_v3')}, "
        f"EPSS={result.get('epss_score')}, KEV={result.get('cisa_kev')}, "
        f"CWEs={result.get('cwe_ids')}"
    )

    # Respect NVD rate limit: ~0.6s between requests (5 req / 30s)
    await asyncio.sleep(0.6)

    return result


def _parse_nvd_response(cve_id: str, cve_data: dict) -> dict:
    """Parses the raw NVD CVE response into a normalized enrichment dict."""
    result: dict = {
        "cve_id": cve_id,
        "cvss_v3": None,
        "cvss_v2": None,
        "cvss_v3_vector": "",
        "cvss_v3_severity": "",
        "description": "",
        "cwe_ids": [],
        "published_date": cve_data.get("published", ""),
        "last_modified": cve_data.get("lastModified", ""),
        "references": [],
        "epss_score": None,
        "cisa_kev": False,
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

    # Pre-fetch EPSS scores in batch (single API call)
    if cve_ids:
        await fetch_epss_batch(cve_ids)

    for cve_id in cve_ids:
        data = await enrich_cve(cve_id)
        if data:
            results[cve_id] = data
    return results


def get_cached_enrichment(cve_id: str) -> dict:
    """Returns cached NVD enrichment data synchronously, or empty dict."""
    return _cache.get(cve_id.upper().strip(), {})
