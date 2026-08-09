"""
Security Header Validator (Passive, Safe)

Reuses the header-audit logic to validate that missing security headers
reported in the graph are still actually missing (confirming the finding).
"""

import logging
from typing import Optional

import httpx

from backend.bas.framework import BaseValidator, ValidationResult

logger = logging.getLogger("optimus.bas.header_check")


class SecurityHeaderValidator(BaseValidator):
    name = "security_headers"
    description = "HTTP security header audit — confirms missing headers on web-facing endpoints."
    is_passive = True

    CRITICAL_HEADERS = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
    ]

    async def validate(
        self,
        source_node: dict,
        target_node: dict,
        edge: dict,
        credentials: Optional[dict] = None,
    ) -> tuple[ValidationResult, str]:
        """Checks security headers on web endpoints."""
        target_props = target_node.get("properties", {})
        domain = target_props.get("domain", "")
        path = target_props.get("path", "")
        label = target_props.get("label", "")

        if domain != "WEB_API" and "Endpoint" not in str(target_node.get("label", "")):
            return (
                ValidationResult.INCONCLUSIVE,
                "Target node is not a web endpoint — header check not applicable.",
            )

        # Build URL from available info
        url = self._build_url(target_props, label, path)
        if not url:
            return (
                ValidationResult.INCONCLUSIVE,
                "Could not construct a reachable URL from node properties.",
            )

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(url, follow_redirects=True)

            headers = response.headers
            missing = []
            for header in self.CRITICAL_HEADERS:
                if header.lower() not in [k.lower() for k in headers.keys()]:
                    missing.append(header)

            # Check for dangerous CORS
            cors_origin = headers.get("access-control-allow-origin")
            cors_creds = headers.get("access-control-allow-credentials")
            cors_vuln = cors_origin == "*" and cors_creds == "true"

            if missing or cors_vuln:
                detail_parts = []
                if missing:
                    detail_parts.append(f"Missing headers: {', '.join(missing)}")
                if cors_vuln:
                    detail_parts.append("Vulnerable CORS: wildcard origin with credentials enabled")
                return (
                    ValidationResult.CONFIRMED,
                    f"Security header issues confirmed on {url}. {'; '.join(detail_parts)}",
                )
            else:
                return (
                    ValidationResult.NOT_EXPLOITABLE,
                    f"All critical security headers present on {url}. Status: {response.status_code}",
                )

        except httpx.TimeoutException:
            return (
                ValidationResult.INCONCLUSIVE,
                f"Request to {url} timed out.",
            )
        except Exception as e:
            return (
                ValidationResult.INCONCLUSIVE,
                f"Failed to reach {url}: {str(e)}",
            )

    def is_safe(self) -> bool:
        return True

    @staticmethod
    def _build_url(props: dict, label: str, path: str) -> Optional[str]:
        """Attempt to build a URL from node properties."""
        import re

        # Check for explicit URL in description
        desc = props.get("description", "")
        url_match = re.search(r'https?://[^\s]+', desc)
        if url_match:
            return url_match.group(0)

        # Check host_name + path
        host = props.get("host_name", "")
        if host and path:
            scheme = "https" if "443" in str(props.get("port", "")) else "http"
            return f"{scheme}://{host}{path}"

        # Try label if it looks like a URL
        if label.startswith("http"):
            return label

        # Try localhost fallback for API endpoints
        if path and path.startswith("/"):
            return f"http://localhost:8000{path}"

        return None
