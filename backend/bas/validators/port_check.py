"""
Port Reachability Validator (Passive, Safe)

Performs a TCP connect check to confirm a port is actually reachable.
This is a passive check — it only attempts a connection and immediately closes it.
"""

import asyncio
import logging
from typing import Optional

from backend.bas.framework import BaseValidator, ValidationResult

logger = logging.getLogger("optimus.bas.port_check")


class PortReachabilityValidator(BaseValidator):
    name = "port_reachability"
    description = "TCP connect check — confirms a port is actually open and accepting connections."
    is_passive = True

    async def validate(
        self,
        source_node: dict,
        target_node: dict,
        edge: dict,
        credentials: Optional[dict] = None,
    ) -> tuple[ValidationResult, str]:
        """Attempts a TCP connection to the target node's IP and port."""
        target_props = target_node.get("properties", {})
        label = target_props.get("label", "")

        # Extract IP from source node (host)
        source_props = source_node.get("properties", {})
        ip = self._extract_ip(source_props) or self._extract_ip(target_props)

        if not ip:
            return (
                ValidationResult.INCONCLUSIVE,
                "Could not extract IP address from node properties.",
            )

        # Extract port number from label or properties
        port = self._extract_port(target_props, label)
        if not port:
            return (
                ValidationResult.INCONCLUSIVE,
                f"Could not extract port number from node. Label: {label}",
            )

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=5.0,
            )
            writer.close()
            await writer.wait_closed()
            return (
                ValidationResult.CONFIRMED,
                f"TCP connection to {ip}:{port} succeeded — port is open and accepting connections.",
            )
        except asyncio.TimeoutError:
            return (
                ValidationResult.NOT_EXPLOITABLE,
                f"TCP connection to {ip}:{port} timed out — port may be filtered.",
            )
        except ConnectionRefusedError:
            return (
                ValidationResult.NOT_EXPLOITABLE,
                f"TCP connection to {ip}:{port} refused — port is closed.",
            )
        except OSError as e:
            return (
                ValidationResult.INCONCLUSIVE,
                f"TCP connection to {ip}:{port} failed with OS error: {str(e)}",
            )

    def is_safe(self) -> bool:
        return True

    @staticmethod
    def _extract_ip(props: dict) -> Optional[str]:
        """Extract IP from node properties."""
        import re
        ip_pattern = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
        for field in ["ip", "label", "description"]:
            val = str(props.get(field, ""))
            match = ip_pattern.search(val)
            if match:
                return match.group(1)
        return None

    @staticmethod
    def _extract_port(props: dict, label: str) -> Optional[int]:
        """Extract port number from node properties or label."""
        import re
        # Try explicit port property
        port = props.get("port")
        if port:
            try:
                return int(port)
            except (ValueError, TypeError):
                pass

        # Try extracting from label like "Port 443 (HTTPS)"
        match = re.search(r'[Pp]ort\s+(\d+)', label)
        if match:
            return int(match.group(1))

        # Try portid pattern
        match = re.search(r'(\d+)', label)
        if match:
            port_val = int(match.group(1))
            if 1 <= port_val <= 65535:
                return port_val

        return None
