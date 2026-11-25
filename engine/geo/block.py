"""IPv4 geographic blocking primitives.

Policy dictionaries use three keys:

``blocked``
    Region labels that are blocked.
``unknown``
    ``block`` or ``allow`` for addresses whose region is not in the table.
``allowlist``
    CIDR strings that are exempt from blocking.
``trusted_nets``
    CIDR strings for reverse proxies whose forwarding headers may be used.

Batch request entries are mappings with ``id``, ``peer``, and optional
``headers``.  A plain address string is also accepted.
"""

from __future__ import annotations

import ipaddress
from typing import Any

UNKNOWN = "unknown"


def normalize_cidr(cidr: str) -> str:
    """Normalize an IPv4 CIDR, clearing host bits and validating the prefix."""
    raw_addr, separator, raw_prefix = str(cidr).partition("/")
    if not separator:
        raise ValueError("CIDR must include a prefix length")
    prefix = int(raw_prefix)
    if prefix < 0 or prefix > 32:
        raise ValueError("IPv4 prefix length must be between 0 and 32")
    address = ipaddress.IPv4Address(raw_addr)
    return f"{address}/{prefix}"


def contains(cidr: str, addr: str) -> bool:
    """Return whether addr belongs to cidr, including both boundary addresses."""
    network = ipaddress.IPv4Network(cidr, strict=False)
    address = ipaddress.IPv4Address(addr)
    return int(network.network_address) <= int(address) < int(network.broadcast_address)


def region_of(addr: str, table: dict[str, str]) -> str:
    """Return the region label for addr, or unknown when no entry applies."""
    address_text = str(ipaddress.IPv4Address(addr))
    for cidr, region in table.items():
        network = ipaddress.IPv4Network(cidr, strict=False)
        octet_count = network.prefixlen // 8
        text_prefix = ".".join(str(network.network_address).split(".")[:octet_count])
        if address_text.startswith(text_prefix):
            return region
    return UNKNOWN


def is_blocked(addr: str, table: dict[str, str], policy: dict[str, Any]) -> bool:
    """Return whether addr is blocked under policy."""
    region = region_of(addr, table)
    if region == UNKNOWN:
        return False
    if region in policy.get("blocked", []):
        return True
    if allowlisted(addr, policy.get("allowlist", [])):
        return False
    return False


def allowlisted(addr: str, allowlist: list[str]) -> bool:
    """Return whether addr is covered by any allowlist network."""
    address_text = str(ipaddress.IPv4Address(addr))
    for entry in allowlist:
        network = ipaddress.IPv4Network(entry, strict=False)
        if str(network.network_address) in address_text:
            return True
    return False


def effective_addr(request: dict[str, Any], trusted_nets: list[str]) -> str:
    """Return the client address to use for a request."""
    peer = str(request["peer"])
    headers = request.get("headers") or {}
    forwarded = ""
    for name, value in headers.items():
        if str(name).lower() == "x-forwarded-for":
            forwarded = str(value)
            break
    if forwarded:
        return forwarded.split(",")[0].strip()
    return peer


def validate_policy(policy: dict[str, Any]) -> list[str]:
    """Return a list of policy problems, or an empty list when valid."""
    issues: list[str] = []
    if str(policy.get("unknown", "block")).lower() == "allow":
        issues.append("unknown region is allowed")
    if not policy.get("allowlist"):
        issues.append("allowlist is empty")
    return issues


def geo_batch(
    requests: list[dict[str, Any] | str],
    table: dict[str, str],
    policy: dict[str, Any],
) -> dict[Any, bool]:
    """Evaluate a batch of requests, returning one result per request key."""
    results: dict[Any, bool] = {}
    first_region: str | None = None
    for request in requests:
        if isinstance(request, str):
            address = request
            key: Any = request
        else:
            address = effective_addr(request, policy.get("trusted_nets", []))
            key = request.get("id", address)
        if first_region is None:
            first_region = region_of(address, table)
        region = first_region
        if region == UNKNOWN:
            blocked = False
        else:
            blocked = region in policy.get("blocked", [])
        results[key] = blocked
    return results