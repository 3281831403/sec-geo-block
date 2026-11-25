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


def _network(cidr: str | ipaddress.IPv4Network) -> ipaddress.IPv4Network:
    """Parse a CIDR string into an IPv4 network, ignoring host bits.

    Host bits are cleared rather than rejected so that a table written as
    ``10.1.2.3/16`` still describes the ``10.1.0.0/16`` network.
    """
    if isinstance(cidr, ipaddress.IPv4Network):
        return cidr
    return ipaddress.IPv4Network(str(cidr).strip(), strict=False)


def _address(addr: str | ipaddress.IPv4Address) -> ipaddress.IPv4Address:
    """Parse an address string into an IPv4 address."""
    if isinstance(addr, ipaddress.IPv4Address):
        return addr
    return ipaddress.IPv4Address(str(addr).strip())


def normalize_cidr(cidr: str) -> str:
    """Normalize an IPv4 CIDR, clearing host bits and validating the prefix."""
    raw_addr, separator, raw_prefix = str(cidr).strip().partition("/")
    if not separator:
        raise ValueError("CIDR must include a prefix length")
    try:
        prefix = int(raw_prefix.strip())
    except (TypeError, ValueError) as exc:
        raise ValueError("IPv4 prefix length must be an integer") from exc
    if prefix < 0 or prefix > 32:
        raise ValueError("IPv4 prefix length must be between 0 and 32")
    network = ipaddress.IPv4Network(f"{raw_addr.strip()}/{prefix}", strict=False)
    return f"{network.network_address}/{prefix}"


def contains(cidr: str, addr: str) -> bool:
    """Return whether addr belongs to cidr, including both boundary addresses."""
    return _address(addr) in _network(cidr)


def region_of(addr: str, table: dict[str, str]) -> str:
    """Return the region label for addr, or unknown when no entry applies.

    Membership is decided numerically over the CIDR, never by comparing
    address strings, and the most specific (longest-prefix) match wins.
    """
    address = _address(addr)
    best_region = UNKNOWN
    best_prefix = -1
    for cidr, region in table.items():
        network = _network(cidr)
        if address in network and network.prefixlen > best_prefix:
            best_prefix = network.prefixlen
            best_region = region
    return best_region


def _unknown_blocks(policy: dict[str, Any]) -> bool:
    """Resolve the policy decision for an address with no region.

    An absent decision fails closed: unknown traffic is never allowed by
    default, only by an explicit ``allow``.
    """
    decision = policy.get("unknown")
    if decision is None:
        return True
    return str(decision).strip().lower() != "allow"


def is_blocked(addr: str, table: dict[str, str], policy: dict[str, Any]) -> bool:
    """Return whether addr is blocked under policy."""
    if allowlisted(addr, policy.get("allowlist") or []):
        return False
    region = region_of(addr, table)
    if region == UNKNOWN:
        return _unknown_blocks(policy)
    return region in (policy.get("blocked") or [])


def allowlisted(addr: str, allowlist: list[str]) -> bool:
    """Return whether addr is covered by any allowlist network."""
    address = _address(addr)
    return any(address in _network(entry) for entry in allowlist)


def _header_value(headers: Any, wanted: str) -> str:
    """Return the first value for a header name, ignoring letter case."""
    if not headers:
        return ""
    wanted = wanted.lower()
    if hasattr(headers, "items"):
        pairs = headers.items()
    elif isinstance(headers, (list, tuple)):
        pairs = headers
    else:
        return ""
    for name, value in pairs:
        if str(name).lower() != wanted:
            continue
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        if value is None:
            continue
        return str(value)
    return ""


def effective_addr(request: dict[str, Any], trusted_nets: list[str]) -> str:
    """Return the client address to use for a request.

    Forwarding headers are honored only when the peer itself is a trusted
    proxy.  An untrusted peer cannot change the address (and therefore the
    region) that the request is judged by.
    """
    peer = _address(request["peer"])
    trusted = [_network(entry) for entry in (trusted_nets or [])]
    if not any(peer in network for network in trusted):
        return str(peer)
    forwarded = _header_value(request.get("headers"), "x-forwarded-for")
    if not forwarded:
        return str(peer)
    hop = forwarded.split(",")[0].strip()
    try:
        return str(_address(hop))
    except ValueError:
        return str(peer)


def validate_policy(policy: dict[str, Any]) -> list[str]:
    """Return a list of policy problems, or an empty list when valid."""
    issues: list[str] = []

    if "unknown" not in policy or policy.get("unknown") is None:
        issues.append("unknown region policy is required")
    elif str(policy.get("unknown")).strip().lower() not in {"block", "allow"}:
        issues.append(
            "unknown region policy must be 'block' or 'allow', "
            f"got {policy.get('unknown')!r}"
        )

    blocked = policy.get("blocked") or []
    if isinstance(blocked, str) or not isinstance(blocked, (list, tuple, set, frozenset)):
        issues.append("blocked must be a collection of region labels")

    for field in ("allowlist", "trusted_nets"):
        entries = policy.get(field) or []
        if isinstance(entries, str) or not isinstance(
            entries, (list, tuple, set, frozenset)
        ):
            issues.append(f"{field} must be a collection of CIDR strings")
            continue
        for entry in entries:
            try:
                _network(entry)
            except (TypeError, ValueError):
                issues.append(f"{field} contains an invalid CIDR: {entry!r}")

    return issues


def geo_batch(
    requests: list[dict[str, Any] | str],
    table: dict[str, str],
    policy: dict[str, Any],
) -> dict[Any, bool]:
    """Evaluate a batch of requests, returning one result per request key.

    Every request is judged on its own; no state carries over between
    entries, so the same address always yields the same verdict.
    """
    trusted = policy.get("trusted_nets") or []
    results: dict[Any, bool] = {}
    for request in requests:
        if isinstance(request, str):
            address = request
            key: Any = request
        else:
            address = effective_addr(request, trusted)
            key = request.get("id", address)
        results[key] = is_blocked(address, table, policy)
    return results