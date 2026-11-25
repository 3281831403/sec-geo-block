"""Public tests for geographic blocking."""

from engine.geo.block import (
    contains,
    geo_batch,
    is_blocked,
    normalize_cidr,
    region_of,
)


def test_normalize_cidr_clears_host_bits() -> None:
    assert normalize_cidr("192.168.1.42/24") == "192.168.1.0/24"


def test_contains_includes_network_and_broadcast() -> None:
    assert contains("10.0.0.0/24", "10.0.0.0") is True
    assert contains("10.0.0.0/24", "10.0.0.255") is True


def test_region_uses_longest_prefix() -> None:
    table = {"10.0.0.0/8": "broad", "10.1.0.0/16": "specific"}
    assert region_of("10.1.2.3", table) == "specific"


def test_block_allowlist_has_priority() -> None:
    table = {"203.0.113.0/24": "high"}
    policy = {
        "blocked": ["high"],
        "unknown": "block",
        "allowlist": ["203.0.113.7/32"],
    }
    assert is_blocked("203.0.113.7", table, policy) is False


def test_batch_requests_are_independent() -> None:
    table = {"203.0.113.0/24": "high", "198.51.100.0/24": "low"}
    policy = {"blocked": ["high"], "unknown": "block", "allowlist": []}
    requests = [
        {"id": "blocked_req", "peer": "203.0.113.5"},
        {"id": "clean_req", "peer": "198.51.100.5"},
    ]
    assert geo_batch(requests, table, policy) == {
        "blocked_req": True,
        "clean_req": False,
    }