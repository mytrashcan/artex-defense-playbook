"""Self-verification test suite for python/artex_guard.py."""

import pytest

from python.artex_guard import (
    ArtexGuard,
    HardenedHTTPHandlerMixin,
    bound_search_terms,
    build_fts5_match,
    clamp_int,
    escape_like,
    has_traversal_probe,
    normalize_ip,
    requires_no_store,
    sanitize_fts5_term,
    validate_content_length,
)


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, sec: float) -> None:
        self.t += sec


def test_decoy_path_and_prefix_auto_block():
    guard = ArtexGuard()
    attacker = "203.0.113.10"

    d1 = guard.inspect_request(client_ip=attacker, raw_path="/.env.production", method="GET")
    assert not d1.allowed and d1.status_code == 404
    assert guard.is_blocked(attacker)

    d2 = guard.inspect_request(client_ip=attacker, raw_path="/api/messages", method="GET")
    assert not d2.allowed and d2.status_code == 403


def test_loopback_is_exempt_for_local_tests():
    guard = ArtexGuard()
    d = guard.inspect_request(client_ip="127.0.0.1", raw_path="/.env", method="GET")
    assert not d.allowed and d.status_code == 404
    assert not guard.is_blocked("127.0.0.1")
    assert guard.inspect_request(client_ip="127.0.0.1", raw_path="/api/messages").allowed


def test_ipv6_canonicalization_prevents_block_bypass():
    guard = ArtexGuard()
    guard.block_ip("2001:0db8:0000:0000:0000:0000:0000:0001", "recon")
    assert guard.is_blocked("2001:db8::1")
    assert normalize_ip("2001:0db8::0001") == "2001:db8::1"


@pytest.mark.parametrize(
    "path",
    [
        "/static/../secret",
        "/static/%2e%2e/secret",
        "/static/%252e%252e%252fsecret",
        "/static\\..\\secret",
        "/static/file\x00.png",
    ],
)
def test_traversal_and_double_encoding_blocked(path: str):
    guard = ArtexGuard()
    assert has_traversal_probe(path)
    d = guard.inspect_request(client_ip="198.51.100.7", raw_path=path)
    assert not d.allowed and d.status_code == 400


def test_404_burst_triggers_auto_block():
    clock = FakeClock()
    guard = ArtexGuard(probe_burst_limit=5, probe_window_sec=30.0, clock=clock)
    ip = "198.51.100.22"

    for i in range(4):
        assert not guard.record_probe_hit(ip, f"/missing-{i}")
    assert guard.record_probe_hit(ip, "/missing-4")
    assert guard.is_blocked(ip)


def test_api_rate_limit_enforced_and_recovers_after_window():
    clock = FakeClock()
    guard = ArtexGuard(api_rate_limit=3, api_rate_window_sec=60.0, clock=clock)
    ip = "198.51.100.33"

    assert guard.inspect_request(client_ip=ip, raw_path="/api/search").allowed
    assert guard.inspect_request(client_ip=ip, raw_path="/api/search").allowed
    assert guard.inspect_request(client_ip=ip, raw_path="/api/search").allowed

    blocked = guard.inspect_request(client_ip=ip, raw_path="/api/search")
    assert not blocked.allowed and blocked.status_code == 429

    clock.advance(61.0)
    assert guard.inspect_request(client_ip=ip, raw_path="/api/search").allowed


def test_bounded_ip_maps_prevent_defender_oom():
    guard = ArtexGuard(max_tracked_ips=10, max_blocked_ips=5, api_rate_limit=100)
    for i in range(50):
        guard.inspect_request(client_ip=f"198.51.100.{i}", raw_path="/api/ping")
        guard.block_ip(f"203.0.113.{i}", "flood")
    assert len(guard._api_hits) <= 11
    assert len(guard.blocked_snapshot()) <= 5


def test_stream_slot_cap_per_ip():
    guard = ArtexGuard(max_sse_per_ip=2)
    ip = "203.0.113.50"
    assert guard.acquire_stream_slot(ip)
    assert guard.acquire_stream_slot(ip)
    assert not guard.acquire_stream_slot(ip)
    guard.release_stream_slot(ip)
    assert guard.acquire_stream_slot(ip)


def test_negative_content_length_and_oversized_rejected():
    assert validate_content_length(None) == 0
    assert validate_content_length("128", max_bytes=1024) == 128
    with pytest.raises(ValueError):
        validate_content_length("-1")
    with pytest.raises(ValueError):
        validate_content_length("999999", max_bytes=1024)
    with pytest.raises(ValueError):
        validate_content_length("not-a-number")


def test_clamp_int_blocks_sqlite_limit_minus_one():
    assert clamp_int("-1", default=50, lo=1, hi=200) == 1
    assert clamp_int("999999", default=50, lo=1, hi=200) == 200
    assert clamp_int(None, default=50, lo=1, hi=200) == 50
    assert clamp_int("bad", default=50, lo=1, hi=200) == 50


def test_bound_search_terms_caps_count_and_length():
    raw = ",".join([f"term{i}_" + ("x" * 100) for i in range(30)])
    terms = bound_search_terms(raw, max_terms=8, max_term_len=32)
    assert len(terms) == 8
    assert all(len(t) <= 32 for t in terms)


def test_requires_no_store_on_sensitive_routes():
    assert requires_no_store("/api/admin/users")
    assert requires_no_store("/api/auth/me?x=1")
    assert not requires_no_store("/api/messages")


def test_sqlite_persistence_survives_restart(tmp_path):
    db_file = tmp_path / "ops.db"
    guard1 = ArtexGuard(db_path=db_file)
    assert guard1.block_ip("203.0.113.77", "decoy recon")
    assert len(guard1.audit_snapshot()) == 1

    # Fresh instance simulating a process restart
    guard2 = ArtexGuard(db_path=db_file)
    assert guard2.is_blocked("203.0.113.77")
    assert len(guard2.audit_snapshot()) == 1

    assert guard2.unblock_ip("203.0.113.77")
    guard3 = ArtexGuard(db_path=db_file)
    assert not guard3.is_blocked("203.0.113.77")


def test_self_block_prevented():
    guard = ArtexGuard()
    assert not guard.block_ip("203.0.113.5", "oops", actor="admin", actor_ip="203.0.113.5")
    assert not guard.is_blocked("203.0.113.5")


def test_fts5_and_like_sanitization():
    assert sanitize_fts5_term('alice" OR NEAR(bob)') == '"alice"" OR NEAR(bob)"'
    assert build_fts5_match(["foo*", 'a"b', "   "]) == '"foo*" OR "a""b"'
    assert escape_like(r"100%_test\path") == r"100\%\_test\\path"


def test_hardened_http_handler_suppresses_banner():
    handler = HardenedHTTPHandlerMixin()
    assert handler.version_string() == "server"
    assert "Python" not in handler.version_string()


def test_ipv4_mapped_ipv6_cannot_bypass_blocklist():
    guard = ArtexGuard()
    guard.block_ip("203.0.113.10", "recon")
    assert guard.is_blocked("::ffff:203.0.113.10")
    assert normalize_ip("::ffff:203.0.113.10") == "203.0.113.10"


def test_already_blocked_ip_does_not_flood_audit_log():
    guard = ArtexGuard()
    for _ in range(10):
        guard.inspect_request(client_ip="203.0.113.55", raw_path="/.env", method="GET")
    assert len(guard.audit_snapshot()) == 1


def test_encoded_backslash_nul_and_bool_content_length_rejected():
    assert has_traversal_probe("/static/%5c..%5csecret")
    assert has_traversal_probe("/static/file%00.png")
    assert clamp_int(True, default=50, lo=1, hi=200) == 50
    with pytest.raises(ValueError):
        validate_content_length(True)
