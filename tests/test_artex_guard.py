"""Self-verification test suite for python/artex_guard.py."""

import pytest

from python.artex_guard import (
    ArtexGuard,
    HardenedHTTPHandlerMixin,
    IdempotencyGuard,
    bound_search_terms,
    build_fts5_match,
    clamp_int,
    escape_like,
    has_artex_marker,
    has_hpp_duplicate_keys,
    has_request_smuggling_headers,
    has_traversal_probe,
    is_artex_user_agent,
    normalize_ip,
    requires_no_store,
    sanitize_fts5_term,
    validate_content_length,
    validate_content_type,
    validate_host_header,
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


@pytest.mark.parametrize(
    "ct",
    [
        "application/json; charset=ibm037",
        "application/json; charset=ibm500",
        "application/json; charset=utf-16be",
        "application/json; charset=utf-16le",
        'application/json; charset="utf-8"',
        "application/json; foo=bar",
    ],
)
def test_waf_evasion_content_types_rejected(ct: str):
    ok, _ = validate_content_type(ct)
    assert not ok
    guard = ArtexGuard()
    d = guard.inspect_request(
        client_ip="198.51.100.40",
        raw_path="/api/search",
        method="POST",
        content_type=ct,
    )
    assert not d.allowed and d.status_code == 415


def test_standard_content_types_allowed():
    assert validate_content_type("application/json; charset=utf-8")[0]
    assert validate_content_type("multipart/form-data; boundary=----abc123")[0]
    assert validate_content_type(None)[0]


def test_request_smuggling_cl_te_and_extensions_rejected():
    assert has_request_smuggling_headers(
        {"Content-Length": "10", "Transfer-Encoding": "chunked"}
    )
    assert has_request_smuggling_headers({"Transfer-Encoding": "chunked; ext=1"})
    assert not has_request_smuggling_headers({"Content-Length": "10"})

    guard = ArtexGuard()
    d = guard.inspect_request(
        client_ip="198.51.100.41",
        raw_path="/api/ping",
        headers={"Content-Length": "4", "Transfer-Encoding": "chunked"},
    )
    assert not d.allowed and d.status_code == 400


def test_hpp_duplicate_keys_detected_and_optionally_blocked():
    assert has_hpp_duplicate_keys("/api/items?id=1&id=2")
    assert has_hpp_duplicate_keys("/api/items?ID=1&id=2")
    assert has_hpp_duplicate_keys("id=1&id=2")  # urlencoded POST body
    assert not has_hpp_duplicate_keys("/api/items?id=1&sort=asc")

    guard = ArtexGuard(block_hpp=True)
    d = guard.inspect_request(client_ip="198.51.100.42", raw_path="/api/items?id=1&id=2")
    assert not d.allowed and d.status_code == 400


def test_host_allowlist_returns_421_on_mismatch():
    allowed = frozenset({"example.com", "api.example.com"})
    assert validate_host_header("example.com:443", allowed)
    assert validate_host_header("[::1]:8080", frozenset({"::1"}))
    assert not validate_host_header("internal.admin.local", allowed)
    assert not validate_host_header("evil.com@example.com", allowed)
    assert not validate_host_header("example.com:evil", allowed)
    assert not validate_host_header("example.com:99999", allowed)
    assert not validate_host_header("example.com:80:443", allowed)
    assert not validate_host_header("[::1]:garbage", frozenset({"::1"}))

    guard = ArtexGuard(allowed_hosts=allowed)
    d_bad = guard.inspect_request(
        client_ip="198.51.100.43",
        raw_path="/api/ping",
        host="internal.admin.local",
    )
    assert not d_bad.allowed and d_bad.status_code == 421
    d_ok = guard.inspect_request(
        client_ip="198.51.100.43",
        raw_path="/api/ping",
        host="api.example.com:8443",
    )
    assert d_ok.allowed


def test_retry_after_header_triggers_artex_host_ban():
    guard = ArtexGuard(api_rate_limit=1, ban_retry_after_sec=3600)
    ip = "198.51.100.44"
    assert guard.inspect_request(client_ip=ip, raw_path="/api/items").allowed
    d = guard.inspect_request(client_ip=ip, raw_path="/api/items")
    assert not d.allowed and d.status_code == 429
    hdrs = dict(d.headers)
    assert int(hdrs["Retry-After"]) >= 120


def test_artex_probe_paths_markers_and_xp_header_block_ip():
    guard = ArtexGuard()
    assert has_artex_marker("/api/x?note=artex_test_99")
    assert has_artex_marker("/default.aspx?m=NEMESIIS-END")

    d1 = guard.inspect_request(client_ip="203.0.113.60", raw_path="/artex_no_such_zzz_123")
    assert not d1.allowed and d1.status_code == 404
    assert guard.is_blocked("203.0.113.60")

    d2 = guard.inspect_request(client_ip="203.0.113.61", raw_path="/artexNullAction9191.action")
    assert not d2.allowed and d2.status_code == 404
    assert guard.is_blocked("203.0.113.61")

    d3 = guard.inspect_request(
        client_ip="203.0.113.62",
        raw_path="/index.aspx",
        headers={"X-P": "TVqQAAMAAAA="},
    )
    assert not d3.allowed and d3.status_code == 403
    assert int(dict(d3.headers)["Retry-After"]) >= 120
    assert guard.is_blocked("203.0.113.62")


    d_marker = guard.inspect_request(client_ip="203.0.113.63", raw_path="/api/x?m=artex_test_1")
    assert not d_marker.allowed and d_marker.status_code == 404
    assert "Retry-After" not in dict(d_marker.headers)
    assert guard.is_blocked("203.0.113.63")


def test_leet_folded_ua_and_benign_suppression():
    assert is_artex_user_agent("4.R.T.3.X/1.0")
    assert is_artex_user_agent("A-R-T-E-X/1.0")
    assert is_artex_user_agent("custom-artex-scanner/1.0")
    assert is_artex_user_agent("ScopeWeaver-Scanner/2.0")
    assert is_artex_user_agent("CyberStrikeAI/0.9")
    assert not is_artex_user_agent("ArtexeAtlasBot/1.0 (+https://example.org)")
    assert not is_artex_user_agent("SmartExchange/1.0")
    assert not is_artex_user_agent("ChartExpert/2.0")
    assert not is_artex_user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")

    guard = ArtexGuard()
    assert not guard.inspect_request(
        client_ip="198.51.100.50",
        raw_path="/api/ping",
        user_agent="4.R.T.3.X/1.0",
    ).allowed
    assert guard.inspect_request(
        client_ip="198.51.100.51",
        raw_path="/api/ping",
        user_agent="ArtexeAtlasBot/1.0",
    ).allowed


def test_ua_rotation_auto_blocks_ip():
    clock = FakeClock()
    guard = ArtexGuard(max_distinct_uas_per_ip=4, ua_window_sec=300.0, clock=clock)
    ip = "198.51.100.60"
    for i in range(3):
        assert guard.inspect_request(
            client_ip=ip, raw_path="/", user_agent=f"Browser/{i}.0"
        ).allowed
    d = guard.inspect_request(client_ip=ip, raw_path="/", user_agent="Browser/3.0")
    assert not d.allowed and d.status_code == 429
    assert int(dict(d.headers)["Retry-After"]) >= 120
    assert guard.is_blocked(ip)


def test_idempotency_guard_blocks_concurrent_race():
    clock = FakeClock()
    idem = IdempotencyGuard(ttl_sec=30.0, max_entries=100, clock=clock)
    assert idem.try_acquire("user1:order-abc")
    # Second request inside the same H2 single-packet burst must fail.
    assert not idem.try_acquire("user1:order-abc")
    # Completed key stays locked until TTL expires.
    idem.release("user1:order-abc", complete=True)
    assert not idem.try_acquire("user1:order-abc")
    # Failed request released with complete=False allows retry.
    assert idem.try_acquire("user1:retry-key")
    idem.release("user1:retry-key", complete=False)
    assert idem.try_acquire("user1:retry-key")
    # After TTL expiry, original key can be re-acquired.
    clock.advance(31.0)
    assert idem.try_acquire("user1:order-abc")
