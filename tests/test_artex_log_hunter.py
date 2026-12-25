"""Tests for multi-family log triage in python/artex_log_hunter.py."""

from datetime import UTC, datetime, timedelta

from python.artex_log_hunter import analyze_log_lines


def _nginx_line(
    ip: str,
    ts: datetime,
    path: str = "/",
    status: int = 200,
    ua: str = "Mozilla/5.0",
    method: str = "GET",
) -> str:
    ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{ts_str}] "{method} {path} HTTP/1.1" {status} 123 "-" "{ua}"'


def test_agent_rhythm_and_recon_sweep_escalate_to_high():
    t0 = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    lines: list[str] = []
    cur = t0
    # 4 bursts of 5 requests (0.5s apart) separated by 3 LLM think pauses (10s each).
    for b in range(4):
        for r in range(5):
            lines.append(_nginx_line("203.0.113.10", cur, path=f"/probe-{b}-{r}", status=404))
            cur += timedelta(milliseconds=500)
        if b < 3:
            cur += timedelta(seconds=10)

    reports = analyze_log_lines(lines)
    assert len(reports) == 1
    rep = reports[0]
    assert rep.verdict == "HIGH"
    assert "agent_rhythm" in rep.medium_signals
    assert "recon_sweep" in rep.medium_signals


def test_ua_rotation_and_leet_folded_ua_detected():
    t0 = datetime(2026, 12, 25, 11, 0, 0, tzinfo=UTC)
    uas = ["Chrome/120", "Firefox/121", "Safari/17", "4.R.T.3.X/1.0"]
    lines = [_nginx_line("198.51.100.77", t0 + timedelta(seconds=i * 3), ua=ua) for i, ua in enumerate(uas)]

    rep = analyze_log_lines(lines)[0]
    assert rep.verdict == "HIGH"
    assert "ua_rotation" in rep.medium_signals
    assert "framework_ua" in rep.medium_signals


def test_iis_nemesiis_xp_header_is_strong_signal():
    lines = [
        "#Software: Microsoft Internet Information Services 10.0",
        "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent) cs(X-P)",
        "2026-12-25 12:00:00 103.96.1.40 POST /default.aspx - 200 Mozilla/5.0 TVqQAAMAAAA=",
    ]
    rep = analyze_log_lines(lines)[0]
    assert rep.verdict == "HIGH"
    assert "exploit_marker" in rep.strong_signals


def test_artex_probe_path_and_webshell_detected():
    t0 = datetime(2026, 12, 25, 12, 5, 0, tzinfo=UTC)
    lines = [
        _nginx_line("203.0.113.88", t0, path="/artex_no_such_zzz_xyz", status=404),
        _nginx_line("203.0.113.89", t0, path="/wdeadbeef.aspx", status=200),
    ]
    by_ip = {r.ip: r for r in analyze_log_lines(lines)}
    assert by_ip["203.0.113.88"].verdict == "HIGH"
    assert by_ip["203.0.113.89"].verdict == "HIGH"


def test_benign_lookalike_and_generic_curl_do_not_false_positive():
    t0 = datetime(2026, 12, 25, 13, 0, 0, tzinfo=UTC)
    lines = [
        _nginx_line("192.0.2.10", t0, path="/", ua="ArtexeAtlasBot/1.0"),
        _nginx_line("192.0.2.11", t0, path="/health", ua="curl/8.7.1"),
    ]
    by_ip = {r.ip: r for r in analyze_log_lines(lines)}
    assert by_ip["192.0.2.10"].verdict == "LOW"
    assert by_ip["192.0.2.11"].verdict == "LOW"


def test_ipv4_mapped_ipv6_merged_and_steady_polling_not_agent_rhythm():
    t0 = datetime(2026, 12, 25, 14, 0, 0, tzinfo=UTC)
    lines = [
        _nginx_line("203.0.113.200", t0, path="/api/ping"),
        _nginx_line("::ffff:203.0.113.200", t0 + timedelta(seconds=10), path="/api/ping"),
        _nginx_line("203.0.113.200", t0 + timedelta(seconds=20), path="/api/ping"),
        _nginx_line("203.0.113.200", t0 + timedelta(seconds=30), path="/api/ping"),
        _nginx_line("203.0.113.200", t0 + timedelta(seconds=40), path="/api/ping"),
        _nginx_line("203.0.113.200", t0 + timedelta(seconds=50), path="/api/ping"),
    ]
    reports = analyze_log_lines(lines)
    assert len(reports) == 1
    assert reports[0].ip == "203.0.113.200"
    assert reports[0].request_count == 6
    assert "agent_rhythm" not in reports[0].medium_signals
    assert reports[0].verdict == "LOW"
