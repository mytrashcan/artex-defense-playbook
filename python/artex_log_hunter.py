"""Zero-dependency web log triage CLI for ARTEX-class autonomous agent indicators.

Supports Nginx/Apache Combined logs and IIS W3C Extended logs.
Uses multi-family correlation (modeled after ``ferlosec/haveibeenartexed``) so
generic clients (``curl/``, ``python-requests``) never trigger false-positive verdicts alone.
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from python.artex_guard import (
    has_artex_marker,
    has_hpp_duplicate_keys,
    has_traversal_probe,
    is_artex_user_agent,
    normalize_ip,
)

_COMBINED_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)"'
)

_EXPLOIT_PATH_PREFIXES = ("/artex_no_such_zzz_", "/artex-probe-")
_EXPLOIT_PATH_EXACT = frozenset({"/artexnullaction9191.action"})
_WEBSHELL_RE = re.compile(r"(?i)(?:inject_memshell\.aspx|/w[0-9a-f]{8}\.aspx$)")

BURST_GAP_SEC = 2.0
PAUSE_MIN_SEC = 3.0
PAUSE_MAX_SEC = 60.0
MIN_BURSTS = 4
MIN_PAUSES = 3

RECON_MIN_REQUESTS = 20
RECON_MIN_404_RATIO = 0.5

UA_ROTATION_THRESHOLD = 4


@dataclass(frozen=True)
class LogEvent:
    ip: str
    ts: datetime
    method: str
    path: str
    status: int
    user_agent: str = ""
    xp_header: str = ""


@dataclass(frozen=True)
class IpReport:
    ip: str
    verdict: str
    request_count: int
    status_404_count: int
    distinct_ua_count: int
    strong_signals: list[str]
    medium_signals: list[str]
    evidence: list[str]


def _parse_combined_line(line: str) -> LogEvent | None:
    m = _COMBINED_LOG_RE.match(line.strip())
    if not m:
        return None
    ts_raw = m.group("ts")
    try:
        ts = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    except ValueError:
        try:
            ts = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            return None
    return LogEvent(
        ip=m.group("ip"),
        ts=ts,
        method=m.group("method"),
        path=m.group("path"),
        status=int(m.group("status")),
        user_agent=m.group("ua"),
    )


def _parse_iis_fields(header_line: str) -> list[str]:
    return header_line.strip().split()[1:]


def _parse_iis_line(line: str, fields: list[str]) -> LogEvent | None:
    parts = line.strip().split()
    if len(parts) < len(fields):
        return None
    row = dict(zip(fields, parts, strict=False))
    date_s = row.get("date")
    time_s = row.get("time")
    ip = row.get("c-ip")
    method = row.get("cs-method", "GET")
    uri_stem = row.get("cs-uri-stem", "/")
    uri_query = row.get("cs-uri-query", "-")
    status_s = row.get("sc-status", "0")
    if not (date_s and time_s and ip):
        return None
    try:
        ts = datetime.strptime(f"{date_s} {time_s}", "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        status = int(status_s)
    except ValueError:
        return None
    path = uri_stem if not uri_query or uri_query == "-" else f"{uri_stem}?{uri_query}"
    ua = row.get("cs(User-Agent)", "")
    if ua == "-":
        ua = ""
    xp = row.get("cs(X-P)", "")
    if xp == "-":
        xp = ""
    return LogEvent(
        ip=ip,
        ts=ts,
        method=method,
        path=path,
        status=status,
        user_agent=ua.replace("+", " "),
        xp_header=xp,
    )


def parse_log_lines(lines: list[str]) -> list[LogEvent]:
    """Parse Nginx/Apache Combined or IIS W3C Extended log lines into UTC events."""
    events: list[LogEvent] = []
    iis_fields: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#Fields:"):
            iis_fields = _parse_iis_fields(line)
            continue
        if line.startswith("#"):
            continue
        ev = _parse_combined_line(line)
        if ev is None and iis_fields:
            ev = _parse_iis_line(line, iis_fields)
        if ev is not None:
            events.append(ev)
    return events


def _has_agent_rhythm(events: list[LogEvent]) -> bool:
    """Detect >= 4 bursts (< 2s gaps) split by >= 3 LLM think pauses (3s–60s)."""
    if len(events) < 2:
        return False
    bursts = 0
    in_burst = False
    pauses = 0
    for prev, cur in itertools.pairwise(events):
        gap = (cur.ts - prev.ts).total_seconds()
        if gap < 0:
            continue
        if gap <= BURST_GAP_SEC:
            if not in_burst:
                bursts += 1
                in_burst = True
        elif PAUSE_MIN_SEC <= gap <= PAUSE_MAX_SEC:
            if in_burst:
                pauses += 1
                in_burst = False
        else:
            in_burst = False
    return bursts >= MIN_BURSTS and pauses >= MIN_PAUSES


def _is_exploit_marker(ev: LogEvent) -> str | None:
    path_only = ev.path.split("?", 1)[0].lower()
    if ev.xp_header:
        return "X-P loader header"
    if path_only in _EXPLOIT_PATH_EXACT or path_only.startswith(_EXPLOIT_PATH_PREFIXES):
        return f"ARTEX probe path ({path_only[:48]})"
    if has_artex_marker(ev.path):
        return f"ARTEX/NemesIIS marker ({ev.path[:48]})"
    if _WEBSHELL_RE.search(path_only):
        return f"Suspected webshell path ({path_only[:48]})"
    return None


def analyze_log_lines(lines: list[str]) -> list[IpReport]:
    """Analyze log lines and return per-IP multi-family verdicts sorted by severity."""
    events = parse_log_lines(lines)
    by_ip: dict[str, list[LogEvent]] = defaultdict(list)
    for ev in events:
        by_ip[normalize_ip(ev.ip)].append(ev)

    reports: list[IpReport] = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.ts)
        strong: list[str] = []
        medium: list[str] = []
        evidence: list[str] = []

        distinct_uas = {e.user_agent for e in evs if e.user_agent}
        count_404 = sum(1 for e in evs if e.status == 404)

        for e in evs:
            hit = _is_exploit_marker(e)
            if hit:
                if "exploit_marker" not in strong:
                    strong.append("exploit_marker")
                if len(evidence) < 5:
                    evidence.append(hit)

        if _has_agent_rhythm(evs):
            medium.append("agent_rhythm")
            evidence.append("Bursts <= 2s separated by 3-60s pauses")

        if len(evs) >= RECON_MIN_REQUESTS and (count_404 / len(evs)) >= RECON_MIN_404_RATIO:
            medium.append("recon_sweep")
            evidence.append(f"{count_404}/{len(evs)} requests returned 404")

        if len(distinct_uas) >= UA_ROTATION_THRESHOLD:
            medium.append("ua_rotation")
            evidence.append(f"{len(distinct_uas)} distinct User-Agents")

        if any(is_artex_user_agent(ua) for ua in distinct_uas):
            medium.append("framework_ua")
            evidence.append("Leet-folded autonomous framework User-Agent match")

        if any(has_traversal_probe(e.path) or has_hpp_duplicate_keys(e.path) for e in evs):
            medium.append("waf_evasion_probe")
            evidence.append("Traversal/double-encoding or HPP query probe")

        if strong or len(medium) >= 2:
            verdict = "HIGH"
        elif len(medium) == 1:
            verdict = "MEDIUM"
        else:
            verdict = "LOW"

        reports.append(
            IpReport(
                ip=ip,
                verdict=verdict,
                request_count=len(evs),
                status_404_count=count_404,
                distinct_ua_count=len(distinct_uas),
                strong_signals=strong,
                medium_signals=medium,
                evidence=evidence,
            )
        )

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    reports.sort(key=lambda r: (order[r.verdict], -r.request_count, r.ip))
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Triage Nginx/Apache/IIS logs for ARTEX-class autonomous agent indicators."
    )
    parser.add_argument("logfile", type=Path, help="Path to access log file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    lines = args.logfile.read_text(encoding="utf-8", errors="replace").splitlines()
    reports = analyze_log_lines(lines)

    if args.json:
        print(json.dumps([asdict(r) for r in reports], ensure_ascii=False, indent=2))
        return 0

    for r in reports:
        sigs = ", ".join(r.strong_signals + r.medium_signals) or "none"
        print(
            f"[{r.verdict}] {r.ip} reqs={r.request_count} 404s={r.status_404_count} "
            f"uas={r.distinct_ua_count} signals={sigs}"
        )
        for ev in r.evidence:
            print(f"    - {ev}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
