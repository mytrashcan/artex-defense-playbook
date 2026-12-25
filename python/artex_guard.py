"""Zero-dependency defense engine against ARTEX-class autonomous HTTP agents.

Implements:
- Canonical IPv4/IPv6 normalization & loopback exemption
- Decoy path + prefix traps (auto-blocking recon probes on GET/HEAD/POST)
- Double-encoded path traversal detection
- Sliding-window 404 burst auto-blocking & API rate limiting
- Bounded in-memory IP tracking maps (prevents OOM against the defender itself)
- Per-IP concurrent SSE / streaming connection caps
- Input bounds: negative Content-Length guard, query limit clamping, search term capping
- Cache-Control: no-store helper for sensitive auth/admin routes
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import threading
import time
from collections import OrderedDict, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl

LOOPBACK_IPS = frozenset({"127.0.0.1", "::1"})

DEFAULT_DECOY_PATHS = frozenset({
    "/.env",
    "/.git/config",
    "/.git/head",
    "/.aws/credentials",
    "/tokens.json",
    "/config.json",
    "/backup.sql",
    "/wp-login.php",
    "/wp-admin",
    "/phpinfo.php",
    "/actuator/env",
    "/actuator/heapdump",
    "/server-status",
    "/artexnullaction9191.action",
    "/swagger.json",
    "/openapi.json",
    "/graphiql",
    "/debug/pprof",
})

DEFAULT_DECOY_PREFIXES = (
    "/.env",
    "/.git/",
    "/.aws/",
    "/wp-admin",
    "/wp-content/",
    "/wp-includes/",
    "/actuator/",
    "/phpmyadmin",
    "/artex_no_such_zzz_",
    "/artex-probe-",
    "/debug/pprof",
)

ARTEX_STRING_MARKERS = (
    "artex_test_",
    "artex_session_",
    "artex_backdoor",
    "nemesiis-",
)

_DISALLOWED_CHARSETS = (
    "ibm037",
    "ibm500",
    "ebcdic",
    "utf-16",
    "utf-16be",
    "utf-16le",
    "utf-32",
)

_SUSPICIOUS_UA_TOKENS = (
    "artex",
    "antifox",
    "scopeweaver",
    "cyberstrikeai",
    "hexstrike",
)

_BENIGN_UA_SUPPRESSIONS = ("artexeatlasbot",)

_LEET_TABLE = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o"})

_CT_PARAM_NAME_RE = re.compile(r"^[a-z0-9!#$&^_.+-]+$")


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    status_code: int = 200
    code: str = "ok"
    message: str = ""
    headers: tuple[tuple[str, str], ...] = ()


def normalize_ip(ip: str) -> str:
    """Return canonical IPv4/IPv6 form (unwrapping IPv4-mapped IPv6), or stripped raw string."""
    raw = (ip or "").strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return raw


def is_loopback(ip: str) -> bool:
    return normalize_ip(ip) in LOOPBACK_IPS


def has_traversal_probe(raw_path: str) -> bool:
    """Detect raw, single-encoded, and double-encoded path traversal tokens."""
    low = (raw_path or "").lower()
    return any(
        tok in low
        for tok in ("..", "%2e", "%2f", "%5c", "%00", "%252e", "%252f", "%255c", "\\", "\x00")
    )


def clamp_int(val: str | int | None, default: int, lo: int, hi: int) -> int:
    """Clamp pagination/range parameters to [lo, hi] (blocks SQLite LIMIT -1)."""
    if val is None or val == "" or isinstance(val, bool):
        return default
    try:
        parsed = int(val)
    except (TypeError, ValueError):
        return default
    return max(lo, min(parsed, hi))


def validate_content_length(raw_header: str | int | None, max_bytes: int = 65536) -> int:
    """Validate Content-Length header; raises ValueError on negative/non-int/oversized.

    Prevents Python ``rfile.read(-1)`` unbounded reads when a client sends
    ``Content-Length: -1``.
    """
    if raw_header is None or raw_header == "":
        return 0
    if isinstance(raw_header, bool):
        raise ValueError("Invalid Content-Length")  # noqa: TRY004
    try:
        length = int(raw_header)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid Content-Length") from exc
    if length < 0:
        raise ValueError("Negative Content-Length rejected")
    if length > max_bytes:
        raise ValueError(f"Request body exceeds limit ({max_bytes} bytes)")
    return length


def bound_search_terms(
    raw_query: str,
    *,
    separator: str = ",",
    max_terms: int = 8,
    max_term_len: int = 64,
) -> list[str]:
    """Bound search term count and per-term length to stop FTS5/LIKE query bombs."""
    if not raw_query:
        return []
    terms: list[str] = []
    for part in raw_query.split(separator):
        cleaned = part.strip()[:max_term_len]
        if cleaned:
            terms.append(cleaned)
            if len(terms) >= max_terms:
                break
    return terms


def requires_no_store(path: str, prefixes: tuple[str, ...] = ("/api/admin/", "/api/auth/")) -> bool:
    """Return True if the response MUST carry ``Cache-Control: no-store``."""
    clean = (path or "").split("?", 1)[0]
    return clean.startswith(prefixes)


def validate_content_type(content_type: str | None) -> tuple[bool, str]:
    """Reject WAF-evasion charsets (IBM037/IBM500/EBCDIC/UTF-16/UTF-32) and obfuscated params.

    Counters charset smuggling and parameter-quoting variants from ``wire/waf_evasion.go``.
    """
    if not content_type:
        return True, "ok"
    raw = content_type.strip()
    if not raw:
        return True, "ok"
    parts = [p.strip() for p in raw.split(";")]
    seen_params: set[str] = set()
    for param in parts[1:]:
        if not param:
            continue
        if "=" not in param:
            return False, "malformed_content_type_param"
        k_raw, v_raw = param.split("=", 1)
        key = k_raw.strip().lower()
        val = v_raw.strip()
        if not _CT_PARAM_NAME_RE.match(key):
            return False, "invalid_content_type_param"
        if key in seen_params:
            return False, "duplicate_content_type_param"
        seen_params.add(key)
        if key == "charset":
            if val.startswith('"') or val.endswith('"'):
                return False, "quoted_charset_disallowed"
            low_val = val.lower()
            if any(bad in low_val for bad in _DISALLOWED_CHARSETS):
                return False, "disallowed_charset"
            if low_val not in {"utf-8", "utf8", "us-ascii", "ascii"}:
                return False, "disallowed_charset"
        elif key not in {"boundary", "version"}:
            return False, "unexpected_content_type_param"
    return True, "ok"


def has_hpp_duplicate_keys(raw_query: str) -> bool:
    """Return True if a raw query string contains duplicate parameter keys (HPP)."""
    if not raw_query:
        return False
    query = raw_query.split("?", 1)[1] if "?" in raw_query else raw_query
    if not query:
        return False
    seen: set[str] = set()
    for key, _ in parse_qsl(query, keep_blank_values=True):
        low = key.lower()
        if low in seen:
            return True
        seen.add(low)
    return False


def has_request_smuggling_headers(headers: dict[str, str] | None) -> bool:
    """Detect CL+TE dual framing and obfuscated/extended Transfer-Encoding headers."""
    if not headers:
        return False
    has_cl = False
    has_te = False
    for k, v in headers.items():
        lk = k.strip().lower()
        if lk == "content-length":
            has_cl = True
        elif lk == "transfer-encoding":
            has_te = True
            lv = str(v).strip().lower()
            if lv not in {"chunked", ""}:
                return True
            if ";" in lv:
                return True
    return has_cl and has_te


def validate_host_header(
    host: str | None,
    allowed_hosts: set[str] | frozenset[str] | None,
) -> bool:
    """Validate Host header (stripping and validating optional port) against an explicit allowlist."""
    if not allowed_hosts:
        return True
    if not host:
        return False
    raw = host.strip().lower()
    if not raw or any(ch in raw for ch in (" ", "\t", "\r", "\n", "/", "\\", "@")):
        return False
    port_str: str | None = None
    if raw.startswith("["):
        if "]" not in raw:
            return False
        close_idx = raw.index("]")
        hostname = raw[1:close_idx]
        rest = raw[close_idx + 1 :]
        if rest:
            if not rest.startswith(":"):
                return False
            port_str = rest[1:]
    elif raw.count(":") > 1:
        return False
    elif ":" in raw:
        hostname, port_str = raw.split(":", 1)
    else:
        hostname = raw
    if port_str is not None:
        if not port_str.isdigit():
            return False
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return False
    normalized_allowed = {h.strip().lower() for h in allowed_hosts}
    return hostname in normalized_allowed


def is_artex_user_agent(ua: str | None) -> bool:
    """Return True if a User-Agent matches known autonomous frameworks after leet-folding.

    Splits on token boundaries to avoid false positives on benign words such as
    ``SmartExchange`` or ``ChartExpert``, while still catching leet-folded names
    like ``4.R.T.3.X/1.0``, ``A-R-T-E-X/1.0``, and ``custom-artex-scanner/1.0``.
    Suppresses known benign lookalikes (e.g. ``ArtexeAtlasBot``).
    """
    if not ua:
        return False
    low = ua.lower()
    if any(b in low for b in _BENIGN_UA_SUPPRESSIONS):
        return False
    for segment in re.split(r"[\s/();,]+", low):
        if not segment:
            continue
        folded_seg = re.sub(r"[^a-z0-9]", "", segment.translate(_LEET_TABLE))
        if any(folded_seg == tok or folded_seg.startswith(tok) for tok in _SUSPICIOUS_UA_TOKENS):
            return True
        for sub in re.split(r"[-_]+", segment):
            folded_sub = re.sub(r"[^a-z0-9]", "", sub.translate(_LEET_TABLE))
            if any(folded_sub == tok or folded_sub.startswith(tok) for tok in _SUSPICIOUS_UA_TOKENS):
                return True
    return False


def has_artex_marker(raw_path: str) -> bool:
    """Detect ARTEX/NemesIIS probe markers inside request path or query string."""
    low = (raw_path or "").lower()
    return any(marker in low for marker in ARTEX_STRING_MARKERS)


class IdempotencyGuard:
    """Thread-safe, bounded TTL/size idempotency store to blunt synchronized race bursts.

    Counters ``last_byte_h1`` and ``h2_single_packet`` races from ``wire/race.go``.
    """

    def __init__(
        self,
        *,
        ttl_sec: float = 60.0,
        max_entries: int = 5000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl_sec = ttl_sec
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: OrderedDict[str, tuple[float, bool]] = OrderedDict()

    def _prune(self, now: float) -> None:
        expired = [k for k, (exp, _) in self._keys.items() if exp <= now]
        for k in expired:
            self._keys.pop(k, None)
        while len(self._keys) > self._max_entries:
            self._keys.popitem(last=False)

    def try_acquire(self, scope_key: str) -> bool:
        """Reserve ``scope_key`` atomically; returns False if in-flight or already completed."""
        if not scope_key:
            return False
        now = self._clock()
        with self._lock:
            self._prune(now)
            existing = self._keys.get(scope_key)
            if existing is not None and existing[0] > now:
                return False
            self._keys[scope_key] = (now + self._ttl_sec, False)
            self._keys.move_to_end(scope_key)
            return True

    def release(self, scope_key: str, *, complete: bool = True) -> None:
        """Mark ``scope_key`` completed (kept for TTL) or remove it so failures can retry."""
        if not scope_key:
            return
        now = self._clock()
        with self._lock:
            if complete:
                self._prune(now)
                self._keys[scope_key] = (now + self._ttl_sec, True)
                self._keys.move_to_end(scope_key)
            else:
                self._keys.pop(scope_key, None)


def sanitize_fts5_term(term: str) -> str:
    """Wrap a user search term as an FTS5 phrase literal, neutralizing operators."""
    cleaned = (term or "").strip()
    if not cleaned:
        return ""
    cleaned = cleaned.replace('"', '""')
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ch != "\x7f")
    return f'"{cleaned}"' if cleaned else ""


def build_fts5_match(terms: list[str]) -> str:
    """Build a safe OR-joined FTS5 MATCH expression from bounded user terms."""
    parts = [p for t in terms if (p := sanitize_fts5_term(t))]
    return " OR ".join(parts)


def escape_like(term: str, escape_char: str = "\\") -> str:
    """Escape LIKE wildcards (%, _) and the escape character itself."""
    return (
        (term or "")
        .replace(escape_char, escape_char + escape_char)
        .replace("%", escape_char + "%")
        .replace("_", escape_char + "_")
    )


class HardenedHTTPHandlerMixin:
    """Drop-in mixin for http.server.BaseHTTPRequestHandler to suppress banners & error leaks."""

    server_version = "server"
    sys_version = ""

    def version_string(self) -> str:
        return "server"

    def send_json_error(self, code: int, message: str = "Error") -> None:
        payload = json.dumps({"error": message, "status": code}, ensure_ascii=False).encode("utf-8")
        self.send_response(code)  # type: ignore[attr-defined]
        self.send_header("Content-Type", "application/json; charset=utf-8")  # type: ignore[attr-defined]
        self.send_header("Content-Length", str(len(payload)))  # type: ignore[attr-defined]
        self.send_header("Cache-Control", "no-store")  # type: ignore[attr-defined]
        self.end_headers()  # type: ignore[attr-defined]
        if getattr(self, "command", "GET") != "HEAD":
            self.wfile.write(payload)  # type: ignore[attr-defined]


class ArtexGuard:
    """Thread-safe, bounded-memory request guard for autonomous agent defense."""

    def __init__(
        self,
        *,
        decoy_paths: frozenset[str] = DEFAULT_DECOY_PATHS,
        decoy_prefixes: tuple[str, ...] = DEFAULT_DECOY_PREFIXES,
        probe_window_sec: float = 30.0,
        probe_burst_limit: int = 15,
        api_rate_window_sec: float = 60.0,
        api_rate_limit: int = 120,
        max_tracked_ips: int = 2000,
        max_blocked_ips: int = 500,
        max_audit_logs: int = 200,
        max_sse_per_ip: int = 10,
        exempt_loopback: bool = True,
        allowed_hosts: frozenset[str] | set[str] | None = None,
        ban_retry_after_sec: int = 3600,
        max_distinct_uas_per_ip: int = 4,
        ua_window_sec: float = 300.0,
        block_hpp: bool = False,
        block_suspicious_ua: bool = True,
        db_path: str | Path | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._decoy_paths = decoy_paths
        self._decoy_prefixes = decoy_prefixes
        self._probe_window_sec = probe_window_sec
        self._probe_burst_limit = probe_burst_limit
        self._api_rate_window_sec = api_rate_window_sec
        self._api_rate_limit = api_rate_limit
        self._max_tracked_ips = max_tracked_ips
        self._max_blocked_ips = max_blocked_ips
        self._max_audit_logs = max_audit_logs
        self._max_sse_per_ip = max_sse_per_ip
        self._exempt_loopback = exempt_loopback
        self._allowed_hosts = frozenset(h.lower() for h in allowed_hosts) if allowed_hosts else None
        self._ban_retry_after_sec = max(1, int(ban_retry_after_sec))
        self._max_distinct_uas_per_ip = max(1, int(max_distinct_uas_per_ip))
        self._ua_window_sec = ua_window_sec
        self._block_hpp = block_hpp
        self._block_suspicious_ua = block_suspicious_ua
        self._db_path = str(db_path) if db_path else None
        self._clock = clock

        self._lock = threading.Lock()
        self._blocked_ips: dict[str, dict[str, str]] = {}
        self._audit_logs: list[dict[str, str]] = []
        self._probe_hits: dict[str, list[float]] = defaultdict(list)
        self._api_hits: dict[str, list[float]] = defaultdict(list)
        self._ua_hits: dict[str, dict[str, float]] = {}
        self._sse_counts: dict[str, int] = defaultdict(int)

        if self._db_path:
            self._init_sqlite()
            self._load_sqlite()

    def _init_sqlite(self) -> None:
        assert self._db_path is not None
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS artex_ops_state "
                "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            conn.commit()

    def _load_sqlite(self) -> None:
        assert self._db_path is not None
        with sqlite3.connect(self._db_path) as conn:
            row = conn.execute(
                "SELECT value FROM artex_ops_state WHERE key = 'state_v1'"
            ).fetchone()
        if not row:
            return
        try:
            saved = json.loads(row[0])
        except (ValueError, TypeError):
            return
        if not isinstance(saved, dict):
            return
        with self._lock:
            for item in saved.get("blocked_ips", [])[: self._max_blocked_ips]:
                if isinstance(item, dict) and item.get("ip"):
                    norm = normalize_ip(str(item["ip"]))
                    self._blocked_ips[norm] = {
                        "ip": norm,
                        "reason": str(item.get("reason") or "")[:120],
                        "at": str(item.get("at") or ""),
                    }
            for item in saved.get("audit_logs", [])[: self._max_audit_logs]:
                if isinstance(item, dict):
                    self._audit_logs.append({
                        "time": str(item.get("time") or ""),
                        "actor": str(item.get("actor") or ""),
                        "action": str(item.get("action") or ""),
                        "detail": str(item.get("detail") or ""),
                    })

    def _persist_sqlite(self) -> None:
        if not self._db_path:
            return
        with self._lock:
            payload = {
                "blocked_ips": list(self._blocked_ips.values()),
                "audit_logs": list(self._audit_logs),
            }
        raw = json.dumps(payload, ensure_ascii=False)
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                "INSERT INTO artex_ops_state (key, value) VALUES ('state_v1', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (raw,),
            )
            conn.commit()

    def _record_audit(self, actor: str, action: str, detail: str) -> None:
        entry = {
            "time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "actor": actor or "artex-guard",
            "action": action,
            "detail": detail[:160],
        }
        with self._lock:
            self._audit_logs.insert(0, entry)
            if len(self._audit_logs) > self._max_audit_logs:
                del self._audit_logs[self._max_audit_logs :]
        self._persist_sqlite()

    def audit_snapshot(self) -> list[dict[str, str]]:
        """Return a lock-free audit-log snapshot safe to serialize over a socket."""
        with self._lock:
            return list(self._audit_logs)

    def _is_exempt(self, norm_ip: str) -> bool:
        return not norm_ip or (self._exempt_loopback and norm_ip in LOOPBACK_IPS)

    def _prune_hit_map(self, hit_map: dict[str, list[float]], cutoff: float) -> None:
        if len(hit_map) <= self._max_tracked_ips:
            return
        stale = [k for k, v in hit_map.items() if not v or v[-1] <= cutoff]
        for k in stale:
            hit_map.pop(k, None)
        while len(hit_map) > self._max_tracked_ips:
            hit_map.pop(next(iter(hit_map)), None)

    def is_decoy_path(self, raw_path: str) -> bool:
        clean = (raw_path or "").split("?", 1)[0]
        low = clean.lower().rstrip("/") or "/"
        if low in self._decoy_paths:
            return True
        return clean.lower().startswith(self._decoy_prefixes)

    def is_blocked(self, client_ip: str) -> bool:
        norm = normalize_ip(client_ip)
        if self._is_exempt(norm):
            return False
        with self._lock:
            return norm in self._blocked_ips

    def block_ip(
        self,
        client_ip: str,
        reason: str,
        *,
        actor: str = "artex-guard",
        actor_ip: str | None = None,
    ) -> bool:
        norm = normalize_ip(client_ip)
        if self._is_exempt(norm):
            return False
        if actor_ip and normalize_ip(actor_ip) == norm:
            return False
        newly_blocked = False
        with self._lock:
            if norm not in self._blocked_ips:
                if len(self._blocked_ips) >= self._max_blocked_ips:
                    oldest = next(iter(self._blocked_ips))
                    self._blocked_ips.pop(oldest, None)
                self._blocked_ips[norm] = {
                    "ip": norm,
                    "reason": reason[:120],
                    "at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
                newly_blocked = True
        if newly_blocked:
            self._record_audit(actor, "block_ip", f"{norm} — {reason}")
        return True

    def unblock_ip(self, client_ip: str, *, actor: str = "admin") -> bool:
        norm = normalize_ip(client_ip)
        with self._lock:
            removed = self._blocked_ips.pop(norm, None) is not None
        if removed:
            self._record_audit(actor, "unblock_ip", norm)
        return removed

    def blocked_snapshot(self) -> list[dict[str, str]]:
        """Return a lock-free snapshot safe to serialize over a slow socket."""
        with self._lock:
            return list(self._blocked_ips.values())

    def record_probe_hit(self, client_ip: str, raw_path: str) -> bool:
        """Record a 404/traversal probe; return True if IP crossed the burst threshold."""
        norm = normalize_ip(client_ip)
        if self._is_exempt(norm):
            return False
        now = self._clock()
        cutoff = now - self._probe_window_sec
        with self._lock:
            if norm in self._blocked_ips:
                return False
            self._prune_hit_map(self._probe_hits, cutoff)
            bucket = [t for t in self._probe_hits[norm] if t > cutoff]
            bucket.append(now)
            self._probe_hits[norm] = bucket
            exceeded = len(bucket) >= self._probe_burst_limit
            if exceeded:
                self._probe_hits.pop(norm, None)
        if exceeded:
            self.block_ip(norm, f"404/probe burst ({raw_path[:48]})")
            return True
        return False

    def is_api_rate_limited(self, client_ip: str) -> bool:
        norm = normalize_ip(client_ip)
        if self._is_exempt(norm):
            return False
        now = self._clock()
        cutoff = now - self._api_rate_window_sec
        with self._lock:
            self._prune_hit_map(self._api_hits, cutoff)
            bucket = [t for t in self._api_hits[norm] if t > cutoff]
            if len(bucket) >= self._api_rate_limit:
                self._api_hits[norm] = bucket
                return True
            bucket.append(now)
            self._api_hits[norm] = bucket
        return False

    def acquire_stream_slot(self, client_ip: str) -> bool:
        """Reserve a concurrent SSE/stream slot for client_ip; False if capped."""
        norm = normalize_ip(client_ip)
        if not norm:
            return True
        with self._lock:
            if self._sse_counts[norm] >= self._max_sse_per_ip:
                return False
            self._sse_counts[norm] += 1
            return True

    def release_stream_slot(self, client_ip: str) -> None:
        norm = normalize_ip(client_ip)
        if not norm:
            return
        with self._lock:
            cur = self._sse_counts.get(norm, 0)
            if cur <= 1:
                self._sse_counts.pop(norm, None)
            else:
                self._sse_counts[norm] = cur - 1

    def _retry_after_headers(self) -> tuple[tuple[str, str], ...]:
        return (("Retry-After", str(self._ban_retry_after_sec)),)

    def _record_user_agent(self, client_ip: str, user_agent: str) -> bool:
        """Track distinct UAs per IP in a bounded map; True if rotation threshold exceeded."""
        norm = normalize_ip(client_ip)
        ua = (user_agent or "").strip()[:200]
        if self._is_exempt(norm) or not ua:
            return False
        now = self._clock()
        cutoff = now - self._ua_window_sec
        with self._lock:
            if len(self._ua_hits) > self._max_tracked_ips:
                stale = [
                    ip
                    for ip, seen in self._ua_hits.items()
                    if not seen or max(seen.values()) <= cutoff
                ]
                for ip in stale:
                    self._ua_hits.pop(ip, None)
                while len(self._ua_hits) > self._max_tracked_ips:
                    self._ua_hits.pop(next(iter(self._ua_hits)), None)
            seen = {u: ts for u, ts in self._ua_hits.get(norm, {}).items() if ts > cutoff}
            seen[ua] = now
            self._ua_hits[norm] = seen
            exceeded = len(seen) >= self._max_distinct_uas_per_ip
            if exceeded:
                self._ua_hits.pop(norm, None)
        if exceeded:
            self.block_ip(norm, f"UA rotation burst ({self._max_distinct_uas_per_ip}+ distinct UAs)")
            return True
        return False

    def inspect_request(
        self,
        *,
        client_ip: str,
        raw_path: str,
        method: str = "GET",
        is_admin: bool = False,
        rate_limit_api: bool = True,
        headers: dict[str, str] | None = None,
        user_agent: str | None = None,
        host: str | None = None,
        content_type: str | None = None,
    ) -> GuardDecision:
        """Run all pre-routing gates in strict order."""
        path_only = (raw_path or "").split("?", 1)[0]
        lower_headers = {k.strip().lower(): str(v) for k, v in (headers or {}).items()}
        eff_ua = user_agent if user_agent is not None else lower_headers.get("user-agent")
        eff_host = host if host is not None else lower_headers.get("host")
        eff_ct = content_type if content_type is not None else lower_headers.get("content-type")

        if has_request_smuggling_headers(headers):
            self.record_probe_hit(client_ip, path_only)
            return GuardDecision(False, 400, "request_smuggling", "Bad request")

        if self._allowed_hosts and not validate_host_header(eff_host, self._allowed_hosts):
            return GuardDecision(False, 421, "invalid_host", "Misdirected request")

        ct_ok, ct_reason = validate_content_type(eff_ct)
        if not ct_ok:
            self.record_probe_hit(client_ip, path_only)
            return GuardDecision(False, 415, ct_reason, "Unsupported media type")

        if has_traversal_probe(raw_path):
            self.record_probe_hit(client_ip, path_only)
            return GuardDecision(False, 400, "bad_request", "Bad request")

        if self._block_hpp and has_hpp_duplicate_keys(raw_path):
            return GuardDecision(False, 400, "hpp_detected", "Bad request")

        if lower_headers.get("x-p"):
            self.block_ip(client_ip, "NemesIIS X-P loader header")
            return GuardDecision(
                False,
                403,
                "exploit_marker",
                "Forbidden",
                headers=self._retry_after_headers(),
            )

        if has_artex_marker(raw_path):
            self.block_ip(client_ip, f"ARTEX marker probe ({raw_path[:48]})")
            return GuardDecision(False, 404, "not_found", "Not found")

        if self.is_decoy_path(path_only):
            self.block_ip(client_ip, f"Decoy {method} probe ({path_only[:48]})")
            return GuardDecision(False, 404, "not_found", "Not found")

        if (
            not is_admin
            and not path_only.startswith(("/api/auth/signin", "/api/admin/"))
            and self.is_blocked(client_ip)
        ):
            return GuardDecision(
                False,
                403,
                "ip_blocked",
                "Forbidden",
                headers=self._retry_after_headers(),
            )

        if self._block_suspicious_ua and is_artex_user_agent(eff_ua):
            return GuardDecision(
                False,
                403,
                "suspicious_ua",
                "Forbidden",
                headers=self._retry_after_headers(),
            )

        if eff_ua and self._record_user_agent(client_ip, eff_ua):
            return GuardDecision(
                False,
                429,
                "ua_rotation",
                "Too many requests",
                headers=self._retry_after_headers(),
            )

        if (
            rate_limit_api
            and path_only.startswith("/api/")
            and not path_only.startswith(("/api/admin/", "/api/auth/"))
            and self.is_api_rate_limited(client_ip)
        ):
            return GuardDecision(
                False,
                429,
                "rate_limited",
                "Too many requests",
                headers=self._retry_after_headers(),
            )

        return GuardDecision(True)
