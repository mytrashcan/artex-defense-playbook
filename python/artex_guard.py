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
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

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
)


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    status_code: int = 200
    code: str = "ok"
    message: str = ""


def normalize_ip(ip: str) -> str:
    """Return canonical IPv4/IPv6 form, or stripped raw string if invalid."""
    raw = (ip or "").strip()
    if not raw:
        return ""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return raw


def is_loopback(ip: str) -> bool:
    return normalize_ip(ip) in LOOPBACK_IPS


def has_traversal_probe(raw_path: str) -> bool:
    """Detect raw, single-encoded, and double-encoded path traversal tokens."""
    low = (raw_path or "").lower()
    return any(
        tok in low
        for tok in ("..", "%2e", "%2f", "%252e", "%252f", "\\", "\x00")
    )


def clamp_int(val: str | int | None, default: int, lo: int, hi: int) -> int:
    """Clamp pagination/range parameters to [lo, hi] (blocks SQLite LIMIT -1)."""
    if val is None or val == "":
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
        max_sse_per_ip: int = 10,
        exempt_loopback: bool = True,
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
        self._max_sse_per_ip = max_sse_per_ip
        self._exempt_loopback = exempt_loopback
        self._clock = clock

        self._lock = threading.Lock()
        self._blocked_ips: dict[str, dict[str, str]] = {}
        self._probe_hits: dict[str, list[float]] = defaultdict(list)
        self._api_hits: dict[str, list[float]] = defaultdict(list)
        self._sse_counts: dict[str, int] = defaultdict(int)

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

    def block_ip(self, client_ip: str, reason: str) -> bool:
        norm = normalize_ip(client_ip)
        if self._is_exempt(norm):
            return False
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
            return True

    def unblock_ip(self, client_ip: str) -> bool:
        norm = normalize_ip(client_ip)
        with self._lock:
            return self._blocked_ips.pop(norm, None) is not None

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

    def inspect_request(
        self,
        *,
        client_ip: str,
        raw_path: str,
        method: str = "GET",
        is_admin: bool = False,
        rate_limit_api: bool = True,
    ) -> GuardDecision:
        """Run all pre-routing gates in strict order."""
        path_only = (raw_path or "").split("?", 1)[0]

        if has_traversal_probe(raw_path):
            self.record_probe_hit(client_ip, path_only)
            return GuardDecision(False, 400, "bad_request", "Bad request")

        if self.is_decoy_path(path_only):
            self.block_ip(client_ip, f"Decoy {method} probe ({path_only[:48]})")
            return GuardDecision(False, 404, "not_found", "Not found")

        if (
            not is_admin
            and not path_only.startswith(("/api/auth/signin", "/api/admin/"))
            and self.is_blocked(client_ip)
        ):
            return GuardDecision(False, 403, "ip_blocked", "Forbidden")

        if (
            rate_limit_api
            and path_only.startswith("/api/")
            and not path_only.startswith(("/api/admin/", "/api/auth/"))
            and self.is_api_rate_limited(client_ip)
        ):
            return GuardDecision(False, 429, "rate_limited", "Too many requests")

        return GuardDecision(True)
