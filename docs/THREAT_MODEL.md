# Threat Model: Autonomous Offensive Agents (ARTEX-Class)

> For the full source-code mapping against `BaaRai/ARTEX`, `ferlosec/haveibeenartexed`, and `tracebit-com/turingpot`, see [ARTEX_CODEBASE_ANALYSIS.md](ARTEX_CODEBASE_ANALYSIS.md).

## 1. Attack Loop Overview

Autonomous security agents combine LLM reasoning with shell/HTTP tool execution to run continuous **Observe → Hypothesize → Probe → Exploit → Pivot** loops at machine speed.

### Phase 1: High-Velocity Fingerprinting, Bundle Harvesting & Secret Hunting
- Probing high-value secret/config paths: `/.env`, `/.git/config`, `/.aws/credentials`, `/actuator/env`, `/backup.sql`, `/config.json`, `/wp-login.php`, `/openapi.json`, `/swagger.json`, `/graphiql`, `/debug/pprof`.
- Parsing `Server`, `X-Powered-By`, verbose 4xx/5xx error messages, and `candidate_vhosts` to map proxy topology (`agent/passive_signals.go`).
- Downloading SPA JS bundles and source maps (`.map`), then stubbing client-side auth/permission APIs to mount post-login UI and enumerate outbound endpoints (`skills/api-recon`).

### Phase 2: Adaptive WAF Evasion, Replay & Parser Exploitation
- **WAF Differential Evasion (`wire/waf_evasion.go`)**: 16 deterministic variants including `IBM037`/`IBM500`/`UTF-16BE`/`UTF-16LE` charset smuggling, quoted/extra `Content-Type` params, JSON `\uXXXX` escaping, chunked split/extensions, multipart obfuscation, and HPP duplicate query/body keys.
- **Double-Encoded Path Traversal**: Sending `%252e%252e%252f`, `%5c`, `%255c`, `%00` to bypass naive single-decode filters.
- **Automated IDOR / BOLA Replay (`agent/auth_matrix.go`)**: Replaying captured endpoints across `anon` and multiple authenticated accounts.
- **SQLite / SQL Boundary Abuse**: Passing `limit=-1` (in SQLite, `LIMIT -1` means *no limit* → full-table dump / memory exhaustion) or huge `offset` values.
- **Search / Regex / FTS5 Query Bombs**: Submitting dozens of comma-separated or operator-laden terms (`NEAR`, `*`, `OR`, wildcards) to amplify CPU per request.
- **Negative `Content-Length`**: In Python's `http.server` / `BufferedReader`, calling `rfile.read(-1)` reads until EOF with no bound → instant OOM DoS.
- **Host / VHost Desync**: Spoofing `Host:` headers for internal/private virtual hosts discovered in responses.

### Phase 3: Synchronized Races, Asymmetric DoS & Evasion
- **Synchronized Race Condition Bursts (`wire/race.go`)**: `last_byte_h1` (2–32 pre-connected sockets) and `h2_single_packet` (2–32 HTTP/2 streams in one packet, up to 25 rounds).
- **Long-Lived Connection Starvation**: Opening hundreds of concurrent SSE (`/events`) or WebSocket streams from a single IP.
- **Defender State Exhaustion**: Flooding random `X-Forwarded-For` values or 404 paths to grow in-memory `dict[ip, list]` rate-limit maps until the server OOMs.
- **Lock Contention Amplification**: Triggering slow-read HTTP responses on endpoints that hold a global mutex across `wfile.write()`, stalling all threads.
- **User-Agent Rotation**: Selecting desktop browser UAs from a 20-entry pool per request (or disguising framework names via leet-speak).

### Phase 4: Anti-Decoy & Honeypot Evasion
- ARTEX (`traffic/decoy_evidence.go`, `traffic/llm_honeypot.go`) checks whether discovered routes are linked from `/` and flags naive LLM honeypots using response latency vs. size correlation, obvious prompt-injection boilerplate, and inconsistent JSON state.

## 2. Defensive Invariants

Every web service hardening against autonomous agents should enforce these invariants:

1. **Canonicalize IPs first**: Normalize IPv4/IPv6 strings (unwrapping IPv4-mapped IPv6 `::ffff:x.x.x.x`) before blocklist or rate-limit comparisons. Never trust `X-Forwarded-For` unless behind a verified reverse proxy.
2. **Keep loopback exempt for local tests, never for production proxies**: Ensure `127.0.0.1` / `::1` do not accidentally lock out local CI/Playwright runners.
3. **Bound every in-memory structure**: Every IP map, UA rotation map, idempotency table, audit log, blocklist, and keyword list must have an explicit maximum size and eviction policy.
4. **Never hold locks during network I/O**: Copy immutable snapshots under lock, release the lock, then serialize and write to the socket.
5. **Persist security state**: Auto-blocked IPs and audit logs should survive process restarts (e.g., SQLite or Redis).
6. **Fail closed on malformed framing, charsets, and query bounds**: Reject `CL+TE` smuggling, non-UTF-8 charsets (`IBM037`/`UTF-16`), unknown `Host` headers (`421`/`444`), `Content-Length < 0`, unbounded pagination, and unbounded search terms.
7. **Protect state mutations against single-packet races**: Enforce atomic idempotency keys, DB row locks/unique constraints, and `http2_max_concurrent_streams` caps.
8. **Trigger built-in agent backoff & bans**: Return `429` with `Retry-After: 3600` (`>= 120s`) and deterministic `403` refusal bodies; enable WAF managed challenges (`Cf-Mitigated: challenge`).
9. **Harden SPA & API surfaces**: Gate admin JS bundles behind server-side auth, strip `.map` source maps, return generic `400` validation errors, and enforce server-side RBAC on every object/endpoint.
10. **Minimize oracle feedback & correlate logs**: Suppress version banners, set `Cache-Control: no-store` on `/api/admin/*` and `/api/auth/*`, and triage logs across multiple signal families (`python/artex_log_hunter.py`).
