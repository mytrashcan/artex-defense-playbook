# Threat Model: Autonomous Offensive Agents (ARTEX-Class)

## 1. Attack Loop Overview

Autonomous security agents combine LLM reasoning with shell/HTTP tool execution to run continuous **Observe → Hypothesize → Probe → Exploit → Pivot** loops at machine speed.

### Phase 1: High-Velocity Fingerprinting & Secret Hunting
- Probing high-value secret/config paths: `/.env`, `/.git/config`, `/.aws/credentials`, `/actuator/env`, `/backup.sql`, `/config.json`, `/wp-login.php`.
- Parsing `Server`, `X-Powered-By`, verbose 4xx/5xx error messages, and OpenAPI/GraphQL endpoints to map the exact runtime and framework.

### Phase 2: Adaptive Input & Parser Exploitation
- **Double-Encoded Path Traversal**: Sending `%252e%252e%252f` to bypass naive single-decode filters.
- **SQLite / SQL Boundary Abuse**: Passing `limit=-1` (in SQLite, `LIMIT -1` means *no limit* → full-table dump / memory exhaustion) or huge `offset` values.
- **Search / Regex / FTS5 Query Bombs**: Submitting dozens of comma-separated or operator-laden terms (`NEAR`, `*`, `OR`, wildcards) to amplify CPU per request.
- **Negative `Content-Length`**: In Python's `http.server` / `BufferedReader`, calling `rfile.read(-1)` reads until EOF with no bound → instant OOM DoS.

### Phase 3: Asymmetric Resource & Defender Exhaustion
- **Long-Lived Connection Starvation**: Opening hundreds of concurrent SSE (`/events`) or WebSocket streams from a single IP.
- **Defender State Exhaustion**: Flooding random `X-Forwarded-For` values or 404 paths to grow in-memory `dict[ip, list]` rate-limit maps until the server OOMs.
- **Lock Contention Amplification**: Triggering slow-read HTTP responses on endpoints that hold a global mutex across `wfile.write()`, stalling all threads.

## 2. Defensive Invariants

Every web service hardening against autonomous agents should enforce these invariants:

1. **Canonicalize IPs first**: Normalize IPv4/IPv6 strings via `ipaddress` before blocklist or rate-limit comparisons. Never trust `X-Forwarded-For` unless behind a verified reverse proxy.
2. **Keep loopback exempt for local tests, never for production proxies**: Ensure `127.0.0.1` / `::1` do not accidentally lock out local CI/Playwright runners, while still validating proxy headers in production.
3. **Bound every in-memory structure**: Every IP map, audit log, blocklist, and keyword list must have an explicit maximum size and eviction policy.
4. **Never hold locks during network I/O**: Copy immutable snapshots under lock, release the lock, then serialize and write to the socket.
5. **Persist security state**: Auto-blocked IPs and audit logs should survive process restarts (e.g., SQLite or Redis), not vanish in RAM.
6. **Fail closed on malformed framing and query bounds**: Explicitly reject `Content-Length < 0`, clamp all pagination parameters, and bound search term counts/lengths.
7. **Minimize oracle feedback**: Suppress version banners, return generic JSON error payloads, and mark admin/auth responses `Cache-Control: no-store`.
