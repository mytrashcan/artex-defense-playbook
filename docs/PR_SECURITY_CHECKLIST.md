# PR & Pre-Deploy Security Checklist (ARTEX Defense)

Use this checklist when reviewing web backends, APIs, and reverse-proxy configs. See [ARTEX_CODEBASE_ANALYSIS.md](ARTEX_CODEBASE_ANALYSIS.md) for the exact source mapping.

## Edge, Routing & VHost Isolation
- [ ] Server version banners (`Server`, `X-Powered-By`) are suppressed or genericized.
- [ ] Unknown/spoofed `Host` headers are dropped (`default_server { return 444; }` in Nginx, `421` in app).
- [ ] Dual `Content-Length` + `Transfer-Encoding` smuggling and obfuscated `Transfer-Encoding` headers are rejected with `400`.
- [ ] Non-UTF-8 charset smuggling (`IBM037`, `IBM500`, `EBCDIC`, `UTF-16`, `UTF-32`) and quoted/extra `Content-Type` parameters are rejected with `415`.
- [ ] Decoy paths and prefixes (`/.env`, `/.git/`, `/.aws/`, `/wp-admin`, `/actuator/`, `/backup.sql`, `/artex_no_such_zzz_`, `/artex-probe-`, `/artexNullAction9191.action`) return `404` and auto-block non-loopback IPs across `GET`, `HEAD`, and `POST`.
- [ ] Raw request paths reject `..`, `%2e`, `%2f`, `%5c`, `%00`, `%252e`, `%252f`, `%255c`, `\`, and NUL bytes before routing.
- [ ] Static file serving resolves `realpath` and enforces a strict allowlist inside `WEB_DIR`.
- [ ] Public `.map` source maps, `/swagger*`, `/openapi.json`, `/api-docs`, `/redoc`, `/graphiql`, `/playground`, and `/debug/pprof` are disabled or gated behind authentication.

## Rate Limiting, Race Protection & Defender Stability
- [ ] 404 burst probing triggers IP auto-blocking.
- [ ] `429` rate-limit and banned-IP responses include **`Retry-After >= 120`** (e.g., `3600`) to trigger ARTEX's `TargetHealthTracker` host ban cooldown.
- [ ] Blocked-IP `403` responses return a deterministic body (same normalized hash across routes).
- [ ] Managed WAF bot challenges (`Cf-Mitigated: challenge`, `X-Amzn-Waf-Action: challenge`) are enabled where appropriate.
- [ ] Critical state-changing endpoints enforce **atomic idempotency keys** and DB row locks / unique constraints to defeat `last_byte_h1` and `h2_single_packet` race bursts.
- [ ] Edge HTTP/2 caps concurrent streams (`http2_max_concurrent_streams 16;`).
- [ ] Concurrent SSE / WebSocket streams are capped per IP (`503` on overflow).
- [ ] Per-IP User-Agent rotation (e.g. `>= 4` distinct UAs in a short window) is tracked in a bounded map and throttled/blocked.
- [ ] All in-memory IP tracking maps, UA maps, idempotency stores, and blocklists have hard upper bounds with pruning/eviction.
- [ ] No mutex/lock is held while writing HTTP response bytes to a client socket.
- [ ] Blocked IPs and audit logs are persisted across restarts.

## Input, Query & Parameter Bounds
- [ ] `Content-Length` is parsed safely and rejected when `< 0`, boolean, hex, non-numeric, or `> MAX_BODY_SIZE`.
- [ ] All `limit`, `offset`, and `days` query parameters are clamped to `[lo, hi]` (never allowing `LIMIT -1`).
- [ ] Duplicate query parameter keys (HPP) are rejected or normalized consistently on sensitive endpoints.
- [ ] Full-text search (`FTS5` / `LIKE`) sanitizes operators/wildcards and caps both term count and per-term length.
- [ ] Client IP addresses are canonicalized (including unwrapping `::ffff:x.x.x.x`) before comparison, and admins cannot self-block.
- [ ] Unauthenticated `400` validation errors return generic messages (no field-name or enum enumeration for `skills/api-recon`).

## Auth, SPA Hardening & Response Headers
- [ ] Every object read/write enforces server-side RBAC and tenant/ownership checks (counters `AuthMatrix` IDOR/BOLA replay).
- [ ] Admin SPA JS bundles/chunks are gated behind server-side authentication (not hidden purely by client-side route guards).
- [ ] State-changing admin/auth `POST` endpoints enforce CSRF headers and admin authorization.
- [ ] `/api/admin/*` and `/api/auth/*` responses include `Cache-Control: no-store`.
- [ ] External links (`target="_blank"`) include `rel="noopener noreferrer"`.
- [ ] Production CSP omits `'unsafe-inline'` for `script-src`.

## Detection, Canaries & Log Triage
- [ ] Access logs capture UTC timestamps, client IP, status, `User-Agent`, and custom headers (`X-P` on IIS).
- [ ] Canary/honeypot routes maintain constant fast latency, deterministic state, and avoid obvious LLM-boilerplate phrases.
- [ ] Periodic log triage runs `python -m python.artex_log_hunter <logfile>` using multi-family correlation (never alerting solely on generic `curl/` or `python-requests`).
