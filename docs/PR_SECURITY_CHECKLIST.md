# PR & Pre-Deploy Security Checklist (ARTEX Defense)

Use this checklist when reviewing web backends, APIs, and reverse-proxy configs.

## Edge & Routing
- [ ] Server version banners (`Server`, `X-Powered-By`) are suppressed or genericized.
- [ ] Decoy paths and prefixes (`/.env`, `/.git/`, `/.aws/`, `/wp-admin`, `/actuator/`, `/backup.sql`) return `404` and auto-block non-loopback IPs across `GET`, `HEAD`, and `POST`.
- [ ] Raw request paths reject `..`, `%2e`, `%2f`, `%252e`, `%252f`, `\`, and NUL bytes before routing.
- [ ] Static file serving resolves `realpath` and enforces a strict allowlist inside `WEB_DIR`.

## Rate Limiting & Defender Stability
- [ ] 404 burst probing triggers temporary or persistent IP auto-blocking.
- [ ] Public API endpoints (both `GET` and `POST`) enforce per-IP sliding-window rate limits.
- [ ] Concurrent SSE / WebSocket streams are capped per IP (`503` on overflow).
- [ ] All in-memory IP tracking maps and blocklists have hard upper bounds with pruning/eviction.
- [ ] No mutex/lock is held while writing HTTP response bytes to a client socket.
- [ ] Blocked IPs and audit logs are persisted across restarts.

## Input & Query Bounds
- [ ] `Content-Length` is parsed safely and rejected when `< 0` or `> MAX_BODY_SIZE`.
- [ ] All `limit`, `offset`, and `days` query parameters are clamped to `[lo, hi]` (never allowing `LIMIT -1`).
- [ ] Full-text search (`FTS5` / `LIKE`) sanitizes operators and caps both term count and per-term length.
- [ ] Client IP addresses are canonicalized (`ipaddress`) before comparison, and admins cannot self-block.

## Auth, CSRF, and Response Headers
- [ ] State-changing admin/auth `POST` endpoints enforce CSRF headers and admin authorization.
- [ ] `/api/admin/*` and `/api/auth/*` responses include `Cache-Control: no-store`.
- [ ] External links (`target="_blank"`) include `rel="noopener noreferrer"`.
- [ ] Production CSP omits `'unsafe-inline'` for `script-src`.
