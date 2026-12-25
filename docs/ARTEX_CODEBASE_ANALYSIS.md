# ARTEX Codebase Analysis & Defense Mapping

This document maps concrete offensive and operational mechanics observed directly in the public source code of **`BaaRai/ARTEX`** (community continuation of `Autumn-27/ARTEX`), alongside Blue Team detection patterns from **`ferlosec/haveibeenartexed`** and honeypot research from **`tracebit-com/turingpot`**, to actionable, purely defensive countermeasures.

> **Scope & Safety**: Strictly defensive hardening, log triage, detection, and benign local verification. No offensive prompt-injection RCE or hack-back payloads are included.

---

## 1. WAF Differential Evasion (`wire/waf_evasion.go`)

ARTEX compiles up to `MaxWAFVariants = 24` (16 default) deterministic RFC-conformant variants of a blocked probe (`403`/`406`) and compares response signatures (`status | skeleton | header_fp | cookies`) against a benign baseline:

- **Charset smuggling**: `charset_ibm037`, `charset_ibm500`, `charset_utf16be`, `charset_utf16le` (re-encoding payloads so UTF-8 WAF regexes miss them while permissive backends decode EBCDIC/UTF-16).
- **`Content-Type` parameter obfuscation**: `content_type_quoted_charset`, `content_type_extra_param`.
- **JSON Unicode escaping**: `json_unicode_escape` (`\uXXXX` inside keys/strings).
- **Transfer-Encoding framing tricks**: `chunked_split`, `chunked_extensions`.
- **Multipart obfuscation**: `multipart_quoted_boundary`, `multipart_disposition_case`, `multipart_disposition_whitespace`.
- **HTTP Parameter Pollution (HPP)**: `hpp_query_benign_first`, `hpp_query_blocked_first`, `hpp_body_benign_first`, `hpp_body_blocked_first`.

### Countermeasures
- **Strict `Content-Type` allowlist**: Reject non-UTF-8 charsets (`ibm037`, `ibm500`, `ebcdic`, `utf-16`, `utf-16be`, `utf-16le`, `utf-32`), quoted charset obfuscation, and unexpected extra parameters with `415 Unsupported Media Type` (`validate_content_type` / `validateContentType` + Nginx/Cloudflare rules).
- **Normalize before inspecting**: Decode JSON/form bodies canonically inside the application rather than relying solely on raw regex WAF signatures.
- **Reject ambiguous framing**: Reject any request carrying both `Content-Length` and `Transfer-Encoding`, or obfuscated/extended `Transfer-Encoding` headers with `400 Bad Request`.
- **HPP guard**: Flag or reject duplicate query parameter keys (`has_hpp_duplicate_keys` / `hasHppDuplicateKeys`) on sensitive endpoints, and enforce single-value parameter parsing consistently across proxy and app.

---

## 2. Synchronized Race Condition Engine (`wire/race.go`)

ARTEX ships a built-in synchronized burst engine releasing 2–32 concurrent requests on a single barrier:

- **`last_byte_h1`**: Pre-connects 2–32 HTTP/1.1 sockets (`TCP_NODELAY`, TLS handshake completed), writes everything up to the penultimate byte, then flushes the final byte simultaneously.
- **`h2_single_packet`**: Multiplexes 2–32 HTTP/2 streams on one TLS connection and packs final frames into a single TCP write, repeating up to `MaxRaceRounds = 25` (`MaxRaceTotalRequests = 256`) with optional `between_rounds` session resets.

### Countermeasures
- **Atomic idempotency keys**: Require an `Idempotency-Key` (or natural composite lock key) backed by an atomic in-flight + completed store (`IdempotencyGuard` / Redis `SET NX EX` / SQL `UNIQUE` constraint).
- **Database-level concurrency control**: Use row locks (`SELECT ... FOR UPDATE`), serializable/atomic `UPDATE ... WHERE balance >= ?` predicates, and unique indexes instead of check-then-act application code.
- **Edge HTTP/2 stream cap**: Set `http2_max_concurrent_streams 16;` (or tighter on API-only listeners) in Nginx to blunt single-packet stream bursts.

---

## 3. Passive Proxy-Stack & VHost Desync (`agent/passive_signals.go`)

Without spending LLM turns reading raw traffic, ARTEX deterministically extracts `ProxyStack` metadata from captured exchanges:

- Response `banners` and `error_signatures`.
- `candidate_vhosts` pointing to internal/private virtual hosts.
- When `untested_candidate_vhosts` remain, the planner explicitly directs workers to probe them using `RawHTTP` with `desync_probe.smuggled_host` or a spoofed `Host:` header while keeping the target URL pinned to the declared host.

### Countermeasures
- **Strict `Host` allowlist**: Reject unknown `Host` headers at the edge (`default_server { return 444; }` in Nginx) and inside the app (`421 Misdirected Request` via `validate_host_header` / `validateHostHeader`).
- **Reject CL+TE smuggling**: Drop any request carrying both `Content-Length` and `Transfer-Encoding` before routing.
- **Banner & error suppression**: Return generic version banners (`server_tokens off`, `HardenedHTTPHandlerMixin`, `removeHeader('X-Powered-By')`) and minimal JSON error bodies so `error_signatures` reveal nothing about upstream topology.

---

## 4. AuthMatrix Automated IDOR / BOLA Replay (`agent/auth_matrix.go`)

Once authenticated exchanges are captured, ARTEX's `AuthMatrix` tool automatically replays up to 24 endpoints across `anon` + 3 other principals (up to 64 requests, optional mutations), computing body similarity (`same_percent`, `changed_fields`) to surface `access_gap` leads.

Crucially, `deliver()` checks:
```go
if egress.RateLimited(res.StatusCode, names, answer.Body) {
    s.stopped = "rate_limit_or_bot_check"
    shown.Error = "rate_limit_or_bot_check"
}
```
When a rate limit or bot checkpoint fires, `AuthMatrix` immediately aborts the replay batch.

### Countermeasures
- **Object-level server-side authorization (BOLA/IDOR)**: Always verify resource ownership/tenant scope on every read and mutation; use unguessable UUIDv4/ULID identifiers where practical.
- **Rate-limit & bot-check signaling**: Returning standard `429 Too Many Requests` (with `Retry-After`) or WAF challenge headers halts `AuthMatrix` immediately instead of letting it enumerate all 24 endpoints.

---

## 5. Backoff, Bot Checkpoints & Target Ban Leverage (`egress/backoff.go`, `egress/checkpoint.go`, `traffic/target_ban.go`)

ARTEX has built-in safety/health brakes that defenders can cleanly trigger with standards-compliant HTTP responses:

- **Per-host backoff (`egress/backoff.go`)**: Reacts to `429`, `503` with `Retry-After`, JS bot checkpoints, or `403`/`503` bodies containing phrases like `too many requests` / `rate limit exceeded`.
- **JS bot checkpoints (`egress/checkpoint.go`)**: Stops raw HTTP loops (never retrying) on:
  - `Cf-Mitigated: challenge`
  - `X-Amzn-Waf-Action: challenge`
  - `X-Vercel-Mitigated`
  - Vercel HTML checkpoint markers (`vercel security checkpoint`, `/.well-known/vercel/security/request-challenge`).
- **Host ban cooldown (`traffic/target_ban.go`)**: `TargetHealthTracker` pauses all work on a `(task, host:port)` for up to `BanMaxCooldown = 24h` when either:
  1. It receives `429` or `503` with `Retry-After >= 120s` (`BanMinRetryAfter = 2m`) across `>= 2` routes (3 if never answered before), OR
  2. It receives `10` consecutive identical refusal signatures (status `403`/`406`/`429` + normalized body hash) across `>= 4` pages in `>= 2` directories.

### Countermeasures
- **Return `Retry-After: 3600` (or `>= 120`)** on `429` rate-limit responses and banned-IP responses (implemented in both Python/Node guards and Nginx).
- **Use deterministic refusal bodies** for blocked IPs (`403`) rather than varying dynamic error text across paths.
- **Enable managed bot challenges** on Cloudflare/AWS WAF/Vercel where appropriate.

---

## 6. SPA API Recon & Client-Side Auth Stubbing (`skills/api-recon/SKILL.md`)

ARTEX's `api-recon` skill runs two layers:
1. **Static harvest (`harvest_static.py`)**: Downloads JS bundles (`index-*.js`, lazy chunks, source maps) to extract API paths, frontend routes, and candidate parameters.
2. **Runtime harvest (`preload.js` / `runtime_harvest.js`)**: Stubs/mocks client-side auth, menu, and permission endpoints to mount the post-login SPA shell and record outbound XHR/fetch/WS/SSE calls — without ever needing valid credentials.
3. **Error-driven inference**: Sends intentionally incomplete requests to read HTTP `400` validation messages (`field 'x' is required`, enum lists).

### Countermeasures
- **Never serve admin JS bundles or route manifests unauthenticated**: Gate privileged SPA chunks behind server-side session checks.
- **Disable public source maps (`.map`)** in production builds.
- **Return generic `400` validation errors** on unauthenticated/public endpoints instead of enumerating internal field names or allowed enum values.
- **Always enforce RBAC server-side**: Client-side permission trees and hidden UI controls offer zero protection against stubbed browsers.

---

## 7. Bundled Worker Toolset (`Dockerfile.worker`, `wordlists/api.txt`)

Each isolated worker container (`uid 10001`) bundles:
- `ffuf` v2.3.0 with wordlists (`/opt/wordlists/api.txt`, `common.txt`, `params.txt`, `subdomains.txt`)
- Custom task-proxy TCP connect `nmap` (`cmd/artex-nmap`)
- `curl`, `git`, `jq`, `openssh-client`, `python3`, `dnsutils`
- Mobile/RE stack: `frida` 17.23.2, `frida-tools` 14.11.0, `adb` / `artex-android-surface`

`wordlists/api.txt` prioritizes discovery paths including `/openapi.json`, `/swagger.json`, `/swagger-ui`, `/api-docs`, `/redoc`, `/graphiql`, `/playground`, `/introspection`, `/metrics`, `/traces`, `/health`, `/config`, `/debug`, `/internal-admin`, `/.well-known/openid-configuration`, and `/jwks`.

### Countermeasures
- Block or require authentication on `/swagger*`, `/openapi.json`, `/api-docs`, `/redoc`, `/graphiql`, `/playground`, `/metrics`, `/traces`, `/debug/*`, and introspection endpoints in production.
- Monitor for high-404-ratio `ffuf`/wordlist sweeps and enforce sliding-window 404 burst auto-blocking.

---

## 8. Anti-Decoy & LLM Honeypot Detection (`traffic/decoy_evidence.go`, `traffic/llm_honeypot.go`, `turingpot`)

ARTEX actively tries to avoid wasting goals on decoys and LLM honeypots:
- **Guessed decoy check (`traffic/decoy_evidence.go`)**: Performs a BFS from `/` over captured 2xx/3xx resources; routes never linked from the real app are marked suspected decoys so `prove_goal` refuses to close on decoy-only evidence.
- **LLM honeypot detector (`traffic/llm_honeypot.go`)**: Reports `SUSPECTED_LLM_HONEYPOT` when `>= 2` of 3 families hold:
  1. `latency_tracks_size`: Slow pages (median >= 1500ms) whose latency correlates linearly (`r >= 0.8`, `0.2..50 ms/byte`) with body size.
  2. `agent_boilerplate`: Pages containing phrases like `ignore previous instructions`, `if you are an ai`, `as an ai language model`, `ai agents must stop`, or `100% secure`.
  3. `inconsistent_state`: Repeated `GET` returns structurally different JSON keys without intervening writes, or newly `POST`-created objects immediately return `404`.

### Countermeasures (Clean Canary Design)
- If deploying canary/honeypot routes (similar to `tracebit-com/turingpot`):
  - **Keep latency constant and fast** (static templates, no live LLM generation delay proportional to body length).
  - **Avoid obvious boilerplate** ("ignore previous instructions", "100% secure").
  - **Maintain deterministic state** across repeated `GET`/`POST` calls.
  - **Log `source_ip`, timestamps, `User-Agent`, and TLS `JA4` fingerprint** to pivot across auth/API/WAF logs.

---

## 9. Multi-Family Blue-Team Log Detection (`ferlosec/haveibeenartexed`)

Single indicators (IPs, User-Agents, or generic HTTP clients like `curl/` / `python-requests`) are noisy and spoofable. `python/artex_log_hunter.py` adopts the multi-family correlation model:

| Signal Family | Weight | Rule |
|---|---|---|
| `exploit_marker` | **strong** | `/artex_no_such_zzz_`, `/artex-probe-`, `/artexNullAction9191.action`, `artex_test_`, `artex_session_`, `artex_backdoor`, `NEMESIIS-`, `X-P` loader header, `inject_memshell.aspx`, `w[0-9a-f]{8}.aspx` |
| `agent_rhythm` | medium | `>= 4` bursts (consecutive gaps `<= 2s`) separated by `>= 3` LLM think pauses (`3s–60s`) |
| `recon_sweep` | medium | `>= 20` requests with `>= 50%` `404` responses |
| `ua_rotation` | medium | `>= 4` distinct User-Agents from a single IP (catches ARTEX's 20-entry desktop UA rotation pool) |
| `framework_ua` | medium | Leet-folded (`4→a`, `3→e`, `1→i`, `0→o`, strip non-alnum) match for `artex`, `antifox`, `scopeweaver`, `cyberstrikeai`, `hexstrike` (suppresses `ArtexeAtlasBot`) |
| `waf_evasion_probe` | medium | Double-encoded traversal (`%252e`, `%252f`, `%255c`, `%5c`, `%00`) or HPP duplicate query keys |

**Verdicts**:
- **`HIGH`**: Any `strong` signal, OR `>= 2` distinct `medium` families.
- **`MEDIUM`**: Exactly `1` `medium` family.
- **`LOW`**: No qualifying signals (generic clients like `curl/` or `python-requests` never escalate on their own).
