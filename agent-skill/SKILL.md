---
name: artex-defense-audit
description: Audit a web backend, API, SPA, or reverse-proxy config against ARTEX-class autonomous security agent attacks (WAF charset/HPP evasion, synchronized H2 races, VHost desync, AuthMatrix IDOR replay, SPA auth-stubbing recon, app-layer DoS, and multi-family log detection).
---

# ARTEX-Class Autonomous Agent Defense Audit

When asked to harden or audit a web service against ARTEX or similar autonomous offensive frameworks, inspect and fix these areas systematically (see `docs/ARTEX_CODEBASE_ANALYSIS.md` for source-level rationale):

## 1. Edge, Framing & WAF Evasion (`wire/waf_evasion.go`, `agent/passive_signals.go`)
- Reject non-UTF-8 charsets (`IBM037`, `IBM500`, `EBCDIC`, `UTF-16`, `UTF-32`), quoted charsets, and unexpected extra `Content-Type` parameters with `415`.
- Reject dual `Content-Length` + `Transfer-Encoding` smuggling and obfuscated `Transfer-Encoding` headers with `400`.
- Enforce strict `Host` allowlists (`444` at Nginx `default_server`, `421` in app) to defeat `candidate_vhosts` / `desync_probe` attacks.
- Reject or normalize duplicate query parameter keys (HPP) on sensitive endpoints.
- Verify raw URLs reject `..`, `%2e`, `%2f`, `%5c`, `%00`, `%252e`, `%252f`, `%255c`, `\`, and `\x00` before routing.
- Verify server version banners (`Server`, `X-Powered-By`) and stack traces are suppressed.

## 2. Synchronized Races & Replay (`wire/race.go`, `agent/auth_matrix.go`)
- Check every sensitive state mutation (credits, coupons, votes, orders, resets) for atomic idempotency keys, DB row locks (`FOR UPDATE`), or unique constraints against `last_byte_h1` / `h2_single_packet` bursts.
- Cap HTTP/2 concurrent streams at the edge (`http2_max_concurrent_streams 16;`).
- Verify object-level ownership/tenant authorization (BOLA/IDOR) on every read and write endpoint.

## 3. Recon, SPA Hardening & Error Oracles (`skills/api-recon`, `wordlists/api.txt`)
- Block or require auth on `.map` source maps, `/swagger*`, `/openapi.json`, `/api-docs`, `/redoc`, `/graphiql`, `/playground`, and `/debug/pprof`.
- Gate admin SPA JS chunks behind server-side sessions (client-side route guards are trivially stubbed).
- Return generic `400` validation errors on unauthenticated endpoints so agents cannot infer hidden parameters/enums.
- Trap decoy paths (`/.env`, `/.git/`, `/.aws/`, `/wp-admin`, `/actuator/`, `/backup.sql`, `/artex_no_such_zzz_`, `/artex-probe-`, `/artexNullAction9191.action`) and NemesIIS `X-P` header / markers on `GET`, `HEAD`, and `POST`.

## 4. App-Layer DoS, Agent Backoff & Defender Stability (`traffic/target_ban.go`)
- Return `Retry-After: 3600` (`>= 120s`) on `429` rate-limit and banned-IP responses, and deterministic `403` bodies so ARTEX's `TargetHealthTracker` pauses the host.
- Validate `Content-Length`: reject `< 0`, boolean, hex, or `> MAX_BODY_SIZE`.
- Clamp all `limit` / `offset` / `days` query params (prevent SQLite `LIMIT -1`).
- Bound search term count/length and sanitize FTS5 operators & LIKE wildcards.
- Cap concurrent SSE/WebSocket streams per IP, bound all in-memory IP/UA/idempotency maps, canonicalize IPs (`::ffff:x.x.x.x`), never hold locks across socket writes, and persist blocked IPs + audit logs.

## 5. Auth, Cache & Log Triage (`haveibeenartexed`)
- Ensure `/api/admin/*` and `/api/auth/*` return `Cache-Control: no-store`.
- Verify CSRF and role checks on every state-changing endpoint, and prevent admin self-block.
- Run multi-family log triage (`python -m python.artex_log_hunter <logfile>`) checking exploit markers, agent rhythm, recon sweeps, UA rotation, leet-folded framework UAs (suppressing `ArtexeAtlasBot`), and WAF-evasion probes.
