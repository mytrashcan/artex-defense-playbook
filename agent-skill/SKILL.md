---
name: artex-defense-audit
description: Audit a web backend or API against ARTEX-class autonomous security agent attack patterns (high-speed recon, decoy probing, double-encoded traversal, app-layer DoS, lock-held socket writes, and unbounded defender state).
---

# ARTEX-Class Autonomous Agent Defense Audit

When asked to harden or audit a web service against automated / autonomous agent attacks, inspect and fix the following areas systematically:

## 1. Recon & Traversal Gates
- Verify decoy paths (`/.env`, `/.git/`, `/.aws/`, `/wp-admin`, `/actuator/`, `/backup.sql`, etc.) are trapped on `GET`, `HEAD`, and `POST`.
- Verify raw URLs reject `..`, `%2e`, `%2f`, `%252e`, `%252f`, `\`, and `\x00` before routing.
- Verify server version banners and stack traces are not exposed to clients.

## 2. App-Layer Resource Exhaustion (DoS)
- Check every `Content-Length` read: reject `< 0` (prevents `read(-1)` OOM) and `> MAX_BODY_SIZE`.
- Check every `limit` / `offset` / `days` query param: clamp to safe `[lo, hi]` bounds (prevents SQLite `LIMIT -1` full-table dump).
- Check every search/FTS/LIKE endpoint: bound term count and per-term character length.
- Check SSE / WebSocket endpoints: enforce a per-IP concurrent connection cap.

## 3. Defender Self-Protection & Concurrency
- Ensure all per-IP hit maps and blocklists have hard maximum sizes with pruning/eviction.
- Canonicalize IPv4/IPv6 addresses before blocklist comparisons.
- Ensure no global lock is held across socket writes (`wfile.write` / `res.json`).
- Persist blocked IPs and audit logs so restarts do not wipe active defenses.

## 4. Auth & Cache Hardening
- Ensure `/api/admin/*` and `/api/auth/*` return `Cache-Control: no-store`.
- Verify CSRF and role checks on every state-changing endpoint, and prevent admin self-block.
