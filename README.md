# ARTEX Defense Playbook

[![CI](https://github.com/mytrashcan/artex-defense-playbook/actions/workflows/ci.yml/badge.svg)](https://github.com/mytrashcan/artex-defense-playbook/actions/workflows/ci.yml)

**Practical defense-in-depth patterns, drop-in middlewares, edge rules, and self-verification tests against ARTEX-class autonomous AI security agents and automated app-layer abuse.**

> **한국어 요약**: 자율형 AI 보안 에이전트(ARTEX 계열)의 고속 정찰·적응형 익스플로잇·앱 레이어 DoS 패턴에 대응하기 위한 **실전 방어 코드(Python/Node/Nginx/Cloudflare WAF)**, **PR 보안 체크리스트**, **자가 검증 테스트 스위트**, **AI 에이전트용 `SKILL.md`** 모음집입니다.

---

## Why Autonomous Agents Are Different

Traditional scanners fire static wordlists and stop on generic HTTP errors. **Autonomous offensive agents** (ARTEX-class LLM/tool-loop systems) operate in closed feedback loops:

| Dimension | Traditional Bot / Scanner | ARTEX-Class Autonomous Agent |
|---|---|---|
| **Recon** | Static path brute-force | Adaptive probing of `.env`, `.git/`, `/actuator/`, backup files, and API schemas based on response headers & error text |
| **Payload Chaining** | Single-shot signatures | Reads stack traces, banners, and validation messages to mutate payloads (e.g., double-encoded traversal `%252e%252e`, SQLite `LIMIT -1`, FTS5 operator bombs) |
| **Resource Exhaustion** | Simple HTTP flood | Surgical app-layer DoS: negative `Content-Length` (`rfile.read(-1)` OOM), unbounded search terms, long-lived SSE/WebSocket slot starvation, attacker-induced OOM on defender IP maps |
| **Evasion** | Fixed IP / User-Agent | Rotates headers, mixes IPv4/IPv6 canonical forms, probes both `GET`/`HEAD`/`POST` |

---

## Defense-in-Depth Architecture

```mermaid
flowchart LR
    Req["Incoming HTTP Request"] --> Edge["Edge / WAF (Nginx / Cloudflare)"]
    Edge --> Norm["IP Canonicalization & Loopback Exemption"]
    Norm --> Trav["Path Traversal & Double-Encoding Gate"]
    Trav --> Decoy["Decoy Path / Prefix Trap (Auto-Block)"]
    Decoy --> Block["Blocked IP & Maintenance Gate (Lock-Free Write)"]
    Block --> Rate["Bounded-Memory Rate Limit & 404 Burst Guard"]
    Rate --> App["App-Layer Bounds (Content-Length, LIMIT/OFFSET, FTS/LIKE, SSE Cap)"]
    App --> Resp["Minimal Error Surface + no-store on Auth/Admin"]
```

---

## Repository Structure

```text
artex-defense-playbook/
├── python/
│   └── artex_guard.py            # Zero-dependency Python guard (SQLite persistence, banner mixin, FTS5/LIKE sanitizers)
├── node/
│   └── artex-guard.mjs           # Zero-dependency Node/Express ESM middleware + stream slot cap
├── edge/
│   ├── nginx-artex-defense.conf  # Drop-in Nginx rules (decoys, traversal, rate limits, 64KB cap, banner suppression)
│   └── cloudflare-waf-rules.md   # Ready-to-paste Cloudflare WAF expressions
├── docs/
│   ├── THREAT_MODEL.md           # Autonomous agent attack loop & invariants
│   └── PR_SECURITY_CHECKLIST.md  # Pre-merge & pre-deploy security checklist
├── agent-skill/
│   └── SKILL.md                  # Drop-in skill for AI coding agents (Antigravity, Claude Code, Cursor)
├── tests/
│   ├── test_artex_guard.py       # Benign pytest self-verification suite (23 tests)
│   └── test_artex_guard_node.mjs # Built-in node --test verification suite (8 tests)
├── .github/workflows/ci.yml      # GitHub Actions CI (ruff + pytest + node --test)
└── pyproject.toml                # Zero-config pytest discovery
```

---

## Quickstart

### 1. Python (zero dependencies, optional SQLite persistence)

```python
from python.artex_guard import (
    ArtexGuard,
    HardenedHTTPHandlerMixin,
    bound_search_terms,
    build_fts5_match,
    clamp_int,
    escape_like,
    validate_content_length,
)

# Pass db_path to persist blocked IPs & audit logs across restarts
guard = ArtexGuard(db_path="artex_ops.db")

# Inside your HTTP handler (GET / HEAD / POST):
decision = guard.inspect_request(client_ip=ip, raw_path=request.path, method=request.method)
if not decision.allowed:
    return Response(decision.message, status=decision.status_code)

# On 404 responses:
guard.record_probe_hit(client_ip=ip, raw_path=request.path)

# Bound query & body inputs to stop app-layer DoS:
limit = clamp_int(query.get("limit"), default=50, lo=1, hi=200)
terms = bound_search_terms(query.get("q", ""), max_terms=8, max_term_len=64)
fts_expr = build_fts5_match(terms)
like_pat = f"%{escape_like(terms[0])}%" if terms else ""
length = validate_content_length(headers.get("Content-Length"), max_bytes=65536)
```

### 2. Node.js / Express (zero dependencies, ESM)

```js
import express from 'express';
import {
  ArtexGuard,
  createArtexGuardMiddleware,
  sanitizeFts5Term,
  escapeLike,
} from './node/artex-guard.mjs';

const app = express();
app.disable('x-powered-by');

const guard = new ArtexGuard({
  apiRateLimit: 120,
  probeBurstLimit: 15,
  maxSsePerIp: 10,
});

app.use(createArtexGuardMiddleware({ guard, maxBodyBytes: 65536 }));
```

### 3. Run Self-Verification Tests Locally

```bash
# Python tests (23 tests — works out of the box via pyproject.toml)
pytest -v

# Node.js tests (8 tests — Node 18+)
node --test tests/test_artex_guard_node.mjs
```

---

## Core Defensive Invariants Covered

1. **Decoy Path & Prefix Traps**: Immediate auto-block on credential/recon paths (`/.env`, `/.git/`, `/.aws/`, `/wp-admin`, `/actuator/`, `/backup.sql`, etc.) across `GET`, `HEAD`, and `POST`.
2. **Double-Encoded Traversal Rejection**: Rejects `..`, `%2e`, `%2f`, `%5c`, `%00`, `%252e`, `%252f`, `%255c`, `\`, and NUL bytes across Python, Node, Nginx, and Cloudflare WAF before routing.
3. **IP Canonicalization & 404 Burst Auto-Blocking**: Unwraps IPv4-mapped IPv6 (`::ffff:x.x.x.x`), prevents admin self-block (`actor_ip`), deduplicates audit entries for already-blocked IPs, and auto-blocks rapid 404 probing within a sliding window.
4. **Defender-Safe Bounded Memory**: Hard caps on tracked IP maps (`max_tracked_ips`), blocklists (`max_blocked_ips`), and audit logs (`max_audit_logs`) so spoofed-IP floods cannot OOM the defense layer itself.
5. **Lock-Free Socket Writes & SQLite Persistence**: Copy snapshots (`blocked_snapshot()`, `audit_snapshot()`) under lock before writing to sockets; pass `db_path` in Python to persist blocked IPs and audit logs across restarts.
6. **App-Layer DoS Bounds**:
   - Reject negative, boolean, hex, or oversized `Content-Length` before reading the socket (prevents `rfile.read(-1)` OOM).
   - Clamp `limit` / `offset` / `days` query parameters (prevents SQLite `LIMIT -1` full-table dumps).
   - Bound search term count/length and sanitize FTS5 operators & LIKE wildcards (`%`, `_`, `\`).
   - Cap concurrent SSE / streaming connections per IP in Python, Node, and Nginx.
7. **Information & Cache Hardening**: Suppress server version banners (`HardenedHTTPHandlerMixin`, `X-Powered-By` removal, `server_tokens off`), never leak stack traces in HTTP errors, and enforce `Cache-Control: no-store` on `/api/admin/*` and `/api/auth/*`.

---

## Responsible Use

All test suites and examples in this repository use **benign local probes** intended solely for defending and verifying systems you own or are explicitly authorized to test.

## License

MIT — see [LICENSE](LICENSE).
