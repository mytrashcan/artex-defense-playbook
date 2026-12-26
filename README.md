# ARTEX Defense Playbook

[![CI](https://github.com/mytrashcan/artex-defense-playbook/actions/workflows/ci.yml/badge.svg)](https://github.com/mytrashcan/artex-defense-playbook/actions/workflows/ci.yml)

**Source-grounded defense-in-depth patterns, zero-dependency middlewares, edge WAF rules, multi-family log triage, and self-verification tests against `BaaRai/ARTEX` and other autonomous AI security agents.**

> **한국어 요약**: **`BaaRai/ARTEX` 실제 소스코드**, **`ferlosec/haveibeenartexed`**, **`tracebit-com/turingpot`** 분석을 기반으로, 자율형 AI 보안 에이전트의 정찰·WAF 우회·동기화 레이스·IDOR 자동 리플레이·앱 레이어 DoS를 방어하는 **실전 코드(Python/Node/Nginx/Cloudflare WAF)**, **로그 헌팅 CLI**, **PR 체크리스트**, **AI 에이전트용 `SKILL.md`** 모음집입니다.

---

## Source-to-Defense Matrix (`BaaRai/ARTEX` → Countermeasures)

See [docs/ARTEX_CODEBASE_ANALYSIS.md](docs/ARTEX_CODEBASE_ANALYSIS.md) for the complete technical breakdown.

| ARTEX / Blue-Team Source Module | Attack / Operational Behavior | Defense Implemented Here |
|---|---|---|
| `wire/waf_evasion.go` | 16 deterministic WAF differential variants (`IBM037`/`IBM500`/`UTF-16BE`/`UTF-16LE` charsets, quoted/extra `Content-Type` params, chunked extensions, HPP duplicate keys) | `validate_content_type` / `validateContentType` (`415`), `has_request_smuggling_headers` (`400`), `has_hpp_duplicate_keys` (`400`), Nginx/Cloudflare rules |
| `wire/race.go` | Synchronized `last_byte_h1` & `h2_single_packet` bursts (2–32 concurrent requests, up to 25 rounds) | Atomic `IdempotencyGuard` (Python & Node) + Nginx `http2_max_concurrent_streams 16;` |
| `agent/passive_signals.go` | Extracts banners, error signatures, and `candidate_vhosts`; probes spoofed `Host:` headers / `desync_probe` | Strict `Host` allowlist (`421` in app, `444` at Nginx `default_server`), CL+TE drop, banner/error suppression |
| `agent/auth_matrix.go` | Automated IDOR/BOLA replay across `anon` + 3 accounts; halts immediately on `egress.RateLimited()` | Server-side object authorization checklist + `429`/`Retry-After` & WAF challenge signaling |
| `egress/backoff.go`, `egress/checkpoint.go`, `traffic/target_ban.go` | Halts raw HTTP retries on `Cf-Mitigated: challenge` / `X-Amzn-Waf-Action: challenge` / `X-Vercel-Mitigated`; enters up to 24h host ban cooldown on `Retry-After >= 120s` across `>= 2` routes | `Retry-After: 3600` attached to `429`/`403` ban responses (Python, Node, Nginx) + Cloudflare Managed Challenge rules |
| `skills/api-recon`, `Dockerfile.worker`, `wordlists/api.txt` | Static JS bundle/source-map harvesting, client-side auth stubbing, `ffuf` discovery (`/openapi.json`, `/swagger.json`, `/graphiql`, `/debug/pprof`) | Block `.map` / API docs / debug routes at edge, gate admin SPA chunks server-side, generic `400` validation errors |
| `traffic/decoy_evidence.go`, `traffic/llm_honeypot.go`, `turingpot` | BFS linked-route check from `/`; flags naive LLM honeypots via latency-vs-size correlation, prompt boilerplate, and inconsistent JSON | Clean canary design guide (constant fast latency, deterministic state, no boilerplate, IP/JA4 logging) |
| `ferlosec/haveibeenartexed` | Multi-family detection (exploit markers, NemesIIS `X-P`, agent rhythm, recon sweeps, UA rotation, leet-folded UAs, `ArtexeAtlasBot` suppression) | `python/artex_log_hunter.py` CLI + real-time UA rotation / leet-fold / `X-P` / marker guards |

---

## Defense-in-Depth Architecture

```mermaid
flowchart LR
    Req["Incoming HTTP Request"] --> Edge["Edge / WAF (Nginx / Cloudflare)"]
    Edge --> Host["Host Allowlist (421/444) & CL+TE Smuggling Gate (400)"]
    Host --> CT["Charset / Content-Type Gate (415) & Traversal/HPP Gate (400)"]
    CT --> Decoy["ARTEX Marker / X-P / Decoy Trap (Auto-Block)"]
    Decoy --> UA["Leet-Fold UA & UA-Rotation Guard (403/429 + Retry-After)"]
    UA --> Rate["Bounded-Memory Rate Limit & 404 Burst Guard (Retry-After >= 120s)"]
    Rate --> App["App-Layer Bounds (Content-Length, LIMIT/OFFSET, FTS/LIKE, SSE Cap, IdempotencyGuard)"]
    App --> Resp["Minimal Error Surface + no-store on Auth/Admin"]
```

---

## Repository Structure

```text
artex-defense-playbook/
├── python/
│   ├── artex_guard.py            # Zero-dependency Python guard (SQLite persistence, WAF evasion/Host/UA/Idempotency guards, banner mixin, FTS5/LIKE)
│   └── artex_log_hunter.py       # Zero-dependency Nginx/Apache/IIS multi-family log triage CLI
├── node/
│   └── artex-guard.mjs           # Zero-dependency Node/Express ESM middleware (full feature parity)
├── edge/
│   ├── nginx-artex-defense.conf  # Drop-in Nginx rules (Host drop, H2 stream cap, charset, markers, source maps, Retry-After 3600)
│   └── cloudflare-waf-rules.md   # Ready-to-paste Cloudflare WAF expressions (Rules 1–7 + Cf-Mitigated note)
├── docs/
│   ├── assets/
│   │   ├── live-detection-2026-12-26.png
│   │   └── live-detection-2026-12-26-secret-sweep.png
│   ├── ARTEX_CODEBASE_ANALYSIS.md # Deep source analysis of BaaRai/ARTEX, haveibeenartexed & turingpot
│   ├── FIELD_OBSERVATIONS.md      # Real-world live detection logs & operational takeaways
│   ├── THREAT_MODEL.md            # Autonomous agent attack loop & defensive invariants
│   └── PR_SECURITY_CHECKLIST.md   # Pre-merge & pre-deploy security checklist
├── agent-skill/
│   └── SKILL.md                   # Drop-in skill for AI coding agents (Antigravity, Claude Code, Cursor)
├── tests/
│   ├── test_artex_guard.py        # Benign pytest suite (38 tests)
│   ├── test_artex_log_hunter.py   # Log triage pytest suite (6 tests)
│   └── test_artex_guard_node.mjs  # Built-in node --test suite (13 tests)
├── .github/workflows/ci.yml       # GitHub Actions CI (ruff + pytest + node --test)
└── pyproject.toml                 # Zero-config pytest discovery
```

---

## Quickstart

### 1. Python (zero dependencies, optional SQLite persistence)

```python
from python.artex_guard import (
    ArtexGuard,
    IdempotencyGuard,
    bound_search_terms,
    build_fts5_match,
    clamp_int,
    escape_like,
    validate_content_length,
)

guard = ArtexGuard(
    allowed_hosts=frozenset({"example.com", "api.example.com"}),
    ban_retry_after_sec=3600,   # >= 120s triggers ARTEX TargetHealthTracker ban cooldown
    block_hpp=True,
    db_path="artex_ops.db",     # persists blocked IPs & audit logs across restarts
)
idem = IdempotencyGuard(ttl_sec=60.0)

decision = guard.inspect_request(
    client_ip=ip,
    raw_path=request.path_with_query,
    method=request.method,
    headers=dict(request.headers),
)
if not decision.allowed:
    return Response(decision.message, status=decision.status_code, headers=dict(decision.headers))

# Protect state-changing endpoints against H2 single-packet / last-byte H1 races:
if not idem.try_acquire(f"{user_id}:{idem_key}"):
    return Response("Duplicate request", status=409)
try:
    ...
    idem.release(f"{user_id}:{idem_key}", complete=True)
except Exception:
    idem.release(f"{user_id}:{idem_key}", complete=False)
    raise
```

### 2. Node.js / Express (zero dependencies, ESM)

```js
import express from 'express';
import { ArtexGuard, IdempotencyGuard, createArtexGuardMiddleware } from './node/artex-guard.mjs';

const app = express();
app.disable('x-powered-by');

const guard = new ArtexGuard({
  allowedHosts: ['example.com', 'api.example.com'],
  banRetryAfterSec: 3600,
  maxDistinctUasPerIp: 4,
  blockHpp: true,
  apiRateLimit: 120,
  probeBurstLimit: 15,
  maxSsePerIp: 10,
});
const idem = new IdempotencyGuard({ ttlSec: 60 });

app.use(createArtexGuardMiddleware({ guard, maxBodyBytes: 65536 }));
```

### 3. Log Triage CLI (`artex_log_hunter.py`)

```bash
# Scan Nginx/Apache Combined or IIS W3C logs for multi-family ARTEX indicators
python -m python.artex_log_hunter /var/log/nginx/access.log

# JSON output for SIEM / alerting pipelines
python -m python.artex_log_hunter /var/log/nginx/access.log --json
```

### 4. Run Self-Verification Tests Locally

```bash
# Python tests (44 tests — works out of the box via pyproject.toml)
pytest -v

# Node.js tests (13 tests — Node 18+)
node --test tests/test_artex_guard_node.mjs
```

---

## Live Field Observations

### 2026-12-26 (00:55 KST) — Automated PHP/WordPress Recon Sweep

![Live artex-guard detection log (2026-12-26)](docs/assets/live-detection-2026-12-26.png)

- **`00:55:43` (`ARTEX 스캔 차단`)**: `/worksec.php` (not in `DEFAULT_DECOY_PATHS` or `DEFAULT_DECOY_PREFIXES`) triggered the sliding-window 404/probe burst auto-block (`record_probe_hit`).
- **`00:55:46` (`ARTEX 정찰 탐지`, `+3s`)**: `/wp-admin.php` matched the `"/wp-admin"` decoy prefix rule (`DEFAULT_DECOY_PREFIXES`).
- **`00:55:49` (`ARTEX 정찰 탐지`, `+6s`)**: `/wp-login.php` matched the exact decoy path rule (`DEFAULT_DECOY_PATHS`).

### 2026-12-26 (07:44–08:03 KST) — Two-Wave Secret & CVE Recon Sweep (19 Decoy Hits)

![Live artex-guard secret & CVE recon detection log (2026-12-26)](docs/assets/live-detection-2026-12-26-secret-sweep.png)

- **Wave 1 (`07:44:17`, 3 hits from `93.123.109.166`)**: WordPress plugin `readme.txt` probes (`litespeed-cache`, `backwpup`, `elementskit-lite`) matched `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`).
- **Wave 2 (`08:03:24–08:03:27`, 16 hits after a 19-min pause)**: Hit 7 exact secret/config decoys (`/actuator/env`, `/.env`, `/config.json`, `/.git/config`, `/phpinfo.php`, `/backup.sql`, `/.aws/credentials`) plus 9 prefix variants (`.env.{local,production,bak,old,prod}`, `/.git/config.bak`, `/wp-content/debug.log`, and both `GreenShift`/`greenshift` backup JSON paths).

Both captures reflect typical automated internet scanner traffic rather than confirmed `BaaRai/ARTEX` attribution, validating defense-in-depth between behavioral 404-burst blocking and case-insensitive decoy path/prefix traps in live traffic. See [docs/FIELD_OBSERVATIONS.md](docs/FIELD_OBSERVATIONS.md) for full timelines and operational takeaways.

---

## Responsible Use

All test suites, log triage tools, and edge rules in this repository are strictly for **defending and verifying systems you own or are explicitly authorized to protect**. No offensive prompt-injection or hack-back payloads are included.

## License

MIT — see [LICENSE](LICENSE).
