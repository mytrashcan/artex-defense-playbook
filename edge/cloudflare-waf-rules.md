# Cloudflare WAF Custom Rules (ARTEX Defense)

Ready-to-paste expressions for **Security → WAF → Custom rules** and **Rate limiting rules**.

> **How Cloudflare stops ARTEX**: In `BaaRai/ARTEX`'s `egress/checkpoint.go`, `DetectBotCheckpoint` explicitly recognizes **`Cf-Mitigated: challenge`** as a non-retryable JS bot checkpoint and stops raw HTTP retries immediately (including aborting `AuthMatrix` IDOR replay batches).

## Rule 1: Block Secret & Recon Decoy Probing
- **Action**: `Block` (or `Managed Challenge` to trigger `Cf-Mitigated: challenge`)
- **Expression**:
```text
(lower(http.request.uri.path) contains "/.env") or
(lower(http.request.uri.path) starts_with "/.git/") or
(lower(http.request.uri.path) starts_with "/.aws/") or
(lower(http.request.uri.path) starts_with "/wp-admin") or
(lower(http.request.uri.path) eq "/wp-login.php") or
(lower(http.request.uri.path) starts_with "/actuator/") or
(lower(http.request.uri.path) eq "/backup.sql") or
(lower(http.request.uri.path) eq "/phpinfo.php")
```

## Rule 2: Block Raw & Double-Encoded Path Traversal
- **Action**: `Block`
- **Expression**:
```text
(lower(http.request.uri) contains "..") or
(lower(http.request.uri) contains "%2e") or
(lower(http.request.uri) contains "%2f") or
(lower(http.request.uri) contains "%5c") or
(lower(http.request.uri) contains "%00") or
(lower(http.request.uri) contains "%252e") or
(lower(http.request.uri) contains "%252f") or
(lower(http.request.uri) contains "%255c")
```

## Rule 3: Rate-Limit Public API Abuse (Rate Limiting Rule)
- **Matching expression**:
```text
(http.request.uri.path starts_with "/api/") and
not (http.request.uri.path starts_with "/api/admin/") and
not (http.request.uri.path starts_with "/api/auth/")
```
- **Threshold**: `120 requests / 1 minute` per IP → Action: `Block` (ideally returning `429` with `Retry-After >= 120` to trigger ARTEX's `TargetHealthTracker` host ban cooldown).

## Rule 4: Block Negative / Suspicious Pagination Queries
- **Action**: `Block`
- **Expression**:
```text
(http.request.uri.query contains "limit=-") or
(http.request.uri.query contains "offset=-") or
(http.request.uri.query contains "days=-")
```

## Rule 5: Block Non-UTF-8 Charset WAF-Evasion Smuggling (`wire/waf_evasion.go`)
- **Action**: `Block`
- **Expression**:
```text
(lower(http.request.headers["content-type"][0]) contains "ibm037") or
(lower(http.request.headers["content-type"][0]) contains "ibm500") or
(lower(http.request.headers["content-type"][0]) contains "ebcdic") or
(lower(http.request.headers["content-type"][0]) contains "utf-16") or
(lower(http.request.headers["content-type"][0]) contains "utf-32")
```

## Rule 6: Block ARTEX Probe Paths, String Markers & NemesIIS `X-P` Header
- **Action**: `Block`
- **Expression**:
```text
(lower(http.request.uri.path) starts_with "/artex_no_such_zzz_") or
(lower(http.request.uri.path) starts_with "/artex-probe-") or
(lower(http.request.uri.path) eq "/artexnullaction9191.action") or
(lower(http.request.uri) contains "artex_test_") or
(lower(http.request.uri) contains "artex_session_") or
(lower(http.request.uri) contains "artex_backdoor") or
(lower(http.request.uri) contains "nemesiis-") or
(len(http.request.headers["x-p"][0]) gt 0)
```

## Rule 7: Block Public Source Maps, API Docs & Debug Endpoints (`skills/api-recon`)
- **Action**: `Block`
- **Expression**:
```text
(ends_with(lower(http.request.uri.path), ".map")) or
(lower(http.request.uri.path) contains "/swagger") or
(lower(http.request.uri.path) contains "/openapi.json") or
(lower(http.request.uri.path) contains "/api-docs") or
(lower(http.request.uri.path) contains "/redoc") or
(lower(http.request.uri.path) contains "/graphiql") or
(lower(http.request.uri.path) contains "/playground") or
(lower(http.request.uri.path) contains "/debug/pprof")
```
