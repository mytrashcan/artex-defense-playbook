# Cloudflare WAF Custom Rules (ARTEX Defense)

Ready-to-paste expressions for **Security → WAF → Custom rules** and **Rate limiting rules**.

## Rule 1: Block Secret & Recon Decoy Probing
- **Action**: `Block` (or `Managed Challenge` if you prefer softer enforcement)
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
- **Threshold**: `120 requests / 1 minute` per IP → Action: `Block` for `5 minutes`.

## Rule 4: Block Negative / Suspicious Pagination Queries
- **Action**: `Block`
- **Expression**:
```text
(http.request.uri.query contains "limit=-") or
(http.request.uri.query contains "offset=-") or
(http.request.uri.query contains "days=-")
```
