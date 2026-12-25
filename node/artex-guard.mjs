/**
 * Zero-dependency Node.js / Express defense middleware against
 * ARTEX-class autonomous security agents and app-layer abuse.
 */

import net from 'node:net';

export const LOOPBACK_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

export const DEFAULT_DECOY_PATHS = new Set([
  '/.env',
  '/.git/config',
  '/.git/head',
  '/.aws/credentials',
  '/tokens.json',
  '/config.json',
  '/backup.sql',
  '/wp-login.php',
  '/wp-admin',
  '/phpinfo.php',
  '/actuator/env',
  '/actuator/heapdump',
  '/server-status',
  '/artexnullaction9191.action',
  '/swagger.json',
  '/openapi.json',
  '/graphiql',
  '/debug/pprof',
]);

export const DEFAULT_DECOY_PREFIXES = [
  '/.env',
  '/.git/',
  '/.aws/',
  '/wp-admin',
  '/wp-content/',
  '/wp-includes/',
  '/actuator/',
  '/phpmyadmin',
  '/artex_no_such_zzz_',
  '/artex-probe-',
  '/debug/pprof',
];

export const ARTEX_STRING_MARKERS = [
  'artex_test_',
  'artex_session_',
  'artex_backdoor',
  'nemesiis-',
];

const DISALLOWED_CHARSETS = ['ibm037', 'ibm500', 'ebcdic', 'utf-16', 'utf-16be', 'utf-16le', 'utf-32'];
const ALLOWED_CHARSETS = new Set(['utf-8', 'utf8', 'us-ascii', 'ascii']);
const SUSPICIOUS_UA_TOKENS = ['artex', 'antifox', 'scopeweaver', 'cyberstrikeai', 'hexstrike'];
const BENIGN_UA_SUPPRESSIONS = ['artexeatlasbot'];
const CT_PARAM_NAME_RE = /^[a-z0-9!#$&^_.+-]+$/;

export function normalizeIp(ip) {
  const raw = String(ip || '').trim();
  if (!raw) return '';
  if (raw.startsWith('::ffff:')) {
    const v4 = raw.slice(7);
    if (net.isIPv4(v4)) return v4;
  }
  return raw.toLowerCase();
}

export function hasTraversalProbe(rawPath) {
  const low = String(rawPath || '').toLowerCase();
  return (
    low.includes('..') ||
    low.includes('%2e') ||
    low.includes('%2f') ||
    low.includes('%5c') ||
    low.includes('%00') ||
    low.includes('%252e') ||
    low.includes('%252f') ||
    low.includes('%255c') ||
    low.includes('\\') ||
    low.includes('\0')
  );
}

export function clampInt(val, defaultVal, lo, hi) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const parsed = Number.parseInt(String(val), 10);
  if (Number.isNaN(parsed)) return defaultVal;
  return Math.max(lo, Math.min(parsed, hi));
}

export function boundSearchTerms(rawQuery, { separator = ',', maxTerms = 8, maxTermLen = 64 } = {}) {
  if (!rawQuery) return [];
  const out = [];
  for (const part of String(rawQuery).split(separator)) {
    const cleaned = part.trim().slice(0, maxTermLen);
    if (cleaned) {
      out.push(cleaned);
      if (out.length >= maxTerms) break;
    }
  }
  return out;
}

export function sanitizeFts5Term(term) {
  const cleaned = String(term || '')
    .trim()
    .replace(/"/g, '""')
    .replace(/[\x00-\x1f\x7f]/g, '');
  return cleaned ? `"${cleaned}"` : '';
}

export function escapeLike(term, escapeChar = '\\') {
  return String(term || '')
    .replaceAll(escapeChar, escapeChar + escapeChar)
    .replaceAll('%', `${escapeChar}%`)
    .replaceAll('_', `${escapeChar}_`);
}

export function validateContentLength(rawHeader, maxBytes = 65536) {
  if (rawHeader === undefined || rawHeader === null || rawHeader === '') return 0;
  const trimmed = String(rawHeader).trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error('Invalid or negative Content-Length');
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(n) || n > maxBytes) {
    throw new Error(`Request body exceeds limit (${maxBytes} bytes)`);
  }
  return n;
}

export function validateContentType(contentType) {
  if (!contentType) return { ok: true, reason: 'ok' };
  const raw = String(contentType).trim();
  if (!raw) return { ok: true, reason: 'ok' };
  const parts = raw.split(';').map((p) => p.trim());
  const seen = new Set();
  for (const param of parts.slice(1)) {
    if (!param) continue;
    const eqIdx = param.indexOf('=');
    if (eqIdx === -1) return { ok: false, reason: 'malformed_content_type_param' };
    const key = param.slice(0, eqIdx).trim().toLowerCase();
    const val = param.slice(eqIdx + 1).trim();
    if (!CT_PARAM_NAME_RE.test(key)) return { ok: false, reason: 'invalid_content_type_param' };
    if (seen.has(key)) return { ok: false, reason: 'duplicate_content_type_param' };
    seen.add(key);
    if (key === 'charset') {
      if (val.startsWith('"') || val.endsWith('"')) {
        return { ok: false, reason: 'quoted_charset_disallowed' };
      }
      const lowVal = val.toLowerCase();
      if (DISALLOWED_CHARSETS.some((b) => lowVal.includes(b)) || !ALLOWED_CHARSETS.has(lowVal)) {
        return { ok: false, reason: 'disallowed_charset' };
      }
    } else if (key !== 'boundary' && key !== 'version') {
      return { ok: false, reason: 'unexpected_content_type_param' };
    }
  }
  return { ok: true, reason: 'ok' };
}

export function hasHppDuplicateKeys(rawUrl) {
  if (!rawUrl) return false;
  const s = String(rawUrl);
  const qIdx = s.indexOf('?');
  const query = qIdx === -1 ? s : s.slice(qIdx + 1);
  if (!query) return false;
  const params = new URLSearchParams(query);
  const seen = new Set();
  for (const [key] of params.entries()) {
    const low = key.toLowerCase();
    if (seen.has(low)) return true;
    seen.add(low);
  }
  return false;
}

export function hasRequestSmugglingHeaders(headers) {
  if (!headers || typeof headers !== 'object') return false;
  let hasCl = false;
  let hasTe = false;
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.trim().toLowerCase();
    if (lk === 'content-length') {
      hasCl = true;
    } else if (lk === 'transfer-encoding') {
      hasTe = true;
      const lv = String(v ?? '').trim().toLowerCase();
      if ((lv && lv !== 'chunked') || lv.includes(';')) {
        return true;
      }
    }
  }
  return hasCl && hasTe;
}

export function validateHostHeader(host, allowedHosts) {
  if (!allowedHosts || (allowedHosts instanceof Set ? allowedHosts.size === 0 : allowedHosts.length === 0)) {
    return true;
  }
  if (!host) return false;
  const raw = String(host).trim().toLowerCase();
  if (!raw || /[\s\r\n/\\@]/.test(raw)) return false;
  let hostname;
  let portStr = null;
  if (raw.startsWith('[')) {
    const closeIdx = raw.indexOf(']');
    if (closeIdx === -1) return false;
    hostname = raw.slice(1, closeIdx);
    const rest = raw.slice(closeIdx + 1);
    if (rest) {
      if (!rest.startsWith(':')) return false;
      portStr = rest.slice(1);
    }
  } else {
    const colonIdx = raw.indexOf(':');
    if (colonIdx !== -1) {
      if (raw.indexOf(':', colonIdx + 1) !== -1) return false;
      hostname = raw.slice(0, colonIdx);
      portStr = raw.slice(colonIdx + 1);
    } else {
      hostname = raw;
    }
  }
  if (portStr !== null) {
    if (!/^\d+$/.test(portStr)) return false;
    const portNum = Number.parseInt(portStr, 10);
    if (portNum < 1 || portNum > 65535) return false;
  }
  const allowSet = new Set(Array.from(allowedHosts, (h) => String(h).trim().toLowerCase()));
  return allowSet.has(hostname);
}

export function isArtexUserAgent(ua) {
  if (!ua) return false;
  const low = String(ua).toLowerCase();
  if (BENIGN_UA_SUPPRESSIONS.some((b) => low.includes(b))) return false;
  const fold = (s) =>
    s
      .replace(/4/g, 'a')
      .replace(/3/g, 'e')
      .replace(/1/g, 'i')
      .replace(/0/g, 'o')
      .replace(/[^a-z0-9]/g, '');
  for (const segment of low.split(/[\s/();,]+/)) {
    if (!segment) continue;
    const foldedSeg = fold(segment);
    if (SUSPICIOUS_UA_TOKENS.some((t) => foldedSeg === t || foldedSeg.startsWith(t))) {
      return true;
    }
    for (const sub of segment.split(/[-_]+/)) {
      const foldedSub = fold(sub);
      if (SUSPICIOUS_UA_TOKENS.some((t) => foldedSub === t || foldedSub.startsWith(t))) {
        return true;
      }
    }
  }
  return false;
}

export function hasArtexMarker(rawPath) {
  const low = String(rawPath || '').toLowerCase();
  return ARTEX_STRING_MARKERS.some((m) => low.includes(m));
}

export class IdempotencyGuard {
  constructor({ ttlSec = 60, maxEntries = 5000, now = () => Date.now() } = {}) {
    this.ttlMs = ttlSec * 1000;
    this.maxEntries = maxEntries;
    this.now = now;
    this._keys = new Map();
  }

  _prune(now) {
    for (const [k, entry] of this._keys.entries()) {
      if (entry.expiresAt <= now) this._keys.delete(k);
    }
    while (this._keys.size > this.maxEntries) {
      const oldest = this._keys.keys().next().value;
      this._keys.delete(oldest);
    }
  }

  tryAcquire(scopeKey) {
    if (!scopeKey) return false;
    const now = this.now();
    this._prune(now);
    const existing = this._keys.get(scopeKey);
    if (existing && existing.expiresAt > now) return false;
    this._keys.set(scopeKey, { expiresAt: now + this.ttlMs, complete: false });
    return true;
  }

  release(scopeKey, { complete = true } = {}) {
    if (!scopeKey) return;
    if (complete) {
      const now = this.now();
      this._prune(now);
      this._keys.delete(scopeKey);
      this._keys.set(scopeKey, { expiresAt: now + this.ttlMs, complete: true });
    } else {
      this._keys.delete(scopeKey);
    }
  }
}

export class ArtexGuard {
  constructor(options = {}) {
    this.decoyPaths = options.decoyPaths || DEFAULT_DECOY_PATHS;
    this.decoyPrefixes = options.decoyPrefixes || DEFAULT_DECOY_PREFIXES;
    this.probeWindowMs = (options.probeWindowSec ?? 30) * 1000;
    this.probeBurstLimit = options.probeBurstLimit ?? 15;
    this.apiRateWindowMs = (options.apiRateWindowSec ?? 60) * 1000;
    this.apiRateLimit = options.apiRateLimit ?? 120;
    this.maxTrackedIps = options.maxTrackedIps ?? 2000;
    this.maxBlockedIps = options.maxBlockedIps ?? 500;
    this.maxSsePerIp = options.maxSsePerIp ?? 10;
    this.exemptLoopback = options.exemptLoopback ?? true;
    this.allowedHosts = options.allowedHosts
      ? new Set(Array.from(options.allowedHosts, (h) => String(h).trim().toLowerCase()))
      : null;
    this.banRetryAfterSec = Math.max(1, Number(options.banRetryAfterSec ?? 3600));
    this.maxDistinctUasPerIp = Math.max(1, Number(options.maxDistinctUasPerIp ?? 4));
    this.uaWindowMs = (options.uaWindowSec ?? 300) * 1000;
    this.blockHpp = Boolean(options.blockHpp);
    this.blockSuspiciousUa = options.blockSuspiciousUa ?? true;
    this.now = options.now || (() => Date.now());

    this._blockedIps = new Map();
    this._probeHits = new Map();
    this._apiHits = new Map();
    this._uaHits = new Map();
    this._sseCounts = new Map();
  }

  _retryAfterHeaders() {
    return { 'Retry-After': String(this.banRetryAfterSec) };
  }

  _recordUserAgent(clientIp, userAgent) {
    const norm = normalizeIp(clientIp);
    const ua = String(userAgent || '').trim().slice(0, 200);
    if (this._isExempt(norm) || !ua) return false;
    const now = this.now();
    const cutoff = now - this.uaWindowMs;
    if (this._uaHits.size > this.maxTrackedIps) {
      for (const [ip, seenMap] of this._uaHits.entries()) {
        let newest = 0;
        for (const ts of seenMap.values()) {
          if (ts > newest) newest = ts;
        }
        if (newest <= cutoff) this._uaHits.delete(ip);
      }
      while (this._uaHits.size > this.maxTrackedIps) {
        this._uaHits.delete(this._uaHits.keys().next().value);
      }
    }
    const prev = this._uaHits.get(norm) || new Map();
    const fresh = new Map();
    for (const [u, ts] of prev.entries()) {
      if (ts > cutoff) fresh.set(u, ts);
    }
    fresh.set(ua, now);
    if (fresh.size >= this.maxDistinctUasPerIp) {
      this._uaHits.delete(norm);
      this.blockIp(norm, `UA rotation burst (${this.maxDistinctUasPerIp}+ distinct UAs)`);
      return true;
    }
    this._uaHits.set(norm, fresh);
    return false;
  }

  acquireStreamSlot(clientIp) {
    const norm = normalizeIp(clientIp);
    if (!norm) return true;
    const cur = this._sseCounts.get(norm) || 0;
    if (cur >= this.maxSsePerIp) return false;
    this._sseCounts.set(norm, cur + 1);
    return true;
  }

  releaseStreamSlot(clientIp) {
    const norm = normalizeIp(clientIp);
    if (!norm) return;
    const cur = this._sseCounts.get(norm) || 0;
    if (cur <= 1) this._sseCounts.delete(norm);
    else this._sseCounts.set(norm, cur - 1);
  }

  _isExempt(normIp) {
    return !normIp || (this.exemptLoopback && LOOPBACK_IPS.has(normIp));
  }

  _pruneMap(map, cutoff) {
    if (map.size <= this.maxTrackedIps) return;
    for (const [k, list] of map.entries()) {
      if (!list.length || list[list.length - 1] <= cutoff) {
        map.delete(k);
      }
    }
    while (map.size > this.maxTrackedIps) {
      const oldestKey = map.keys().next().value;
      map.delete(oldestKey);
    }
  }

  isDecoyPath(rawPath) {
    const clean = String(rawPath || '').split('?')[0];
    const low = clean.toLowerCase().replace(/\/+$/, '') || '/';
    if (this.decoyPaths.has(low)) return true;
    const rawLow = clean.toLowerCase();
    return this.decoyPrefixes.some((p) => rawLow.startsWith(p));
  }

  isBlocked(clientIp) {
    const norm = normalizeIp(clientIp);
    if (this._isExempt(norm)) return false;
    return this._blockedIps.has(norm);
  }

  blockIp(clientIp, reason, { actorIp = null } = {}) {
    const norm = normalizeIp(clientIp);
    if (this._isExempt(norm)) return false;
    if (actorIp && normalizeIp(actorIp) === norm) return false;
    if (!this._blockedIps.has(norm)) {
      if (this._blockedIps.size >= this.maxBlockedIps) {
        const oldest = this._blockedIps.keys().next().value;
        this._blockedIps.delete(oldest);
      }
      this._blockedIps.set(norm, {
        ip: norm,
        reason: String(reason || '').slice(0, 120),
        at: new Date().toISOString(),
      });
    }
    return true;
  }

  recordProbeHit(clientIp, rawPath) {
    const norm = normalizeIp(clientIp);
    if (this._isExempt(norm) || this._blockedIps.has(norm)) return false;
    const now = this.now();
    const cutoff = now - this.probeWindowMs;
    this._pruneMap(this._probeHits, cutoff);
    const prev = this._probeHits.get(norm) || [];
    const bucket = prev.filter((t) => t > cutoff);
    bucket.push(now);
    if (bucket.length >= this.probeBurstLimit) {
      this._probeHits.delete(norm);
      this.blockIp(norm, `404/probe burst (${String(rawPath || '').slice(0, 48)})`);
      return true;
    }
    this._probeHits.set(norm, bucket);
    return false;
  }

  isApiRateLimited(clientIp) {
    const norm = normalizeIp(clientIp);
    if (this._isExempt(norm)) return false;
    const now = this.now();
    const cutoff = now - this.apiRateWindowMs;
    this._pruneMap(this._apiHits, cutoff);
    const prev = this._apiHits.get(norm) || [];
    const bucket = prev.filter((t) => t > cutoff);
    if (bucket.length >= this.apiRateLimit) {
      this._apiHits.set(norm, bucket);
      return true;
    }
    bucket.push(now);
    this._apiHits.set(norm, bucket);
    return false;
  }

  inspectRequest({
    clientIp,
    rawPath,
    method = 'GET',
    isAdmin = false,
    headers = null,
    userAgent = null,
    host = null,
    contentType = null,
  }) {
    const pathOnly = String(rawPath || '').split('?')[0];
    const lowerHeaders = {};
    if (headers && typeof headers === 'object') {
      for (const [k, v] of Object.entries(headers)) {
        lowerHeaders[k.trim().toLowerCase()] = String(v ?? '');
      }
    }
    const effUa = userAgent !== null ? userAgent : lowerHeaders['user-agent'];
    const effHost = host !== null ? host : lowerHeaders.host;
    const effCt = contentType !== null ? contentType : lowerHeaders['content-type'];

    if (hasRequestSmugglingHeaders(headers)) {
      this.recordProbeHit(clientIp, pathOnly);
      return { allowed: false, statusCode: 400, code: 'request_smuggling' };
    }

    if (this.allowedHosts && !validateHostHeader(effHost, this.allowedHosts)) {
      return { allowed: false, statusCode: 421, code: 'invalid_host' };
    }

    const ctCheck = validateContentType(effCt);
    if (!ctCheck.ok) {
      this.recordProbeHit(clientIp, pathOnly);
      return { allowed: false, statusCode: 415, code: ctCheck.reason };
    }

    if (hasTraversalProbe(rawPath)) {
      this.recordProbeHit(clientIp, pathOnly);
      return { allowed: false, statusCode: 400, code: 'bad_request' };
    }

    if (this.blockHpp && hasHppDuplicateKeys(rawPath)) {
      return { allowed: false, statusCode: 400, code: 'hpp_detected' };
    }

    if (lowerHeaders['x-p']) {
      this.blockIp(clientIp, 'NemesIIS X-P loader header');
      return {
        allowed: false,
        statusCode: 403,
        code: 'exploit_marker',
        headers: this._retryAfterHeaders(),
      };
    }

    if (hasArtexMarker(rawPath)) {
      this.blockIp(clientIp, `ARTEX marker probe (${String(rawPath || '').slice(0, 48)})`);
      return { allowed: false, statusCode: 404, code: 'not_found' };
    }

    if (this.isDecoyPath(pathOnly)) {
      this.blockIp(clientIp, `Decoy ${method} probe (${pathOnly.slice(0, 48)})`);
      return { allowed: false, statusCode: 404, code: 'not_found' };
    }

    if (!isAdmin && !pathOnly.startsWith('/api/auth/signin') && !pathOnly.startsWith('/api/admin/')) {
      if (this.isBlocked(clientIp)) {
        return {
          allowed: false,
          statusCode: 403,
          code: 'ip_blocked',
          headers: this._retryAfterHeaders(),
        };
      }
    }

    if (this.blockSuspiciousUa && isArtexUserAgent(effUa)) {
      return {
        allowed: false,
        statusCode: 403,
        code: 'suspicious_ua',
        headers: this._retryAfterHeaders(),
      };
    }

    if (effUa && this._recordUserAgent(clientIp, effUa)) {
      return {
        allowed: false,
        statusCode: 429,
        code: 'ua_rotation',
        headers: this._retryAfterHeaders(),
      };
    }

    if (pathOnly.startsWith('/api/') && !pathOnly.startsWith('/api/admin/') && !pathOnly.startsWith('/api/auth/')) {
      if (this.isApiRateLimited(clientIp)) {
        return {
          allowed: false,
          statusCode: 429,
          code: 'rate_limited',
          headers: this._retryAfterHeaders(),
        };
      }
    }

    return { allowed: true, statusCode: 200, code: 'ok' };
  }
}

export function createArtexGuardMiddleware(options = {}) {
  const guard = options.guard || new ArtexGuard(options);
  const maxBodyBytes = options.maxBodyBytes ?? 65536;

  return function artexGuardMiddleware(req, res, next) {
    // Suppress framework banner header (pair with app.disable('x-powered-by') in Express).
    res.removeHeader?.('X-Powered-By');

    const rawPath = req.originalUrl || req.url || '/';
    const clientIp = req.ip || req.socket?.remoteAddress || '';

    // Enforce Content-Length bounds before body parsers touch the stream.
    try {
      validateContentLength(req.headers?.['content-length'], maxBodyBytes);
    } catch {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Invalid Content-Length' }));
      return;
    }

    // Apply Cache-Control: no-store on sensitive API routes.
    const pathOnly = rawPath.split('?')[0];
    if (pathOnly.startsWith('/api/admin/') || pathOnly.startsWith('/api/auth/')) {
      res.setHeader('Cache-Control', 'no-store');
    }

    const decision = guard.inspectRequest({
      clientIp,
      rawPath,
      method: req.method || 'GET',
      isAdmin: Boolean(req.user?.isAdmin),
      headers: req.headers || null,
    });

    if (!decision.allowed) {
      res.statusCode = decision.statusCode;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      if (decision.headers) {
        for (const [hk, hv] of Object.entries(decision.headers)) {
          res.setHeader(hk, hv);
        }
      }
      res.end(JSON.stringify({ error: decision.code }));
      return;
    }

    // Track 404 bursts on response completion.
    res.on?.('finish', () => {
      if (res.statusCode === 404) {
        guard.recordProbeHit(clientIp, pathOnly);
      }
    });

    next();
  };
}
