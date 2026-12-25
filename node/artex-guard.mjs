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
];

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
    this.now = options.now || (() => Date.now());

    this._blockedIps = new Map();
    this._probeHits = new Map();
    this._apiHits = new Map();
    this._sseCounts = new Map();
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
    if (this._isExempt(norm)) return false;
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

  inspectRequest({ clientIp, rawPath, method = 'GET', isAdmin = false }) {
    const pathOnly = String(rawPath || '').split('?')[0];

    if (hasTraversalProbe(rawPath)) {
      this.recordProbeHit(clientIp, pathOnly);
      return { allowed: false, statusCode: 400, code: 'bad_request' };
    }

    if (this.isDecoyPath(pathOnly)) {
      this.blockIp(clientIp, `Decoy ${method} probe (${pathOnly.slice(0, 48)})`);
      return { allowed: false, statusCode: 404, code: 'not_found' };
    }

    if (!isAdmin && !pathOnly.startsWith('/api/auth/signin') && !pathOnly.startsWith('/api/admin/')) {
      if (this.isBlocked(clientIp)) {
        return { allowed: false, statusCode: 403, code: 'ip_blocked' };
      }
    }

    if (pathOnly.startsWith('/api/') && !pathOnly.startsWith('/api/admin/') && !pathOnly.startsWith('/api/auth/')) {
      if (this.isApiRateLimited(clientIp)) {
        return { allowed: false, statusCode: 429, code: 'rate_limited' };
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
    });

    if (!decision.allowed) {
      res.statusCode = decision.statusCode;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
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
