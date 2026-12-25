import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ArtexGuard,
  IdempotencyGuard,
  boundSearchTerms,
  clampInt,
  createArtexGuardMiddleware,
  escapeLike,
  hasArtexMarker,
  hasHppDuplicateKeys,
  hasRequestSmugglingHeaders,
  hasTraversalProbe,
  isArtexUserAgent,
  normalizeIp,
  sanitizeFts5Term,
  validateContentLength,
  validateContentType,
  validateHostHeader,
} from '../node/artex-guard.mjs';

test('decoy path blocks subsequent requests from non-loopback IP', () => {
  const guard = new ArtexGuard();
  const ip = '203.0.113.42';

  const d1 = guard.inspectRequest({ clientIp: ip, rawPath: '/.git/config', method: 'GET' });
  assert.equal(d1.allowed, false);
  assert.equal(d1.statusCode, 404);
  assert.equal(guard.isBlocked(ip), true);

  const d2 = guard.inspectRequest({ clientIp: ip, rawPath: '/api/messages', method: 'GET' });
  assert.equal(d2.allowed, false);
  assert.equal(d2.statusCode, 403);
});

test('double-encoded traversal rejected with 400', () => {
  const guard = new ArtexGuard();
  assert.equal(hasTraversalProbe('/files/%252e%252e%252fetc/passwd'), true);
  const d = guard.inspectRequest({ clientIp: '198.51.100.9', rawPath: '/files/%252e%252e/x' });
  assert.equal(d.allowed, false);
  assert.equal(d.statusCode, 400);
});

test('404 burst auto-blocks attacker IP', () => {
  let t = 10000;
  const guard = new ArtexGuard({ probeBurstLimit: 4, now: () => t });
  const ip = '198.51.100.88';

  assert.equal(guard.recordProbeHit(ip, '/a'), false);
  assert.equal(guard.recordProbeHit(ip, '/b'), false);
  assert.equal(guard.recordProbeHit(ip, '/c'), false);
  assert.equal(guard.recordProbeHit(ip, '/d'), true);
  assert.equal(guard.isBlocked(ip), true);
});

test('input bounds clamp negative limits and reject negative Content-Length', () => {
  assert.equal(clampInt('-1', 50, 1, 200), 1);
  assert.equal(clampInt('99999', 50, 1, 200), 200);
  assert.throws(() => validateContentLength('-1'));
  assert.throws(() => validateContentLength('100000', 1024));
  assert.equal(validateContentLength('256', 1024), 256);

  const terms = boundSearchTerms('a,b,c,d,e,f,g,h,i,j', { maxTerms: 5, maxTermLen: 10 });
  assert.equal(terms.length, 5);
});

test('middleware sets Cache-Control: no-store on /api/admin/ and rejects negative Content-Length', () => {
  const mw = createArtexGuardMiddleware({ maxBodyBytes: 1024 });

  // Sensitive route gets no-store
  const headers = {};
  let nextCalled = false;
  mw(
    { url: '/api/admin/health', method: 'GET', ip: '127.0.0.1', headers: {} },
    { setHeader: (k, v) => { headers[k] = v; }, on: () => {} },
    () => { nextCalled = true; },
  );
  assert.equal(nextCalled, true);
  assert.equal(headers['Cache-Control'], 'no-store');

  // Negative Content-Length rejected with 400
  let endedBody = '';
  const res2 = {
    statusCode: 200,
    setHeader: () => {},
    end: (b) => { endedBody = b; },
  };
  mw(
    { url: '/api/search', method: 'POST', ip: '203.0.113.1', headers: { 'content-length': '-1' } },
    res2,
    () => { assert.fail('should not call next'); },
  );
  assert.equal(res2.statusCode, 400);
  assert.match(endedBody, /Invalid Content-Length/);
});

test('Node guard caps concurrent stream slots per IP and sanitizes FTS5/LIKE', () => {
  const guard = new ArtexGuard({ maxSsePerIp: 2 });
  const ip = '203.0.113.99';
  assert.equal(guard.acquireStreamSlot(ip), true);
  assert.equal(guard.acquireStreamSlot(ip), true);
  assert.equal(guard.acquireStreamSlot(ip), false);
  guard.releaseStreamSlot(ip);
  assert.equal(guard.acquireStreamSlot(ip), true);

  assert.equal(sanitizeFts5Term('alice" OR *'), '"alice"" OR *"');
  assert.equal(escapeLike('100%_test\\x'), '100\\%\\_test\\\\x');
});

test('middleware strips X-Powered-By header', () => {
  const mw = createArtexGuardMiddleware();
  const removed = [];
  mw(
    { url: '/api/ping', method: 'GET', ip: '127.0.0.1', headers: {} },
    { removeHeader: (h) => removed.push(h), setHeader: () => {}, on: () => {} },
    () => {},
  );
  assert.deepEqual(removed, ['X-Powered-By']);
});

test('Node rejects hex Content-Length, encoded backslash/NUL traversal, and self-block', () => {
  assert.throws(() => validateContentLength('0x10'));
  assert.equal(hasTraversalProbe('/files/%5c..%5cetc/passwd'), true);
  assert.equal(hasTraversalProbe('/files/test%00.png'), true);
  const guard = new ArtexGuard();
  assert.equal(guard.blockIp('203.0.113.5', 'oops', { actorIp: '203.0.113.5' }), false);
  assert.equal(guard.isBlocked('203.0.113.5'), false);
});

test('Node rejects WAF-evasion charsets, CL+TE smuggling, HPP, and spoofed Host headers', () => {
  assert.equal(validateContentType('application/json; charset=ibm037').ok, false);
  assert.equal(validateContentType('application/json; charset=utf-16be').ok, false);
  assert.equal(validateContentType('application/json; charset="utf-8"').ok, false);
  assert.equal(validateContentType('application/json; charset=utf-8').ok, true);

  assert.equal(hasRequestSmugglingHeaders({ 'Content-Length': '5', 'Transfer-Encoding': 'chunked' }), true);
  assert.equal(hasHppDuplicateKeys('/api/items?id=1&id=2'), true);
  assert.equal(hasHppDuplicateKeys('id=1&id=2'), true);
  assert.equal(validateHostHeader('api.example.com:443', ['api.example.com']), true);
  assert.equal(validateHostHeader('[::1]:8080', ['::1']), true);
  assert.equal(validateHostHeader('internal.local', ['api.example.com']), false);
  assert.equal(validateHostHeader('api.example.com:evil', ['api.example.com']), false);
  assert.equal(validateHostHeader('api.example.com:99999', ['api.example.com']), false);
  assert.equal(validateHostHeader('api.example.com:80:443', ['api.example.com']), false);

  const guard = new ArtexGuard({ allowedHosts: ['api.example.com'], blockHpp: true });
  assert.equal(
    guard.inspectRequest({ clientIp: '198.51.100.10', rawPath: '/api/a', host: 'internal.local' }).statusCode,
    421,
  );
  assert.equal(
    guard.inspectRequest({
      clientIp: '198.51.100.10',
      rawPath: '/api/a',
      host: 'api.example.com',
      contentType: 'application/json; charset=ibm500',
    }).statusCode,
    415,
  );
  assert.equal(
    guard.inspectRequest({
      clientIp: '198.51.100.10',
      rawPath: '/api/a?id=1&id=2',
      host: 'api.example.com',
    }).statusCode,
    400,
  );
});

test('Node detects ARTEX markers, leet-folded UAs, UA rotation, and sets Retry-After', () => {
  assert.equal(hasArtexMarker('/?x=artex_session_1'), true);
  assert.equal(isArtexUserAgent('4.R.T.3.X/1.0'), true);
  assert.equal(isArtexUserAgent('A-R-T-E-X/1.0'), true);
  assert.equal(isArtexUserAgent('custom-artex-scanner/1.0'), true);
  assert.equal(isArtexUserAgent('ArtexeAtlasBot/1.0'), false);
  assert.equal(isArtexUserAgent('SmartExchange/1.0'), false);
  assert.equal(isArtexUserAgent('ChartExpert/2.0'), false);

  const markerRes = new ArtexGuard().inspectRequest({
    clientIp: '203.0.113.121',
    rawPath: '/?x=artex_test_1',
  });
  assert.equal(markerRes.statusCode, 404);
  assert.equal(markerRes.headers, undefined);

  const guard = new ArtexGuard({ maxDistinctUasPerIp: 4, banRetryAfterSec: 3600 });
  const ip = '203.0.113.120';
  for (let i = 0; i < 3; i++) {
    assert.equal(guard.inspectRequest({ clientIp: ip, rawPath: '/', userAgent: `UA/${i}` }).allowed, true);
  }
  const rotated = guard.inspectRequest({ clientIp: ip, rawPath: '/', userAgent: 'UA/3' });
  assert.equal(rotated.allowed, false);
  assert.equal(rotated.statusCode, 429);
  assert.equal(Number(rotated.headers['Retry-After']) >= 120, true);
  assert.equal(guard.isBlocked(ip), true);
});

test('Node middleware forwards Retry-After header on blocked/ban response', () => {
  const guard = new ArtexGuard({ banRetryAfterSec: 3600 });
  const mw = createArtexGuardMiddleware({ guard });
  const headers = {};
  const res = {
    statusCode: 200,
    removeHeader: () => {},
    setHeader: (k, v) => { headers[k] = v; },
    end: () => {},
  };
  mw(
    { url: '/index.aspx', method: 'POST', ip: '203.0.113.150', headers: { 'x-p': 'TVqQ' } },
    res,
    () => { assert.fail('should not call next'); },
  );
  assert.equal(res.statusCode, 403);
  assert.equal(headers['Retry-After'], '3600');
});

test('IdempotencyGuard blocks concurrent race bursts and allows failed retries', () => {
  let t = 1000;
  const idem = new IdempotencyGuard({ ttlSec: 30, now: () => t });
  assert.equal(idem.tryAcquire('u1:tx1'), true);
  assert.equal(idem.tryAcquire('u1:tx1'), false);
  idem.release('u1:tx1', { complete: true });
  assert.equal(idem.tryAcquire('u1:tx1'), false);
  t += 31_000;
  assert.equal(idem.tryAcquire('u1:tx1'), true);
  idem.release('u1:tx1', { complete: false });
  assert.equal(idem.tryAcquire('u1:tx1'), true);
});

test('Node normalizeIp unwraps uppercase IPv4-mapped IPv6 addresses', () => {
  assert.equal(normalizeIp('::FFFF:203.0.113.10'), '203.0.113.10');
  const guard = new ArtexGuard();
  guard.blockIp('203.0.113.10', 'recon');
  assert.equal(guard.isBlocked('::FFFF:203.0.113.10'), true);
});
