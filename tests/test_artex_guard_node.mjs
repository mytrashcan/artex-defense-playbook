import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ArtexGuard,
  boundSearchTerms,
  clampInt,
  createArtexGuardMiddleware,
  escapeLike,
  hasTraversalProbe,
  sanitizeFts5Term,
  validateContentLength,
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
