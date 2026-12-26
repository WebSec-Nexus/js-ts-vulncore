// Role: Unit Test Suite for AstCache & Scanner Incremental AST Caching
import { describe, it } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import { AstCache } from '../src/core/ast_cache.mjs';
import { JsTsScanner, createScanner } from '../src/index.mjs';

describe('AstCache Unit Tests', () => {
  it('computes SHA-256 hex digest correctly', () => {
    const cache = new AstCache();
    const code = 'const x = 42;';
    const expectedHash = crypto.createHash('sha256').update(code).digest('hex');
    assert.strictEqual(cache.computeHash(code), expectedHash);
  });

  it('stores and retrieves cached payload with LRU update', () => {
    const cache = new AstCache({ maxEntries: 10 });
    const code = 'const hello = "world";';
    const payload = {
      ast: { type: 'Program', body: [] },
      tokens: [{ type: 'IDENTIFIER', value: 'hello' }],
      taintInfo: { isTainted: false }
    };

    assert.strictEqual(cache.has(code), false);
    assert.strictEqual(cache.get(code, 'test.js'), null);

    cache.set(code, 'test.js', payload);

    assert.strictEqual(cache.has(code), true);
    assert.strictEqual(cache.size(), 1);

    const cached = cache.get(code, 'test.js');
    assert.ok(cached !== null, 'Expected cached entry to be returned');
    assert.strictEqual(cached.ast.type, 'Program');
    assert.strictEqual(cached.tokens.length, 1);
    assert.strictEqual(cached.tokens[0].value, 'hello');
    assert.strictEqual(cached.hash, cache.computeHash(code));
    assert.ok(cached.timestamp > 0);
  });

  it('tracks hits, misses, entries, and hitRate accurately in stats', () => {
    const cache = new AstCache({ maxEntries: 5 });
    const initialStats = cache.stats();
    assert.deepStrictEqual(initialStats, {
      hits: 0,
      misses: 0,
      entries: 0,
      maxEntries: 5,
      hitRate: 0
    });

    // Miss
    cache.get('let a = 1;', 'a.js');
    assert.strictEqual(cache.stats().misses, 1);
    assert.strictEqual(cache.stats().hits, 0);
    assert.strictEqual(cache.stats().hitRate, 0);

    // Set and Hit
    cache.set('let a = 1;', 'a.js', { ast: {} });
    cache.get('let a = 1;', 'a.js');
    assert.strictEqual(cache.stats().hits, 1);
    assert.strictEqual(cache.stats().misses, 1);
    assert.strictEqual(cache.stats().hitRate, 0.5);
    assert.strictEqual(cache.stats().entries, 1);

    // Another Hit
    cache.get('let a = 1;', 'a.js');
    assert.strictEqual(cache.stats().hits, 2);
    assert.strictEqual(cache.stats().hitRate, 2 / 3);
  });

  it('evicts oldest entry when maxEntries is exceeded', () => {
    const cache = new AstCache({ maxEntries: 2 });
    const code1 = 'const a = 1;';
    const code2 = 'const b = 2;';
    const code3 = 'const c = 3;';

    cache.set(code1, '1.js', { ast: { val: 1 } });
    cache.set(code2, '2.js', { ast: { val: 2 } });
    assert.strictEqual(cache.size(), 2);
    assert.strictEqual(cache.has(code1), true);
    assert.strictEqual(cache.has(code2), true);

    // Adding code3 should evict code1 (oldest)
    cache.set(code3, '3.js', { ast: { val: 3 } });
    assert.strictEqual(cache.size(), 2);
    assert.strictEqual(cache.has(code1), false, 'Expected code1 to be evicted');
    assert.strictEqual(cache.has(code2), true);
    assert.strictEqual(cache.has(code3), true);
  });

  it('updates LRU order on get access preventing premature eviction', () => {
    const cache = new AstCache({ maxEntries: 2 });
    const code1 = 'const a = 1;';
    const code2 = 'const b = 2;';
    const code3 = 'const c = 3;';

    cache.set(code1, '1.js', { ast: { val: 1 } });
    cache.set(code2, '2.js', { ast: { val: 2 } });

    // Access code1 so it becomes the most recently used
    const res = cache.get(code1, '1.js');
    assert.ok(res !== null);

    // Now adding code3 should evict code2, not code1
    cache.set(code3, '3.js', { ast: { val: 3 } });
    assert.strictEqual(cache.size(), 2);
    assert.strictEqual(cache.has(code1), true, 'code1 should be preserved due to get access');
    assert.strictEqual(cache.has(code2), false, 'code2 should be evicted');
    assert.strictEqual(cache.has(code3), true);
  });

  it('clears all entries and resets stats on clear()', () => {
    const cache = new AstCache({ maxEntries: 10 });
    cache.set('let x = 1;', 'x.js', { ast: {} });
    cache.get('let x = 1;', 'x.js');
    cache.get('missing', 'missing.js');

    assert.strictEqual(cache.size(), 1);
    assert.strictEqual(cache.stats().hits, 1);
    assert.strictEqual(cache.stats().misses, 1);

    cache.clear();

    assert.strictEqual(cache.size(), 0);
    const stats = cache.stats();
    assert.strictEqual(stats.entries, 0);
    assert.strictEqual(stats.hits, 0);
    assert.strictEqual(stats.misses, 0);
    assert.strictEqual(stats.hitRate, 0);
  });
});

describe('JsTsScanner Incremental AST Caching Integration', () => {
  it('instantiates AstCache when enableCache or cache is passed', () => {
    const scanner1 = new JsTsScanner({ enableCache: true });
    assert.ok(scanner1.astCache instanceof AstCache);

    const scanner2 = new JsTsScanner({ cache: true });
    assert.ok(scanner2.astCache instanceof AstCache);

    const customCache = new AstCache({ maxEntries: 50 });
    const scanner3 = new JsTsScanner({ cache: customCache });
    assert.strictEqual(scanner3.astCache, customCache);

    const scannerNoCache = new JsTsScanner();
    assert.strictEqual(scannerNoCache.astCache, null);
  });

  it('reuses cached AST and taintEngine on repeated scans of identical source', () => {
    const scanner = createScanner({ enableCache: true });
    const vulnCode = 'const cmd = req.query.cmd; child_process.exec(cmd);';

    // First scan (miss)
    const findings1 = scanner.scanCode(vulnCode, 'app.js');
    assert.strictEqual(scanner.astCache.stats().misses, 1);
    assert.strictEqual(scanner.astCache.stats().hits, 0);
    assert.ok(findings1.length > 0, 'Expected security findings');

    // Second scan with same code (hit)
    const findings2 = scanner.scanCode(vulnCode, 'app.js');
    assert.strictEqual(scanner.astCache.stats().misses, 1);
    assert.strictEqual(scanner.astCache.stats().hits, 1);
    assert.strictEqual(scanner.astCache.stats().hitRate, 0.5);

    // Findings must match exactly
    assert.strictEqual(findings1.length, findings2.length);
    assert.strictEqual(findings1[0].ruleId, findings2[0].ruleId);
    assert.strictEqual(findings1[0].line, findings2[0].line);
  });

  it('respects options.useCache to enable caching on demand', () => {
    const scanner = new JsTsScanner();
    assert.strictEqual(scanner.astCache, null);

    const code = 'const userInput = req.body.url; window.location.href = userInput;';

    // Call with useCache: true
    const findings1 = scanner.scanCode(code, 'redirect.js', { useCache: true });
    assert.ok(scanner.astCache instanceof AstCache);
    assert.strictEqual(scanner.astCache.stats().misses, 1);

    // Repeated call with useCache: true
    const findings2 = scanner.scanCode(code, 'redirect.js', { useCache: true });
    assert.strictEqual(scanner.astCache.stats().hits, 1);
    assert.strictEqual(findings1.length, findings2.length);
  });

  it('bypasses cache when options.useCache is explicitly false', () => {
    const scanner = new JsTsScanner({ enableCache: true });
    const code = 'const safe = "static string";';

    scanner.scanCode(code, 'safe.js', { useCache: false });
    assert.strictEqual(scanner.astCache.stats().hits, 0);
    assert.strictEqual(scanner.astCache.stats().misses, 0);
    assert.strictEqual(scanner.astCache.size(), 0);
  });
});
