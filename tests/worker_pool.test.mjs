// Role: Comprehensive Test Suite for WorkerPoolScanner & Parallel Multi-File SAST Engine
// Flow: Concurrency Tests -> Lifecycle -> Parallel vs Single Equivalence -> AstCache -> Error Isolation -> Benchmark
// Invariant: Node.js >= 18.0.0; pure ESM; zero external dependencies; Zero-Zombie lifecycle verification

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  WorkerPoolScanner,
  getOptimalConcurrency
} from '../src/core/worker_pool.mjs';
import { JsTsScanner } from '../src/index.mjs';
import { AstCache } from '../src/core/ast_cache.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');
const SAFE_DIR = path.join(__dirname, 'fixtures', 'safe');

describe('WorkerPoolScanner Concurrency Auto-Detection & Clamping', () => {
  it('detects available cores within [1, 64] range by default', () => {
    const concurrency = getOptimalConcurrency();
    const systemCores = typeof os.availableParallelism === 'function'
      ? os.availableParallelism()
      : (os.cpus()?.length || 4);

    assert.ok(concurrency >= 1, 'concurrency must be at least 1');
    assert.ok(concurrency <= 64, 'concurrency must be clamped at 64');
    assert.strictEqual(concurrency, Math.max(1, Math.min(64, Math.floor(systemCores))));
  });

  it('clamps invalid or non-positive values to 1', () => {
    assert.strictEqual(getOptimalConcurrency(0), 1);
    assert.strictEqual(getOptimalConcurrency(-5), 1);
    assert.strictEqual(getOptimalConcurrency(-999), 1);
  });

  it('clamps values exceeding 64 to 64', () => {
    assert.strictEqual(getOptimalConcurrency(65), 64);
    assert.strictEqual(getOptimalConcurrency(128), 64);
    assert.strictEqual(getOptimalConcurrency(1000), 64);
  });

  it('preserves valid requested concurrency in range [1, 64]', () => {
    assert.strictEqual(getOptimalConcurrency(1), 1);
    assert.strictEqual(getOptimalConcurrency(4), 4);
    assert.strictEqual(getOptimalConcurrency(16), 16);
    assert.strictEqual(getOptimalConcurrency(64), 64);
    assert.strictEqual(getOptimalConcurrency('8'), 8);
  });

  it('initializes WorkerPoolScanner with clamped concurrency', async () => {
    const pool1 = new WorkerPoolScanner({ concurrency: 0 });
    assert.strictEqual(pool1.concurrency, 1);
    await pool1.terminate();

    const pool64 = new WorkerPoolScanner({ concurrency: 200 });
    assert.strictEqual(pool64.concurrency, 64);
    await pool64.terminate();
  });
});

describe('WorkerPoolScanner Lifecycle & Communication Protocol', () => {
  it('spawns requested number of workers and initializes successfully', async () => {
    const pool = new WorkerPoolScanner({ concurrency: 2 });
    await pool.waitUntilReady();

    assert.strictEqual(pool.workers.length, 2);
    for (const w of pool.workers) {
      assert.ok(w.worker !== null);
      assert.strictEqual(w.busy, false);
      assert.strictEqual(w.healthy, true);
    }

    await pool.terminate();
  });

  it('responds to ping from all worker threads', async () => {
    const pool = new WorkerPoolScanner({ concurrency: 3 });
    await pool.waitUntilReady();

    const pings = await pool.ping();
    assert.strictEqual(pings.length, 3);
    for (const p of pings) {
      assert.strictEqual(p.type, 'pong');
      assert.strictEqual(p.success, true);
      assert.ok(typeof p.timestamp === 'number');
    }

    await pool.terminate();
  });

  it('terminates cleanly and guarantees zero lingering workers (Zero-Zombie)', async () => {
    const pool = new WorkerPoolScanner({ concurrency: 2 });
    await pool.waitUntilReady();

    assert.strictEqual(pool.isTerminated, false);
    await pool.terminate();
    assert.strictEqual(pool.isTerminated, true);
    assert.strictEqual(pool.workers.length, 0);

    // Multiple terminations must be safe and idempotent
    await pool.terminate();
    await pool.dispose();

    // Invoking scanFile on terminated pool should reject
    await assert.rejects(
      async () => {
        await pool.scanFile('dummy.js');
      },
      /terminated/
    );
  });
});

describe('Parallel Scan Findings Equivalence with Single-Thread Scanner', () => {
  let pool;
  let singleScanner;

  before(async () => {
    pool = new WorkerPoolScanner({ concurrency: 2 });
    await pool.waitUntilReady();
    singleScanner = new JsTsScanner();
  });

  after(async () => {
    await pool.terminate();
  });

  it('produces identical findings for single file scan', async () => {
    const targetFile = path.join(VULN_DIR, '01_prototype_pollution.js');
    const singleFindings = singleScanner.scanFile(targetFile);

    const parallelRes = await pool.scanFile(targetFile);
    assert.strictEqual(parallelRes.success, true);
    assert.strictEqual(parallelRes.fromCache, false);
    assert.strictEqual(parallelRes.findings.length, singleFindings.length);

    for (let i = 0; i < singleFindings.length; i++) {
      assert.strictEqual(parallelRes.findings[i].ruleId, singleFindings[i].ruleId);
      assert.strictEqual(parallelRes.findings[i].line, singleFindings[i].line);
      assert.strictEqual(parallelRes.findings[i].severity, singleFindings[i].severity);
      assert.strictEqual(parallelRes.findings[i].cvssScore, singleFindings[i].cvssScore);
    }
  });

  it('produces identical findings across all 12 core vulnerability fixtures in parallel', async () => {
    const vulnFiles = fs.readdirSync(VULN_DIR)
      .filter((f) => f.endsWith('.js'))
      .map((f) => path.join(VULN_DIR, f));

    assert.ok(vulnFiles.length >= 10, 'Expected at least 10 vulnerability fixtures');

    // Single-thread scan
    const singleResults = [];
    for (const f of vulnFiles) {
      const findings = singleScanner.scanFile(f);
      singleResults.push(...findings);
    }
    const singleDeduplicated = singleScanner.ruleManager.deduplicateAndSort(singleResults);

    // Parallel worker pool scan
    const poolRes = await pool.scanFiles(vulnFiles, { batchSize: 2 });
    assert.strictEqual(poolRes.fileCount, vulnFiles.length);
    assert.strictEqual(poolRes.totalFindings, singleDeduplicated.length);

    const singleIds = singleDeduplicated.map((f) => `${f.ruleId}:${path.basename(f.filename)}:${f.line}`).sort();
    const poolIds = poolRes.sastFindings.map((f) => `${f.ruleId}:${path.basename(f.filename)}:${f.line}`).sort();

    assert.deepStrictEqual(poolIds, singleIds);
  });
});

describe('Work Queue Distribution & Batching', () => {
  let pool;

  before(async () => {
    pool = new WorkerPoolScanner({ concurrency: 2 });
    await pool.waitUntilReady();
  });

  after(async () => {
    await pool.terminate();
  });

  it('correctly schedules and drains a queue larger than concurrency with batchSize=1', async () => {
    const codeFiles = fs.readdirSync(VULN_DIR)
      .filter((f) => f.endsWith('.js'))
      .map((f) => path.join(VULN_DIR, f));

    const res = await pool.scanFiles(codeFiles, { batchSize: 1 });
    assert.strictEqual(res.fileCount, codeFiles.length);
    assert.strictEqual(res.results.length, codeFiles.length);
    for (const r of res.results) {
      assert.strictEqual(r.success, true);
    }
  });

  it('correctly schedules batches with batchSize=4', async () => {
    const codeFiles = fs.readdirSync(VULN_DIR)
      .filter((f) => f.endsWith('.js'))
      .map((f) => path.join(VULN_DIR, f));

    const res = await pool.scanFiles(codeFiles, { batchSize: 4 });
    assert.strictEqual(res.fileCount, codeFiles.length);
    assert.strictEqual(res.results.length, codeFiles.length);
    for (const r of res.results) {
      assert.strictEqual(r.success, true);
    }
  });
});

describe('Thread-Safe AstCache Integration (Zero Lock Contention)', () => {
  it('resolves cache hit immediately on main thread without worker round-trip', async () => {
    const cache = new AstCache({ maxEntries: 50 });
    const pool = new WorkerPoolScanner({ concurrency: 2, cache });
    await pool.waitUntilReady();

    const sampleFile = path.join(VULN_DIR, '03_command_injection.js');
    const content = fs.readFileSync(sampleFile, 'utf8');

    // First scan: cache miss -> worker dispatch -> cache populate
    assert.strictEqual(cache.has(content), false);
    const res1 = await pool.scanFile(sampleFile);
    assert.strictEqual(res1.fromCache, false);
    assert.strictEqual(res1.success, true);
    assert.strictEqual(cache.has(content), true);

    const statsAfterFirst = cache.stats();
    assert.strictEqual(statsAfterFirst.entries, 1);

    // Second scan: cache hit -> main thread resolution (duration ~0ms, zero worker overhead)
    const res2 = await pool.scanFile(sampleFile);
    assert.strictEqual(res2.fromCache, true);
    assert.strictEqual(res2.success, true);
    assert.deepStrictEqual(
      res2.findings.map((f) => f.ruleId),
      res1.findings.map((f) => f.ruleId)
    );

    const statsAfterSecond = cache.stats();
    assert.strictEqual(statsAfterSecond.hits, 1);

    await pool.terminate();
  });

  it('accelerates multi-file scanFiles via main-thread cache hits', async () => {
    const cache = new AstCache();
    const pool = new WorkerPoolScanner({ concurrency: 2, cache });
    await pool.waitUntilReady();

    const files = [
      path.join(VULN_DIR, '01_prototype_pollution.js'),
      path.join(VULN_DIR, '02_dom_xss.js'),
      path.join(VULN_DIR, '04_redos.js')
    ];

    // Initial scan populates cache
    await pool.scanFiles(files);
    assert.ok(cache.size() >= 3);

    // Repeated scan should hit cache for all files on main thread
    const cachedScan = await pool.scanFiles(files);
    assert.strictEqual(cachedScan.results.length, 3);
    for (const r of cachedScan.results) {
      assert.strictEqual(r.fromCache, true);
    }

    assert.ok(cache.stats().hits >= 3);
    await pool.terminate();
  });
});

describe('Error Isolation & Graceful Recovery', () => {
  let pool;

  before(async () => {
    pool = new WorkerPoolScanner({ concurrency: 2 });
    await pool.waitUntilReady();
  });

  after(async () => {
    await pool.terminate();
  });

  it('catches and isolates syntax errors without crashing worker pool', async () => {
    const invalidCode = 'function brokenSyntax( { return ;;; ';
    const validFile = path.join(VULN_DIR, '01_prototype_pollution.js');

    // Scan invalid file with strictSyntax
    const errRes = await pool.scanFile('corrupt.js', { content: invalidCode, strictSyntax: true });
    assert.strictEqual(errRes.success, false);
    assert.ok(errRes.error !== undefined);
    assert.strictEqual(errRes.findings.length, 0);

    // Ensure pool remains fully operational for subsequent files
    const validRes = await pool.scanFile(validFile);
    assert.strictEqual(validRes.success, true);
    assert.ok(validRes.findings.length > 0);
  });

  it('handles non-existent file path gracefully', async () => {
    await assert.rejects(
      async () => {
        await pool.scanFile('this_file_does_not_exist_at_all_12345.js');
      },
      /File not found/
    );

    // Pool remains healthy after rejection
    const validFile = path.join(VULN_DIR, '01_prototype_pollution.js');
    const validRes = await pool.scanFile(validFile);
    assert.strictEqual(validRes.success, true);
  });

  it('isolates errors in multi-file batch scanning', async () => {
    const items = [
      path.join(VULN_DIR, '01_prototype_pollution.js'),
      { filePath: 'corrupt.js', content: 'const broken = {{{;', options: { strictSyntax: true } },
      path.join(VULN_DIR, '02_dom_xss.js')
    ];

    const batchRes = await pool.scanFiles(items, { batchSize: 2 });
    assert.strictEqual(batchRes.fileCount, 3);
    assert.strictEqual(batchRes.results[0].success, true);
    assert.strictEqual(batchRes.results[1].success, false);
    assert.strictEqual(batchRes.results[2].success, true);
    assert.strictEqual(batchRes.errors.length, 1);
  });
});

describe('Benchmark: Single-Thread vs Worker-Pool Throughput Across 50+ Files', () => {
  const tmpDir = path.join(os.tmpdir(), `vulncore_bench_${Date.now()}`);
  const fileCount = 60;
  const simulatedFiles = [];

  before(() => {
    fs.mkdirSync(tmpDir, { recursive: true });

    const vulnCodeTemplate = (i) => `
      // File ${i}: Prototype Pollution & Command Injection
      const { exec } = require('child_process');
      function handleRequest(req, res) {
        const payload = JSON.parse(req.body);
        const obj = {};
        obj[payload.key][payload.sub] = payload.value;
        exec('cat ' + payload.filename);
      }
      module.exports = handleRequest;
    `;

    const safeCodeTemplate = (i) => `
      // File ${i}: Safe Module
      function calculateSum(a, b) {
        const sanitizedA = Number(a) || 0;
        const sanitizedB = Number(b) || 0;
        return sanitizedA + sanitizedB;
      }
      export default calculateSum;
    `;

    for (let i = 0; i < fileCount; i++) {
      const isVuln = i % 2 === 0;
      const code = isVuln ? vulnCodeTemplate(i) : safeCodeTemplate(i);
      const filePath = path.join(tmpDir, `module_${String(i).padStart(3, '0')}.js`);
      fs.writeFileSync(filePath, code, 'utf8');
      simulatedFiles.push(filePath);
    }
  });

  after(() => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  });

  it('benchmarks single-thread vs worker-pool throughput with speedup metrics', async () => {
    // 1. Single Thread Benchmark
    const singleScanner = new JsTsScanner();
    const t0Single = performance.now();
    const singleFindings = [];
    for (const f of simulatedFiles) {
      const findings = singleScanner.scanFile(f);
      singleFindings.push(...findings);
    }
    const singleDeduplicated = singleScanner.ruleManager.deduplicateAndSort(singleFindings);
    const durationSingleMs = performance.now() - t0Single;
    const singleThroughput = (fileCount / (durationSingleMs / 1000)).toFixed(2);

    // 2. Worker Pool Benchmark (auto concurrency or clamped cores)
    const poolConcurrency = Math.min(4, getOptimalConcurrency());
    const pool = new WorkerPoolScanner({ concurrency: poolConcurrency, batchSize: 4 });
    await pool.waitUntilReady();

    const t0Pool = performance.now();
    const poolResult = await pool.scanFiles(simulatedFiles, { batchSize: 4 });
    const durationPoolMs = performance.now() - t0Pool;
    const poolThroughput = (fileCount / (durationPoolMs / 1000)).toFixed(2);

    await pool.terminate();

    // 3. Speedup calculation
    const speedupFactor = (durationSingleMs / durationPoolMs).toFixed(2);

    // Assert findings parity
    assert.strictEqual(poolResult.fileCount, fileCount);
    assert.strictEqual(poolResult.totalFindings, singleDeduplicated.length);

    console.log(`\n======================================================`);
    console.log(`[Worker Pool Throughput Benchmark (${fileCount} files)]`);
    console.log(`  Single-thread duration : ${durationSingleMs.toFixed(2)} ms (${singleThroughput} files/s)`);
    console.log(`  Worker pool duration   : ${durationPoolMs.toFixed(2)} ms (${poolThroughput} files/s, ${poolConcurrency} workers)`);
    console.log(`  Speedup factor         : ${speedupFactor}x`);
    console.log(`  Total findings matched : ${poolResult.totalFindings} findings`);
    console.log(`======================================================\n`);

    assert.ok(poolResult.totalFindings > 0, 'Benchmark files should yield security findings');
  });

  it('verifies scanDirectoryParallel on JsTsScanner entrypoint', async () => {
    const scanner = new JsTsScanner();
    const parallelDirResult = await scanner.scanDirectoryParallel(tmpDir, {
      concurrency: 2,
      skipSca: true
    });

    assert.strictEqual(parallelDirResult.fileCount, fileCount);
    assert.ok(parallelDirResult.totalFindings > 0);
    assert.strictEqual(parallelDirResult.passed, false);
  });
});
