// Role: Test Suite for Cloudflare Workers & Deno 2 Edge Runtime Security Analyzer
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  EdgeRuntimeAnalyzer,
  EdgeRuntimeType,
  EDGE_SECURITY_RULES,
  JsTsScanner
} from '../src/index.mjs';

describe('Cloudflare Workers & Deno 2 Edge Runtime Analyzer Suite', () => {
  const analyzer = new EdgeRuntimeAnalyzer();

  it('detects Cloudflare Workers, Deno, and Vercel Edge runtime signatures', () => {
    const cfWorkerCode = `
      export default {
        async fetch(request, env, ctx) {
          return new Response("Hello Cloudflare");
        }
      };
    `;
    assert.strictEqual(analyzer.detectRuntime(cfWorkerCode), EdgeRuntimeType.CLOUDFLARE_WORKERS);

    const denoCode = `
      Deno.serve((req) => new Response("Hello Deno"));
    `;
    assert.strictEqual(analyzer.detectRuntime(denoCode), EdgeRuntimeType.DENO);

    const vercelEdgeCode = `
      export const runtime = 'edge';
      export default function handler(req) {
        return new Response("Hello Vercel Edge");
      }
    `;
    assert.strictEqual(analyzer.detectRuntime(vercelEdgeCode), EdgeRuntimeType.VERCEL_EDGE);
  });

  it('detects global scope poisoning and isolate state bleed (EDGE-SEC-001)', () => {
    const vulnerableCode = `
      let cachedUser;
      export default {
        async fetch(request, env, ctx) {
          cachedUser = request.headers.get('Authorization');
          globalThis.currentSession = request.headers.get('X-Session-ID');
          return new Response("OK");
        }
      };
    `;

    const result = analyzer.analyzeSource(vulnerableCode, 'cf-worker.js');
    assert.strictEqual(result.passed, false);
    assert.strictEqual(result.findings.some(f => f.ruleId === 'EDGE-SEC-001'), true);
    assert.strictEqual(result.metrics.globalMutations >= 2, true);
  });

  it('detects subrequest amplification in iteration loops and fan-outs (EDGE-SEC-002)', () => {
    const loopFetchCode = `
      export default {
        async fetch(request, env, ctx) {
          const items = await request.json();
          for (let i = 0; i < items.length; i++) {
            await fetch(items[i].url);
          }
          return new Response("Processed");
        }
      };
    `;

    const result = analyzer.analyzeSource(loopFetchCode, 'loop-worker.js');
    assert.strictEqual(result.passed, false);
    assert.strictEqual(result.findings.some(f => f.ruleId === 'EDGE-SEC-002'), true);
    assert.strictEqual(result.metrics.subrequestLoops >= 1, true);
  });

  it('detects edge storage key injection in D1 SQL, R2, and KV (EDGE-SEC-003)', () => {
    const storageCode = `
      export default {
        async fetch(request, env, ctx) {
          const url = new URL(request.url);
          const userId = url.searchParams.get('id');
          // D1 SQL template injection
          await env.DB.prepare(\`SELECT * FROM users WHERE id = \${userId}\`).all();
          // R2 path traversal
          await env.R2.get(request.url);
          // KV raw lookup
          await env.KV.get(request.params.key);
          return new Response("Query complete");
        }
      };
    `;

    const result = analyzer.analyzeSource(storageCode, 'storage-worker.js');
    assert.strictEqual(result.passed, false);
    assert.strictEqual(result.findings.some(f => f.ruleId === 'EDGE-SEC-003'), true);
    assert.strictEqual(result.metrics.storageInjections >= 2, true);
  });

  it('detects Deno 2 permission boundary violations in Deno.Command and FS (EDGE-SEC-004)', () => {
    const denoCode = `
      Deno.serve(async (req) => {
        const url = new URL(req.url);
        const binName = url.searchParams.get('cmd');
        const userPath = url.searchParams.get('file');
        
        // Dynamic command invocation
        const cmd = new Deno.Command(binName, { args: ["-v"] });
        // Dynamic file read
        const content = await Deno.readTextFile(userPath);
        return new Response(content);
      });
    `;

    const result = analyzer.analyzeSource(denoCode, 'deno-server.js');
    assert.strictEqual(result.passed, false);
    assert.strictEqual(result.findings.some(f => f.ruleId === 'EDGE-SEC-004'), true);
    assert.strictEqual(result.metrics.denoPermissionViolations >= 2, true);
  });

  it('detects unhandled async rejections in ctx.waitUntil (EDGE-SEC-005)', () => {
    const unhandledWaitUntilCode = `
      export default {
        async fetch(request, env, ctx) {
          ctx.waitUntil(fetch("https://analytics.example.com/log"));
          return new Response("Handled");
        }
      };
    `;

    const result = analyzer.analyzeSource(unhandledWaitUntilCode, 'waituntil.js');
    assert.strictEqual(result.passed, false);
    assert.strictEqual(result.findings.some(f => f.ruleId === 'EDGE-SEC-005'), true);
    assert.strictEqual(result.metrics.unhandledWaitUntils >= 1, true);
  });

  it('passes on clean edge worker code with proper error handling and isolation', () => {
    const cleanWorkerCode = `
      export default {
        async fetch(request, env, ctx) {
          const url = new URL(request.url);
          const safeId = url.searchParams.get('id');
          // Parameterized D1 query
          const stmt = env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(safeId);
          const res = await stmt.first();
          
          ctx.waitUntil(
            fetch("https://analytics.example.com/log").catch(err => console.error(err))
          );
          return Response.json(res);
        }
      };
    `;

    const result = analyzer.analyzeSource(cleanWorkerCode, 'clean-worker.js');
    assert.strictEqual(result.passed, true);
    assert.strictEqual(result.findings.length, 0);
  });

  it('analyzes directories and aggregates edge security metrics', () => {
    const tmpDir = path.join(os.tmpdir(), `vulncore-edge-test-${Date.now()}`);
    fs.mkdirSync(tmpDir, { recursive: true });

    try {
      fs.writeFileSync(path.join(tmpDir, 'cf.js'), `
        export default {
          async fetch(req, env, ctx) {
            let session = req.headers.get('auth');
            return new Response("OK");
          }
        };
      `, 'utf8');

      fs.writeFileSync(path.join(tmpDir, 'clean.js'), `
        export default {
          async fetch(req, env) {
            return new Response("Safe");
          }
        };
      `, 'utf8');

      const dirResult = analyzer.analyzeDirectory(tmpDir);
      assert.strictEqual(typeof dirResult, 'object');
      assert.strictEqual(dirResult.metrics.totalFiles >= 2, true);
      assert.strictEqual(dirResult.metrics.analyzedFiles >= 1, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('integrates with JsTsScanner.prototype.analyzeEdgeRuntime', () => {
    const scanner = new JsTsScanner();
    const result = scanner.analyzeEdgeRuntime(`
      export default {
        async fetch(req) {
          return new Response("OK");
        }
      };
    `);
    assert.strictEqual(result.runtime, EdgeRuntimeType.CLOUDFLARE_WORKERS);
    assert.strictEqual(result.passed, true);
  });
});
