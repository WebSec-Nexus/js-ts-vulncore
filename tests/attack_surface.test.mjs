// Role: Test Suite for Attack Surface Analyzer & Composite Exposure Index (ASI)
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  AttackSurfaceAnalyzer,
  DifferentialAttackSurfaceReport,
  JsTsScanner
} from '../src/index.mjs';

describe('Attack Surface Analytics & Exposure Index Suite', () => {
  const analyzer = new AttackSurfaceAnalyzer();

  it('discovers Express routes with parameters, auth middleware, and sinks', () => {
    const code = `
const express = require('express');
const app = express();

app.get('/api/users', requireAuth, (req, res) => {
  const filter = req.query.filter;
  if (filter) {
    db.query(filter);
  }
  res.json({ ok: true });
});

app.post('/api/public-comment', (req, res) => {
  const body = req.body;
  eval(body.code);
});
`;
    const metrics = analyzer.analyzeSource(code, 'routes.js');

    assert.strictEqual(metrics.totalEntryPoints, 2);
    assert.strictEqual(metrics.authPoints, 1);
    assert.strictEqual(metrics.publicPoints, 1);
    assert.strictEqual(metrics.unauthenticatedRatio, 0.5);

    const getRoute = metrics.entryPoints.find((e) => e.method === 'GET');
    assert.ok(getRoute);
    assert.strictEqual(getRoute.authenticated, true);
    assert.strictEqual(getRoute.path, '/api/users');
    assert.ok(getRoute.parameters.some((p) => p.type === 'QUERY_PARAM'));
    assert.ok(getRoute.reachableSinks.some((s) => s.category === 'SQL_NOSQL_INJECTION'));

    const postRoute = metrics.entryPoints.find((e) => e.method === 'POST');
    assert.ok(postRoute);
    assert.strictEqual(postRoute.authenticated, false);
    assert.ok(postRoute.parameters.some((p) => p.type === 'BODY_PARAM'));
    assert.ok(postRoute.reachableSinks.some((s) => s.category === 'CODE_EXECUTION'));

    // Check ASI computation
    assert.ok(metrics.asi > 0);
  });

  it('discovers Next.js 15 App Router route handlers and Server Actions', () => {
    const nextRouteCode = `
export async function GET(request) {
  const { searchParams } = new URL(request.url);
  const id = searchParams.get('id');
  return Response.json({ id });
}

export async function POST(req) {
  const data = await req.json();
  return Response.json({ data });
}
`;
    const metrics = analyzer.analyzeSource(nextRouteCode, 'app/api/route.js');
    assert.strictEqual(metrics.totalEntryPoints, 2);
    assert.ok(metrics.entryPoints.some((e) => e.framework === 'Next.js 15 App Route' && e.method === 'GET'));
    assert.ok(metrics.entryPoints.some((e) => e.framework === 'Next.js 15 App Route' && e.method === 'POST'));

    const serverActionCode = `
"use server";

export async function mutateUserProfile(formData) {
  const username = formData.get('username');
  return { success: true };
}
`;
    const actionMetrics = analyzer.analyzeSource(serverActionCode, 'actions.ts');
    assert.ok(actionMetrics.entryPoints.some((e) => e.framework === 'Next.js 15 Server Action'));
  });

  it('discovers Fastify, Hono, WebSockets, and CLI/IPC entry points', () => {
    const code = `
fastify.get('/fastify-items', (req, reply) => {
  const token = req.cookies.token;
});

ws.on('message', (msg) => {
  const payload = JSON.parse(msg);
});

const args = process.argv.slice(2);
`;
    const metrics = analyzer.analyzeSource(code, 'various.js');

    assert.ok(metrics.entryPoints.some((e) => e.framework === 'Fastify'));
    assert.ok(metrics.entryPoints.some((e) => e.framework === 'WebSocket / Socket.IO'));
    assert.ok(metrics.entryPoints.some((e) => e.framework === 'CLI / Process Args'));
  });

  it('accurately computes cyclomatic complexity for entry point handlers', () => {
    const code = `
app.get('/complex', (req, res) => {
  let x = 0;
  if (req.query.a) {
    if (req.query.b) {
      x = 1;
    } else {
      x = 2;
    }
  }
  for (let i = 0; i < 10; i++) {
    x += i;
  }
  return res.json({ x });
});
`;
    const metrics = analyzer.analyzeSource(code, 'complex.js');
    const ep = metrics.entryPoints[0];
    assert.ok(ep.complexity >= 4, `Expected complexity >= 4, got ${ep.complexity}`);
  });

  it('compares baseline and current metrics generating differential attack surface reports', () => {
    const baselineSource = `
app.get('/api/v1/health', (req, res) => res.send('ok'));
app.get('/api/v1/items', (req, res) => res.json([]));
`;
    const currentSource = `
app.get('/api/v1/health', (req, res) => res.send('ok'));
// Removed /api/v1/items
// Added /api/v1/execute (dangerous sink)
app.post('/api/v1/execute', (req, res) => {
  const cmd = req.body.cmd;
  exec(cmd);
});
`;

    const baseline = analyzer.analyzeSource(baselineSource, 'app.js');
    const current = analyzer.analyzeSource(currentSource, 'app.js');

    const diff = analyzer.compareAttackSurfaces(baseline, current);

    assert.strictEqual(diff instanceof DifferentialAttackSurfaceReport, true);
    assert.strictEqual(diff.addedEntryPoints.length, 1);
    assert.strictEqual(diff.removedEntryPoints.length, 1);
    assert.strictEqual(diff.exposureStatus, 'EXPANDED');
    assert.ok(diff.deltaAsi > 0);
    assert.ok(diff.percentageChange > 0);

    // Verify format outputs
    const textReport = diff.toText();
    assert.ok(textReport.includes('Attack Surface Differential Report'));
    assert.ok(textReport.includes('EXPANDED'));
    assert.ok(textReport.includes('[+] Added Entry Points'));
    assert.ok(textReport.includes('[-] Removed Entry Points'));

    const mdReport = diff.toMarkdown();
    assert.ok(mdReport.includes('Differential Attack Surface Analytics Report'));
    assert.ok(mdReport.includes('Composite ASI'));

    const jsonReport = JSON.parse(diff.toJson());
    assert.strictEqual(jsonReport.exposureStatus, 'EXPANDED');
    assert.strictEqual(jsonReport.addedEntryPoints.length, 1);
  });

  it('scans and aggregates directory attack surface using analyzeDirectory and JsTsScanner', () => {
    const tmpDir = path.join(os.tmpdir(), `vulncore-surface-${Date.now()}`);
    fs.mkdirSync(tmpDir, { recursive: true });

    fs.writeFileSync(
      path.join(tmpDir, 'server.js'),
      `app.get('/health', (req, res) => res.send('ok'));\napp.post('/login', authGuard, (req, res) => res.json({}));\n`,
      'utf8'
    );

    const dirMetrics = analyzer.analyzeDirectory(tmpDir);
    assert.strictEqual(dirMetrics.scannedFilesCount, 1);
    assert.strictEqual(dirMetrics.totalEntryPoints, 2);
    assert.strictEqual(dirMetrics.authPoints, 1);
    assert.strictEqual(dirMetrics.publicPoints, 1);

    const scanner = new JsTsScanner();
    const sdkMetrics = scanner.analyzeAttackSurface(tmpDir);
    assert.strictEqual(sdkMetrics.totalEntryPoints, 2);
  });
});
