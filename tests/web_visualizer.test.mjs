// Role: Unit & Integration Tests for Embedded Web Visualizer & Taint Flow Explorer
// Flow: Server Lifecycle -> REST API Endpoints -> Safe Patch Synthesis -> SARIF Export -> Zero-Zombie Teardown
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; Node test runner

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { WebVisualizerServer } from '../src/visualizer/web_visualizer.mjs';
import { JsTsScanner } from '../src/index.mjs';

describe('WebVisualizerServer REST API & Lifecycle', () => {
  let visualizer;
  let serverInfo;
  const fixturesDir = path.resolve('tests/fixtures/vulnerable');

  function httpGet(pathStr) {
    return new Promise((resolve, reject) => {
      http.get(`${serverInfo.url}${pathStr}`, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
      }).on('error', reject);
    });
  }

  before(async () => {
    const scanner = new JsTsScanner();
    const scanRes = scanner.scanDirectory(fixturesDir);

    visualizer = new WebVisualizerServer({
      targetDir: fixturesDir,
      findings: scanRes.sastFindings,
      port: 0
    });

    serverInfo = await visualizer.start();
  });

  after(async () => {
    await visualizer.stop();
  });

  test('serves embedded HTML dashboard without external asset links', async () => {
    const res = await httpGet('/');
    assert.equal(res.status, 200);
    assert.ok(res.headers['content-type'].includes('text/html'));
    assert.ok(res.body.includes('js-ts-vulncore'));
    assert.ok(res.body.includes('Interactive Taint Explorer'));

    // Verify zero external CDN/font leaks
    assert.ok(!res.body.includes('https://cdn.'), 'Zero CDN dependencies');
    assert.ok(!res.body.includes('fonts.googleapis.com'), 'Zero Google Font leaks');
    assert.ok(!res.body.includes('cdnjs.cloudflare.com'), 'Zero cdnjs leaks');
  });

  test('serves /api/status with valid scanner summary', async () => {
    const res = await httpGet('/api/status');
    assert.equal(res.status, 200);
    const json = JSON.parse(res.body);
    assert.equal(json.status, 'ready');
    assert.ok(json.totalFindings >= 12);
  });

  test('serves /api/findings returning full list of security findings', async () => {
    const res = await httpGet('/api/findings');
    assert.equal(res.status, 200);
    const findings = JSON.parse(res.body);
    assert.ok(Array.isArray(findings));
    assert.ok(findings.length >= 12);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-003'));
  });

  test('serves /api/graph returning node-and-edge topology', async () => {
    const res = await httpGet('/api/graph');
    assert.equal(res.status, 200);
    const graph = JSON.parse(res.body);
    assert.ok(Array.isArray(graph.nodes));
    assert.ok(Array.isArray(graph.edges));
    assert.ok(graph.nodes.length > 0);
    assert.ok(graph.edges.length > 0);
  });

  test('serves /api/patch with synthesized deterministic safe patch & verification receipt', async () => {
    const targetFile = path.resolve('tests/fixtures/vulnerable/01_prototype_pollution.js');
    const res = await httpGet(`/api/patch?ruleId=JS-SEC-001&file=${encodeURIComponent(targetFile)}`);
    assert.equal(res.status, 200);
    const patchData = JSON.parse(res.body);
    assert.ok(patchData.diff.includes('---'));
    assert.ok(patchData.diff.includes('+++'));
    assert.ok(patchData.receipt);
    assert.equal(patchData.receipt.status, 'VERIFIED_SAFE');
    assert.equal(patchData.verified, true);
  });

  test('serves /api/patch/download with text/x-diff attachment header', async () => {
    const targetFile = path.resolve('tests/fixtures/vulnerable/01_prototype_pollution.js');
    const res = await httpGet(`/api/patch/download?ruleId=JS-SEC-001&file=${encodeURIComponent(targetFile)}`);
    assert.equal(res.status, 200);
    assert.ok(res.headers['content-type'].includes('text/x-diff'));
    assert.ok(res.headers['content-disposition'].includes('attachment'));
    assert.ok(res.body.includes('---'));
  });

  test('serves /api/export/sarif returning valid OASIS SARIF v2.1.0 telemetry', async () => {
    const res = await httpGet('/api/export/sarif');
    assert.equal(res.status, 200);
    const sarif = JSON.parse(res.body);
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs && sarif.runs.length > 0);
    assert.equal(sarif.runs[0].tool.driver.name, 'js-ts-vulncore');
    assert.ok(sarif.runs[0].results.length >= 12);
  });

  test('serves /api/export/patch returning combined unified diffs', async () => {
    const res = await httpGet('/api/export/patch');
    assert.equal(res.status, 200);
    assert.ok(res.headers['content-type'].includes('text/x-diff'));
    assert.ok(res.body.includes('---'));
  });
});
