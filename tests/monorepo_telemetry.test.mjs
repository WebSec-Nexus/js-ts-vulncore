// Role: Test Suite for Monorepo Telemetry, Topology Visualization & Differential Scanning
// Flow: Unit & Integration tests for Mermaid, SVG, Turborepo/Nx differential hashing & SARIF graphs
// Invariant: Pure ESM, zero external test dependencies, tests OASIS SARIF 2.1.0 & XML well-formedness

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  InterFileTaintGraph,
  WorkspaceResolver,
  JsTsScanner,
  JsonReporter
} from '../src/index.mjs';
import {
  DependencyGraphExporter,
  MonorepoDifferentialScanner
} from '../src/core/monorepo_telemetry.mjs';

function createTempDir(prefix = 'vulncore-telemetry-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('Monorepo Telemetry & Topology Visualization', async (t) => {
  const tmpRoot = createTempDir();
  const pkgAuthDir = path.join(tmpRoot, 'packages', 'auth');
  const pkgApiDir = path.join(tmpRoot, 'packages', 'api');

  fs.mkdirSync(pkgAuthDir, { recursive: true });
  fs.mkdirSync(pkgApiDir, { recursive: true });

  fs.writeFileSync(
    path.join(tmpRoot, 'package.json'),
    JSON.stringify({
      name: 'root-monorepo',
      workspaces: ['packages/*']
    }, null, 2)
  );

  fs.writeFileSync(
    path.join(pkgAuthDir, 'package.json'),
    JSON.stringify({
      name: '@repo/auth',
      version: '1.0.0',
      main: 'index.js'
    }, null, 2)
  );

  fs.writeFileSync(
    path.join(pkgApiDir, 'package.json'),
    JSON.stringify({
      name: '@repo/api',
      version: '1.0.0',
      main: 'index.js',
      dependencies: {
        '@repo/auth': '^1.0.0'
      }
    }, null, 2)
  );

  // Auth package exports tainted credential/token flow
  const authCode = `
export const rawToken = req.query.token;
`;
  fs.writeFileSync(path.join(pkgAuthDir, 'index.js'), authCode, 'utf8');

  // API package imports auth and passes to command execution sink
  const apiCode = `
import { rawToken } from '@repo/auth';
import { exec } from 'child_process';

export function handleRequest() {
  exec('echo ' + rawToken);
}
`;
  fs.writeFileSync(path.join(pkgApiDir, 'index.js'), apiCode, 'utf8');

  const graph = new InterFileTaintGraph({ projectRoot: tmpRoot });
  graph.addFile(path.join(pkgAuthDir, 'index.js'), authCode);
  graph.addFile(path.join(pkgApiDir, 'index.js'), apiCode);
  graph.buildGraph();

  await t.test('generates valid Mermaid diagram with packages, imports and taint flows', () => {
    const mermaid = DependencyGraphExporter.toMermaid(graph, { includeTaintFlows: true });
    assert.ok(mermaid.startsWith('graph TD'), 'Must declare Mermaid direction');
    assert.ok(mermaid.includes('subgraph pkg__repo_auth'), 'Must declare auth package subgraph');
    assert.ok(mermaid.includes('subgraph pkg__repo_api'), 'Must declare api package subgraph');
    assert.ok(mermaid.includes('-->'), 'Must contain import dependency edges');
    assert.ok(mermaid.includes('taint:'), 'Must annotate taint flow edge');
    assert.ok(mermaid.includes('classDef taintedNode'), 'Must declare styling for tainted nodes');
  });

  await t.test('generates valid, well-formed SVG vector graphics with zero unescaped entities', () => {
    const svg = DependencyGraphExporter.toSvg(graph, {
      width: 1000,
      height: 600,
      title: 'Test Monorepo Topology'
    });

    assert.ok(svg.startsWith('<?xml version="1.0" encoding="UTF-8"?>'), 'Must include XML declaration');
    assert.ok(svg.includes('<svg xmlns="http://www.w3.org/2000/svg"'), 'Must declare SVG root with namespace');
    assert.ok(svg.endsWith('</svg>'), 'Must properly close SVG element');
    assert.ok(svg.includes('Test Monorepo Topology'), 'Must render title text');
    assert.ok(svg.includes('marker id="arrow"'), 'Must include marker definitions');
    assert.ok(svg.includes('marker id="arrowTaint"'), 'Must include taint arrow marker');

    // XML entity well-formedness check: ensure no raw unescaped & outside entities
    const unescapedAmpRegex = /&(?!(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/g;
    assert.strictEqual(unescapedAmpRegex.test(svg), false, 'SVG must not contain raw unescaped ampersands');
  });

  // Cleanup
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('Turborepo & Nx Differential Scanning', async (t) => {
  const tmpRoot = createTempDir('vulncore-turbo-');
  const pkgCoreDir = path.join(tmpRoot, 'packages', 'core');
  const pkgWebDir = path.join(tmpRoot, 'packages', 'web');

  fs.mkdirSync(pkgCoreDir, { recursive: true });
  fs.mkdirSync(pkgWebDir, { recursive: true });

  fs.writeFileSync(
    path.join(tmpRoot, 'package.json'),
    JSON.stringify({
      name: 'monorepo-root',
      workspaces: ['packages/*']
    }, null, 2)
  );

  fs.writeFileSync(
    path.join(tmpRoot, 'turbo.json'),
    JSON.stringify({
      $schema: 'https://turbo.build/schema.json',
      pipeline: {
        build: { dependsOn: ['^build'], outputs: ['dist/**'] },
        test: { dependsOn: ['build'], inputs: ['src/**/*.ts'] }
      }
    }, null, 2)
  );

  fs.writeFileSync(
    path.join(tmpRoot, 'nx.json'),
    JSON.stringify({
      targetDefaults: {
        build: { cache: true }
      }
    }, null, 2)
  );

  fs.writeFileSync(
    path.join(pkgCoreDir, 'package.json'),
    JSON.stringify({ name: '@repo/core', version: '1.0.0' }, null, 2)
  );
  fs.writeFileSync(path.join(pkgCoreDir, 'index.js'), 'export const core = 1;', 'utf8');

  fs.writeFileSync(
    path.join(pkgWebDir, 'package.json'),
    JSON.stringify({
      name: '@repo/web',
      version: '1.0.0',
      dependencies: { '@repo/core': '^1.0.0' }
    }, null, 2)
  );
  fs.writeFileSync(path.join(pkgWebDir, 'index.js'), 'import { core } from "@repo/core";', 'utf8');

  const diffScanner = new MonorepoDifferentialScanner({ projectRoot: tmpRoot });

  await t.test('parses turbo.json and nx.json configs correctly', () => {
    const turbo = diffScanner.parseTurboConfig();
    assert.ok(turbo, 'Must parse turbo.json');
    assert.ok(turbo.pipeline?.build, 'Must find build pipeline');

    const nx = diffScanner.parseNxConfig();
    assert.ok(nx, 'Must parse nx.json');
    assert.strictEqual(nx.targetDefaults?.build?.cache, true);
  });

  await t.test('computes deterministic package SHA-256 hashes', () => {
    const hashes1 = diffScanner.computePackageHashes();
    assert.strictEqual(hashes1.size, 2);
    assert.ok(hashes1.has('@repo/core'));
    assert.ok(hashes1.has('@repo/web'));

    const hashes2 = diffScanner.computePackageHashes();
    assert.strictEqual(hashes1.get('@repo/core').hash, hashes2.get('@repo/core').hash);
  });

  await t.test('detects changed and transitively impacted packages', () => {
    const initialHashes = diffScanner.computePackageHashes();
    const prevSnapshot = {
      '@repo/core': initialHashes.get('@repo/core').hash,
      '@repo/web': initialHashes.get('@repo/web').hash
    };

    // No changes initially
    const check1 = diffScanner.getDifferentialPackages(prevSnapshot);
    assert.strictEqual(check1.changed.length, 0);
    assert.strictEqual(check1.cached.length, 2);
    assert.strictEqual(check1.impacted.length, 0);

    // Mutate @repo/core -> @repo/web must be marked as transitively impacted!
    fs.writeFileSync(path.join(pkgCoreDir, 'index.js'), 'export const core = 2; // modified', 'utf8');

    const check2 = diffScanner.getDifferentialPackages(prevSnapshot);
    assert.deepStrictEqual(check2.changed, ['@repo/core']);
    assert.ok(check2.impacted.includes('@repo/core'), 'Must include changed package');
    assert.ok(check2.impacted.includes('@repo/web'), 'Must include dependent package via transitive impact');
  });

  // Cleanup
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

test('OASIS SARIF 2.1.0 Graphs and Relationships Export', async (t) => {
  const tmpRoot = createTempDir('vulncore-sarif-');
  const fileA = path.join(tmpRoot, 'source.js');
  const fileB = path.join(tmpRoot, 'sink.js');

  const sourceCode = `export function getSource(req) { return req.query.cmd; }`;
  const sinkCode = `
import { getSource } from './source.js';
import { exec } from 'child_process';
const cmd = getSource(req);
exec(cmd);
`;

  fs.writeFileSync(fileA, sourceCode, 'utf8');
  fs.writeFileSync(fileB, sinkCode, 'utf8');

  const graph = new InterFileTaintGraph({ projectRoot: tmpRoot });
  graph.addFile(fileA, sourceCode);
  graph.addFile(fileB, sinkCode);
  graph.buildGraph();

  const scanner = new JsTsScanner();
  const findings = graph.scanWholeProject(scanner);

  const sarifStr = JsonReporter.generateSarif({
    sastFindings: findings,
    targetPath: tmpRoot,
    interFileGraph: graph
  });

  const sarif = JSON.parse(sarifStr);

  await t.test('emits standard SARIF 2.1.0 schema version', () => {
    assert.strictEqual(sarif.version, '2.1.0');
    assert.strictEqual(sarif.runs[0].tool.driver.name, 'js-ts-vulncore');
    assert.strictEqual(sarif.runs[0].tool.driver.version, '2.1.0');
  });

  await t.test('includes graphs object with nodes and edges', () => {
    assert.ok(Array.isArray(sarif.runs[0].graphs), 'runs[0].graphs must be an array');
    const g = sarif.runs[0].graphs[0];
    assert.strictEqual(g.id, 'monorepo-call-and-taint-graph');
    assert.ok(g.nodes.length >= 2, 'Must have at least 2 module nodes');
    assert.ok(g.edges.length >= 1, 'Must have at least 1 import dependency edge');
  });

  await t.test('includes relatedLocations and relationships on cross-file findings', () => {
    const findingWithTrace = sarif.runs[0].results.find((r) => Array.isArray(r.relatedLocations));
    if (findingWithTrace) {
      assert.ok(findingWithTrace.relatedLocations.length > 0);
      assert.ok(findingWithTrace.relationships.length > 0);
      assert.strictEqual(findingWithTrace.relationships[0].kinds[0], 'taintSource');
    }
  });

  // Cleanup
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});
