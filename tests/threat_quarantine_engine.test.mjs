// Role: Automated Unit & Integration Tests for Threat Intelligence & Quarantine Engine
// Flow: Threat Feed Ingestion -> Exploit Graph Synthesis -> Blast Radius Calculation -> Proactive Quarantine Patching -> Reversion Validation
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ThreatSourceType,
  QuarantineStatus,
  ThreatIndicator,
  ThreatFeedAggregator,
  ExploitGraph,
  QuarantineReceipt,
  ThreatQuarantineEngine
} from '../src/threat_intel/threat_quarantine_engine.mjs';
import { JsTsScanner } from '../src/index.mjs';

test('Threat Intelligence & Differential Zero-Day Quarantine Suite', async (t) => {
  await t.test('ThreatIndicator: model fields and deterministic SHA-256 hash', () => {
    const indicator = new ThreatIndicator({
      cveId: 'CVE-2026-1234',
      source: ThreatSourceType.CISA_KEV,
      severity: 'CRITICAL',
      cvssScore: 9.8,
      affectedPackage: 'express',
      isExploitedInWild: true,
      summary: 'Critical prototype pollution leading to remote code execution'
    });

    assert.ok(indicator.id.startsWith('threat-'));
    assert.equal(indicator.cveId, 'CVE-2026-1234');
    assert.equal(indicator.isExploitedInWild, true);

    const hash1 = indicator.toHash();
    const hash2 = indicator.toHash();
    assert.equal(hash1, hash2);
    assert.equal(hash1.length, 64);
  });

  await t.test('ThreatFeedAggregator: ingests CISA KEV and STIX 2.1 bundles', () => {
    const aggregator = new ThreatFeedAggregator();

    // 1. CISA KEV catalog format
    const cisaKevPayload = {
      vulnerabilities: [
        {
          cveID: 'CVE-2026-5555',
          vendorProject: 'NodeJS',
          product: 'fastify',
          vulnerabilityName: 'Fastify Header Injection',
          dateAdded: '2026-11-01',
          shortDescription: 'Active in-the-wild header injection exploit'
        }
      ]
    };
    const cisaCount = aggregator.ingest(cisaKevPayload);
    assert.equal(cisaCount, 1);

    // 2. STIX 2.1 bundle format
    const stixBundle = {
      type: 'bundle',
      objects: [
        {
          id: 'indicator--uuid-1',
          type: 'indicator',
          name: 'CVE-2026-7777 Exploit Signature',
          description: 'Observed attack on package lodash with prototype pollution',
          confidence: 90,
          created: '2026-11-02T10:00:00.000Z'
        }
      ]
    };
    const stixCount = aggregator.ingest(stixBundle);
    assert.equal(stixCount, 1);
    assert.equal(aggregator.count, 2);

    // 3. Query
    const fastifyThreats = aggregator.query({ package: 'fastify' });
    assert.equal(fastifyThreats.length, 1);
    assert.equal(fastifyThreats[0].cveId, 'CVE-2026-5555');
    assert.equal(fastifyThreats[0].isExploitedInWild, true);
  });

  await t.test('ExploitGraph: nodes, edges, blast radius, and Mermaid diagram export', () => {
    const graph = new ExploitGraph();

    graph.addNode('ep_0', 'ENTRY_POINT', 'Route: /api/upload');
    graph.addNode('pkg_0', 'DEPENDENCY', 'multer@1.4.4');
    graph.addNode('sink_0', 'AST_SINK', 'Sink: fs.writeFile');

    graph.addEdge('ep_0', 'pkg_0', 'calls');
    graph.addEdge('pkg_0', 'sink_0', 'writes');

    const blast = graph.computeBlastRadius('ep_0');
    assert.equal(blast.reachableCount, 3);
    assert.equal(blast.affectedPaths.length, 1);

    const mermaid = graph.toMermaid();
    assert.ok(mermaid.startsWith('graph TD'));
    assert.ok(mermaid.includes('Route: /api/upload'));
    assert.ok(mermaid.includes('multer@1.4.4'));
  });

  await t.test('QuarantineReceipt: cryptographic proof and tamper verification', () => {
    const receipt = new QuarantineReceipt({
      cveId: 'CVE-2026-9000',
      affectedPackage: 'vulnerable-core',
      quarantineType: 'AST_WRAPPER_GUARD',
      unifiedDiff: '--- a/file.js\n+++ b/file.js\n',
      status: QuarantineStatus.APPLIED
    });

    assert.ok(receipt.receiptId.startsWith('q-rcpt-'));
    assert.equal(receipt.verify(), true);

    // Tamper test
    receipt.status = QuarantineStatus.FAILED;
    assert.equal(receipt.verify(), false);
  });

  await t.test('ThreatQuarantineEngine: patch synthesis, in-memory apply and safe reversion', () => {
    const engine = new ThreatQuarantineEngine();
    const sourceCode = [
      'function executeCommand(input) {',
      '  const result = exec(input);',
      '  return result;',
      '}'
    ].join('\n');

    const receipt = engine.synthesizeQuarantinePatch(
      { cveId: 'CVE-2026-9999', affectedPackage: 'cmd-helper' },
      sourceCode
    );

    assert.equal(receipt.status, QuarantineStatus.APPLIED);
    assert.ok(receipt.unifiedDiff.includes('// [QUARANTINE_GUARD] Proactive Zero-Day Circuit Breaker'));
    assert.equal(receipt.verify(), true);

    // Apply
    const patchedCode = engine.applyQuarantine(receipt, sourceCode);
    assert.ok(patchedCode.includes('// [QUARANTINE_GUARD]'));

    // Revert
    const revertedCode = engine.revertQuarantine(receipt, patchedCode);
    assert.equal(receipt.status, QuarantineStatus.REVERTED);
    assert.ok(!revertedCode.includes('[QUARANTINE_GUARD]'));
  });

  await t.test('JsTsScanner integration: threat feed ingestion, exploit graph and quarantine synthesis', () => {
    const scanner = new JsTsScanner();

    const ingested = scanner.ingestThreatFeed([
      {
        cveId: 'CVE-2026-1010',
        package: { name: 'axios' },
        severity: 'CRITICAL',
        cvssScore: 9.8,
        isExploitedInWild: true
      }
    ], ThreatSourceType.CUSTOM_INTEL);
    assert.equal(ingested, 1);

    const graph = scanner.buildExploitGraph({
      dependencies: { axios: '1.6.0' },
      astSinks: [{ callee: 'axios.get', file: 'client.js', line: 12 }]
    });

    const mermaid = graph.toMermaid();
    assert.ok(mermaid.includes('axios@1.6.0'));

    const receipt = scanner.synthesizeQuarantinePatch(
      { cveId: 'CVE-2026-1010', affectedPackage: 'axios' },
      'const res = exec(param);'
    );
    assert.ok(receipt.receiptId.startsWith('q-rcpt-'));
    assert.equal(receipt.verify(), true);
  });
});
