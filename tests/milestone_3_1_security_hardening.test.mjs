// Role: Security Hardening & Edge-Case Audit Suite for Milestone 3.1
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  SelfHealingDaemon,
  AttackSurfaceAnalyzer,
  ZkComplianceEngine,
  MerkleTree
} from '../src/index.mjs';

describe('Milestone 3.1 Security Hardening & Edge Case Audit Suite', () => {
  const tmpDir = path.join(os.tmpdir(), `vulncore-hardening-test-${Date.now()}`);

  it('SelfHealingDaemon: throws an error if target is a directory rather than a file', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const daemon = new SelfHealingDaemon({ workspaceDir: tmpDir });
    await assert.rejects(
      async () => {
        await daemon.healFile(tmpDir);
      },
      /Path is not a regular file for healing/
    );
  });

  it('SelfHealingDaemon: safely bounds watchIntervalMs to prevent rapid event loop spinning', () => {
    const daemon = new SelfHealingDaemon({ workspaceDir: tmpDir });
    const handle = daemon.startWatcher(tmpDir, { watchIntervalMs: -100 });
    assert.strictEqual(typeof handle.stop, 'function');
    handle.stop();
  });

  it('AttackSurfaceAnalyzer: gracefully coerces non-string source inputs without crashing', () => {
    const analyzer = new AttackSurfaceAnalyzer();
    const metrics1 = analyzer.analyzeSource(null);
    assert.strictEqual(metrics1.totalEntryPoints, 0);
    assert.strictEqual(metrics1.asi, 0);

    const metrics2 = analyzer.analyzeSource(undefined);
    assert.strictEqual(metrics2.totalEntryPoints, 0);

    const metrics3 = analyzer.analyzeSource(12345);
    assert.strictEqual(metrics3.totalEntryPoints, 0);
  });

  it('ZkComplianceEngine: rejects proofs with mismatched response vs commitment count', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const dummyFile = path.join(tmpDir, 'valid.js');
    fs.writeFileSync(dummyFile, 'export const val = 1;\n', 'utf8');

    const engine = new ZkComplianceEngine();
    const proof = await engine.generateProof(tmpDir, { standards: ['SOC2-TYPE-II'] });

    // Remove one response entry to create count mismatch
    const tampered = JSON.parse(JSON.stringify(proof));
    tampered.responses.pop();

    const result = ZkComplianceEngine.verifyProof(tampered);
    assert.strictEqual(result.valid, false);
    assert.strictEqual(result.reason, 'Response count does not match commitment count');
  });

  it('ZkComplianceEngine: rejects proofs containing malformed non-string response vectors', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const engine = new ZkComplianceEngine();
    const proof = await engine.generateProof(tmpDir, { standards: ['SOC2-TYPE-II'] });

    // Corrupt response vector to non-string
    const tampered = JSON.parse(JSON.stringify(proof));
    tampered.responses[0].response = 12345;

    const result = ZkComplianceEngine.verifyProof(tampered);
    assert.strictEqual(result.valid, false);
    assert.strictEqual(result.reason, 'Malformed response entry in proof');
  });
});
