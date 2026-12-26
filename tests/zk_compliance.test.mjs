// Role: Test Suite for Zero-Knowledge Compliance Engine & Binary Merkle Trees
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {
  MerkleTree,
  ZkComplianceEngine,
  COMPLIANCE_STANDARDS,
  JsTsScanner
} from '../src/index.mjs';

describe('Zero-Knowledge Compliance & Merkle Tree Suite', () => {
  const tmpDir = path.join(os.tmpdir(), `vulncore-zk-test-${Date.now()}`);

  it('MerkleTree: builds deterministic binary tree and verifies audit proofs', () => {
    const leaves = [
      crypto.createHash('sha256').update('file1').digest('hex'),
      crypto.createHash('sha256').update('file2').digest('hex'),
      crypto.createHash('sha256').update('file3').digest('hex')
    ];

    const tree = new MerkleTree(leaves);
    const root = tree.getRoot();

    assert.strictEqual(typeof root, 'string');
    assert.strictEqual(root.length, 64);

    // Verify proof for leaf index 0
    const proof0 = tree.getProof(0);
    assert.strictEqual(MerkleTree.verify(leaves[0], proof0, root), true);

    // Verify proof for leaf index 2
    const proof2 = tree.getProof(2);
    assert.strictEqual(MerkleTree.verify(leaves[2], proof2, root), true);

    // Tampered leaf hash must fail verification
    const tamperedLeaf = crypto.createHash('sha256').update('evil').digest('hex');
    assert.strictEqual(MerkleTree.verify(tamperedLeaf, proof0, root), false);

    // Tampered root must fail verification
    const fakeRoot = '0'.repeat(64);
    assert.strictEqual(MerkleTree.verify(leaves[0], proof0, fakeRoot), false);
  });

  it('MerkleTree: handles empty leaves gracefully', () => {
    const emptyTree = new MerkleTree([]);
    const root = emptyTree.getRoot();
    assert.strictEqual(root.length, 64);
    assert.deepStrictEqual(emptyTree.getProof(0), []);
  });

  it('generates NIZK compliance proof for a clean codebase and verifies successfully', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'service.js'), 'export function compute() { return 100; }\n', 'utf8');

    const engine = new ZkComplianceEngine();
    const proof = await engine.generateProof(tmpDir, {
      standards: ['OWASP-2026', 'PCI-DSS-4.0', 'SOC2-TYPE-II', 'ISO-27001']
    });

    // Structure assertions
    assert.strictEqual(proof.protocol, 'FiatShamir-Merkle-NIZK');
    assert.strictEqual(proof.proofVersion, '1.0.0-zk-compliance');
    assert.ok(proof.publicInputs);
    assert.strictEqual(proof.publicInputs.fileCount, 1);
    assert.strictEqual(proof.publicInputs.compliancePassed, true);
    assert.strictEqual(proof.challenge.length, 64);
    assert.ok(proof.commitments.length >= 12);
    assert.ok(proof.responses.length >= 12);

    // Zero-knowledge verification: zero code or path leakage in public inputs
    const proofStr = JSON.stringify(proof);
    assert.strictEqual(proofStr.includes('compute()'), false, 'Source code must NOT be leaked in proof');
    assert.strictEqual(proofStr.includes('service.js'), false, 'File paths must NOT be leaked in proof');

    // Public verification
    const verifyResult = ZkComplianceEngine.verifyProof(proof);
    assert.strictEqual(verifyResult.valid, true);
    assert.strictEqual(verifyResult.compliancePassed, true);
    assert.strictEqual(verifyResult.standards.length, 4);
    assert.strictEqual(verifyResult.merkleRoot, proof.publicInputs.codebaseMerkleRoot);

    // Format verification report
    const report = ZkComplianceEngine.formatVerificationReport(verifyResult);
    assert.ok(report.includes('Zero-Knowledge Compliance Verification Report'));
    assert.ok(report.includes('FULLY COMPLIANT'));
  });

  it('detects tampering and rejects invalid proof', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const engine = new ZkComplianceEngine();
    const proof = await engine.generateProof(tmpDir);

    // Case 1: Tampered Fiat-Shamir challenge
    const tamperedProof = JSON.parse(JSON.stringify(proof));
    tamperedProof.challenge = 'a'.repeat(64);
    const res1 = ZkComplianceEngine.verifyProof(tamperedProof);
    assert.strictEqual(res1.valid, false);
    assert.ok(res1.reason.includes('Fiat-Shamir challenge verification failed'));

    // Case 2: Tampered commitment
    const tamperedProof2 = JSON.parse(JSON.stringify(proof));
    tamperedProof2.commitments[0].commitment = 'b'.repeat(64);
    const res2 = ZkComplianceEngine.verifyProof(tamperedProof2);
    assert.strictEqual(res2.valid, false);

    // Case 3: Tampered response vector
    const tamperedProof3 = JSON.parse(JSON.stringify(proof));
    tamperedProof3.responses[0].response = 'c'.repeat(64);
    const res3 = ZkComplianceEngine.verifyProof(tamperedProof3);
    assert.strictEqual(res3.valid, false);

    // Case 4: Invalid Merkle Root format
    const tamperedProof4 = JSON.parse(JSON.stringify(proof));
    tamperedProof4.publicInputs.codebaseMerkleRoot = 'not-a-hash';
    const res4 = ZkComplianceEngine.verifyProof(tamperedProof4);
    assert.strictEqual(res4.valid, false);
    assert.ok(res4.reason.includes('Invalid codebase Merkle root format'));
  });

  it('generates non-compliant proof when security vulnerability exists in codebase', async () => {
    const vulnDir = path.join(tmpDir, 'vuln_zk_dir');
    fs.mkdirSync(vulnDir, { recursive: true });
    fs.writeFileSync(
      path.join(vulnDir, 'eval_app.js'),
      `const { exec } = require('child_process');\nfunction ping(req, res) { const h = req.query.h; exec('ping ' + h); }\n`,
      'utf8'
    );

    const engine = new ZkComplianceEngine();
    const proof = await engine.generateProof(vulnDir, {
      standards: ['OWASP-2026', 'PCI-DSS-4.0']
    });

    assert.strictEqual(proof.publicInputs.compliancePassed, false);

    const verifyResult = ZkComplianceEngine.verifyProof(proof);
    // Cryptographically valid witness computation, but compliance status is false
    assert.strictEqual(verifyResult.valid, true);
    assert.strictEqual(verifyResult.compliancePassed, false);
  });

  it('integrates with JsTsScanner.prototype.generateZkProof and verifyZkProof', async () => {
    const scanner = new JsTsScanner();
    const proof = await scanner.generateZkProof(tmpDir, {
      standards: ['SOC2-TYPE-II']
    });

    assert.ok(proof.proofHash);
    const verification = scanner.verifyZkProof(proof);
    assert.strictEqual(verification.valid, true);
  });
});
