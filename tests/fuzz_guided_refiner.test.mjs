// Role: Test Suite for Autonomous Zero-Regression Fuzz-Guided AST Patch Refinement Engine
// Flow: Test Refinement Lifecycle -> Micro-VM Fuzzing -> SMT Exploit UNSAT -> Benign Regression Gate -> Cryptographic Receipt
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; deterministic assertions

import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {
  PatchRefinementStatus,
  RefinementIterationReceipt,
  RefinedPatchReceipt,
  FuzzGuidedPatchRefiner,
  JsTsScanner,
  Finding
} from '../src/index.mjs';

describe('M3.4-C: Autonomous Zero-Regression Fuzz-Guided AST Patch Refinement Suite', () => {
  it('PatchRefinementStatus: exports immutable lifecycle enum states', () => {
    assert.strictEqual(PatchRefinementStatus.CONVERGED, 'CONVERGED');
    assert.strictEqual(PatchRefinementStatus.REJECTED, 'REJECTED');
    assert.strictEqual(PatchRefinementStatus.MUTATED, 'MUTATED');
    assert.strictEqual(PatchRefinementStatus.EXHAUSTED, 'EXHAUSTED');
    assert.throws(() => {
      PatchRefinementStatus.CONVERGED = 'NEW_STATUS';
    });
  });

  it('RefinementIterationReceipt & RefinedPatchReceipt: verify cryptographic hashing and report formatting', () => {
    const iterReceipt = new RefinementIterationReceipt({
      iteration: 1,
      candidatePatch: '--- a/inline.js\n+++ b/inline.js\n',
      counterexample: null,
      fuzzStatus: 'RESILIENT',
      smtProofStatus: 'UNSAT',
      syntaxValid: true,
      regressionDetected: false,
      confidenceScore: 0.95,
      durationMs: 12.5,
      mutationStrategy: 'BASELINE_DIFF_REMEDIATION'
    });

    const iterJson = iterReceipt.toJSON();
    assert.strictEqual(iterJson.iteration, 1);
    assert.strictEqual(iterJson.fuzzStatus, 'RESILIENT');
    assert.strictEqual(iterJson.confidenceScore, 0.95);

    const refinedReceipt = new RefinedPatchReceipt({
      targetFile: 'src/handler.js',
      findingId: 'JS-SEC-001',
      status: PatchRefinementStatus.CONVERGED,
      totalIterations: 2,
      originalDigest: 'a'.repeat(64),
      patchedDigest: 'b'.repeat(64),
      diffUnified: '--- a/src/handler.js\n+++ b/src/handler.js\n@@ -1,1 +1,3 @@',
      counterexamplesMitigated: [{ constructor: { prototype: { vulncore_polluted: true } } }],
      zeroRegressionProven: true,
      smtUnsatProven: true,
      iterations: [iterReceipt],
      confidenceScore: 1.0
    });

    assert.strictEqual(typeof refinedReceipt.receiptId, 'string');
    assert.strictEqual(refinedReceipt.receiptId.startsWith('REFINE-RECEIPT-'), true);
    assert.strictEqual(typeof refinedReceipt.sha256Signature, 'string');
    assert.strictEqual(refinedReceipt.sha256Signature.length, 64);
    assert.strictEqual(refinedReceipt.zeroRegressionProven, true);
    assert.strictEqual(refinedReceipt.smtUnsatProven, true);

    const report = refinedReceipt.formatReport();
    assert.strictEqual(report.includes('Autonomous Fuzz-Guided AST Patch Refinement Report'), true);
    assert.strictEqual(report.includes('CONVERGED'), true);
    assert.strictEqual(report.includes('JS-SEC-001'), true);

    const json = refinedReceipt.toJSON();
    assert.strictEqual(json.status, 'CONVERGED');
    assert.strictEqual(json.counterexamplesMitigated.length, 1);
  });

  it('FuzzGuidedPatchRefiner: refines Prototype Pollution (JS-SEC-001) with closed-loop fuzzing & SMT proof', async () => {
    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner, maxIterations: 4 });

    const vulnerableSource = `
function mergeProfile(target, input) {
  for (const key in input) {
    target[key] = input[key];
  }
  return target;
}
    `.trim();

    const finding = new Finding({
      ruleId: 'JS-SEC-001',
      ruleName: 'Prototype Pollution',
      severity: 'HIGH',
      cvssScore: 7.5,
      filename: 'inline.js',
      line: 3,
      column: 5,
      snippet: '    target[key] = input[key];'
    });

    const receipt = await refiner.refinePatch(vulnerableSource, finding, {
      filePath: 'test/profile.js'
    });

    assert.strictEqual(receipt.status, PatchRefinementStatus.CONVERGED);
    assert.strictEqual(receipt.zeroRegressionProven, true);
    assert.strictEqual(receipt.smtUnsatProven, true);
    assert.strictEqual(receipt.confidenceScore >= 0.9, true);
    assert.strictEqual(receipt.totalIterations >= 1, true);
    assert.strictEqual(typeof receipt.diffUnified, 'string');
    assert.strictEqual(receipt.diffUnified.includes('__proto__'), true);

    // Verify patched source contains guarded prototype checks
    assert.strictEqual(
      receipt.patchedSource.includes('__proto__') || receipt.patchedSource.includes('constructor'),
      true
    );
  });

  it('FuzzGuidedPatchRefiner: mitigates evasions via multi-iteration adaptive mutation', async () => {
    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner, maxIterations: 5 });

    const vulnerableCode = `
function updateConfig(target, key, val) {
  target[key] = val;
  return target;
}
    `.trim();

    const finding = new Finding({
      ruleId: 'JS-SEC-001',
      ruleName: 'Prototype Pollution',
      severity: 'HIGH',
      cvssScore: 7.5,
      filename: 'config.js',
      line: 2,
      column: 3,
      snippet: '  target[key] = val;'
    });

    // Provide custom mutation payloads that probe constructor prototype evasions
    const customMutationPayloads = [
      { constructor: { prototype: { vulncore_polluted: true } } },
      JSON.parse('{"__proto__": {"vulncore_polluted": true}}')
    ];

    const receipt = await refiner.refinePatch(vulnerableCode, finding, {
      filePath: 'config.js',
      customMutationPayloads
    });

    assert.strictEqual(receipt.status, PatchRefinementStatus.CONVERGED);
    assert.strictEqual(receipt.zeroRegressionProven, true);
    assert.strictEqual(receipt.smtUnsatProven, true);
    assert.strictEqual(receipt.iterations.length >= 1, true);
  });

  it('FuzzGuidedPatchRefiner: refines Command Injection (JS-SEC-003) with safe parameterization & zero regression', async () => {
    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner, maxIterations: 3 });

    const vulnerableCode = `
const { exec } = require('child_process');
function pingHost(host) {
  exec('ping -c 4 ' + host, (err, stdout) => {
    console.log(stdout);
  });
}
    `.trim();

    const finding = new Finding({
      ruleId: 'JS-SEC-003',
      ruleName: 'Command Injection',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      filename: 'ping.js',
      line: 3,
      column: 3,
      snippet: "  exec('ping -c 4 ' + host, (err, stdout) => {"
    });

    const receipt = await refiner.refinePatch(vulnerableCode, finding, {
      filePath: 'ping.js'
    });

    assert.strictEqual(receipt.status, PatchRefinementStatus.CONVERGED);
    assert.strictEqual(receipt.zeroRegressionProven, true);
    assert.strictEqual(receipt.smtUnsatProven, true);
    assert.strictEqual(receipt.patchedSource.includes('execFile'), true);
  });

  it('FuzzGuidedPatchRefiner: refines Path Traversal (JS-SEC-005) with basename containment', async () => {
    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner, maxIterations: 3 });

    const vulnerableCode = `
const fs = require('fs');
const path = require('path');
function serveUserFile(userInput) {
  const file = path.join('/var/data', userInput.filename);
  return fs.readFileSync(file);
}
    `.trim();

    const finding = new Finding({
      ruleId: 'JS-SEC-005',
      ruleName: 'Path Traversal',
      severity: 'HIGH',
      cvssScore: 7.5,
      filename: 'serve.js',
      line: 4,
      column: 3,
      snippet: "  const file = path.join('/var/data', userInput.filename);"
    });

    const receipt = await refiner.refinePatch(vulnerableCode, finding, {
      filePath: 'serve.js'
    });

    assert.strictEqual(receipt.status, PatchRefinementStatus.CONVERGED);
    assert.strictEqual(receipt.zeroRegressionProven, true);
    assert.strictEqual(receipt.smtUnsatProven, true);
    assert.strictEqual(receipt.patchedSource.includes('path.basename'), true);
  });

  it('FuzzGuidedPatchRefiner: refines DOM XSS (JS-SEC-002) with textContent replacement', async () => {
    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner, maxIterations: 3 });

    const vulnerableCode = `
function renderUserGreeting(elem, userInput) {
  elem.innerHTML = userInput;
}
    `.trim();

    const finding = new Finding({
      ruleId: 'JS-SEC-002',
      ruleName: 'DOM XSS',
      severity: 'HIGH',
      cvssScore: 7.5,
      filename: 'dom.js',
      line: 2,
      column: 3,
      snippet: '  elem.innerHTML = userInput;'
    });

    const receipt = await refiner.refinePatch(vulnerableCode, finding, {
      filePath: 'dom.js'
    });

    assert.strictEqual(receipt.status, PatchRefinementStatus.CONVERGED);
    assert.strictEqual(receipt.patchedSource.includes('.textContent ='), true);
    assert.strictEqual(receipt.zeroRegressionProven, true);
  });

  it('FuzzGuidedPatchRefiner: refineFilePatches runs full file workflow and in-place patch', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-refine-'));
    const tmpFile = path.join(tmpDir, 'service.js');

    const sampleCode = `
function handleData(target, key1, key2, val) {
  target[key1][key2] = val;
  return target;
}
    `.trim();

    fs.writeFileSync(tmpFile, sampleCode, 'utf8');

    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner });

    const result = await refiner.refineFilePatches(tmpFile, {
      inPlace: true
    });

    assert.strictEqual(result.totalFindings >= 1, true);
    assert.strictEqual(result.convergedCount >= 1, true);
    assert.strictEqual(result.allConverged, true);
    assert.strictEqual(typeof result.diffUnified, 'string');
    assert.strictEqual(result.diffUnified.length > 0, true);

    // Verify file on disk was patched in-place
    const updatedContent = fs.readFileSync(tmpFile, 'utf8');
    assert.strictEqual(
      updatedContent.includes('__proto__') || updatedContent.includes('constructor'),
      true
    );

    // Clean up
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('FuzzGuidedPatchRefiner: refineFilePatches gracefully handles already clean file', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-clean-'));
    const tmpFile = path.join(tmpDir, 'clean.js');

    const cleanCode = `
function addNumbers(a, b) {
  return a + b;
}
    `.trim();

    fs.writeFileSync(tmpFile, cleanCode, 'utf8');

    const scanner = new JsTsScanner();
    const refiner = new FuzzGuidedPatchRefiner({ scanner });

    const result = await refiner.refineFilePatches(tmpFile);

    assert.strictEqual(result.totalFindings, 0);
    assert.strictEqual(result.convergedCount, 0);
    assert.strictEqual(result.allConverged, true);
    assert.strictEqual(result.receipts.length, 1);
    assert.strictEqual(result.receipts[0].status, PatchRefinementStatus.CONVERGED);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('FuzzGuidedPatchRefiner: rejects invalid finding metadata gracefully', async () => {
    const refiner = new FuzzGuidedPatchRefiner();
    const receipt = await refiner.refinePatch('const x = 1;', null);

    assert.strictEqual(receipt.status, PatchRefinementStatus.REJECTED);
    assert.strictEqual(receipt.totalIterations, 0);
    assert.strictEqual(receipt.zeroRegressionProven, false);
    assert.strictEqual(receipt.smtUnsatProven, false);
  });
});
