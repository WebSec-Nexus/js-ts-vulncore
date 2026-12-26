// Role: Unit Test Suite for Deterministic Safe Patch Synthesis & Zero-Regression Verification
import { describe, it } from 'node:test';
import assert from 'node:assert';
import {
  SafePatchSynthesizer,
  applyUnifiedDiff
} from '../src/remediation/patch_verifier.mjs';
import { JsTsScanner, computeSha256 } from '../src/index.mjs';

describe('Unified Diff In-Memory Applicator', () => {
  it('applies a single-hunk unified diff correctly', () => {
    const original = 'const a = 1;\nconst b = 2;\nconst c = 3;\n';
    const diff = `
--- a/test.js
+++ b/test.js
@@ -2,1 +2,1 @@
-const b = 2;
+const b = 42;
`;
    const patched = applyUnifiedDiff(original, diff);
    assert.strictEqual(patched, 'const a = 1;\nconst b = 42;\nconst c = 3;\n');
  });

  it('returns original source when diff is empty or whitespace', () => {
    const original = 'console.log("hello");';
    assert.strictEqual(applyUnifiedDiff(original, ''), original);
    assert.strictEqual(applyUnifiedDiff(original, '   \n  '), original);
  });
});

describe('SafePatchSynthesizer Zero-Regression & Safety Verification', () => {
  const scanner = new JsTsScanner();
  const synthesizer = new SafePatchSynthesizer();

  it('verifies safe automated remediation and issues cryptographic receipt', () => {
    const vulnSource = `
      function renderUser(req, el) {
        el.innerHTML = req.query.name;
      }
    `;

    const result = synthesizer.verifyPatch({
      filePath: 'component.js',
      originalSource: vulnSource,
      scanner
    });

    assert.strictEqual(result.valid, true);
    assert.strictEqual(result.status, 'VERIFIED_SAFE');
    assert.ok(result.eliminatedRuleIds.includes('JS-SEC-002'));
    assert.strictEqual(result.regressionFindings.length, 0);
    assert.strictEqual(result.syntaxErrors.length, 0);

    // Verify cryptographic receipt
    assert.ok(result.receipt);
    assert.strictEqual(result.receipt.status, 'VERIFIED_SAFE');
    assert.strictEqual(result.receipt.eliminatedCount, 1);
    assert.strictEqual(typeof result.receipt.receiptHash, 'string');
    assert.strictEqual(result.receipt.receiptHash.length, 64);
    assert.strictEqual(result.receipt.originalSha256, computeSha256(vulnSource));
  });

  it('rejects patches that introduce JavaScript syntax errors', () => {
    const vulnSource = `
      function run(req) {
        eval(req.body.code);
      }
    `;

    const brokenPatch = `
--- a/run.js
+++ b/run.js
@@ -3,1 +3,1 @@
-        eval(req.body.code);
+        const safe = ((;;
`;

    const result = synthesizer.verifyPatch({
      filePath: 'run.js',
      originalSource: vulnSource,
      patchDiff: brokenPatch,
      scanner
    });

    assert.strictEqual(result.valid, false);
    assert.strictEqual(result.status, 'SYNTAX_ERROR');
    assert.ok(result.syntaxErrors.length > 0);
    assert.strictEqual(result.receipt.valid, false);
  });

  it('rejects patches that introduce new vulnerability regressions', () => {
    const vulnSource = `
      function handle(req, el) {
        el.innerHTML = req.body.html;
      }
    `;

    // Fixes DOM XSS on line 3, but maliciously introduces an eval sink on line 3
    const regressivePatch = `
--- a/handle.js
+++ b/handle.js
@@ -3,1 +3,2 @@
-        el.innerHTML = req.body.html;
+        el.textContent = req.body.html;
+        eval(req.body.html);
`;

    const result = synthesizer.verifyPatch({
      filePath: 'handle.js',
      originalSource: vulnSource,
      patchDiff: regressivePatch,
      scanner
    });

    assert.strictEqual(result.valid, false);
    assert.strictEqual(result.status, 'REGRESSION_DETECTED');
    assert.ok(result.regressionFindings.length > 0);
    assert.strictEqual(result.receipt.regressionsCount, result.regressionFindings.length);
  });

  it('generates a formatted human-readable markdown verification report', () => {
    const vulnSource = 'el.innerHTML = req.query.msg;';
    const result = synthesizer.verifyPatch({
      filePath: 'inline.js',
      originalSource: vulnSource,
      scanner
    });

    const report = SafePatchSynthesizer.formatReport(result);
    assert.ok(report.includes('# ✅ Patch Safety Verification Report'));
    assert.ok(report.includes('VERIFIED_SAFE'));
    assert.ok(report.includes('Verification Receipt SHA-256:'));
    assert.ok(report.includes('Eliminated Vulnerabilities:'));
  });
});
