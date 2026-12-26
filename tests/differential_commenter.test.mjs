// Role: Unit & Integration Tests for SARIF Differential PR Commenter & Gating Gate
// Flow: Fingerprint Stability -> Baseline vs Head Diffing -> Safe Patch Attachment -> Markdown Comment Synthesis -> Severity Gating
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; Node test runner

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { SarifDifferentialCommenter } from '../src/ci/differential_commenter.mjs';

describe('SarifDifferentialCommenter Fingerprinting & Diffing Engine', () => {
  const commenter = new SarifDifferentialCommenter({
    rootDir: path.resolve('tests/fixtures')
  });

  test('computes stable fingerprints resilient to line shifts and line number prefixes', () => {
    const finding1 = {
      ruleId: 'JS-SEC-003',
      filename: 'vulnerable/03_command_injection.js',
      line: 3,
      snippet: '  3 | exec(untrusted_cmd);'
    };

    const findingShifted = {
      ruleId: 'JS-SEC-003',
      filename: 'vulnerable/03_command_injection.js',
      line: 18, // Shifted down by 15 lines due to insertions above
      snippet: ' 18 | exec(untrusted_cmd);'
    };

    const fp1 = commenter.computeFingerprint(finding1);
    const fp2 = commenter.computeFingerprint(findingShifted);

    assert.equal(fp1, fp2, 'Fingerprints must match despite line shifts');
  });

  test('categorizes new, fixed, and existing findings between baseline and head', () => {
    const baseline = [
      {
        ruleId: 'JS-SEC-001',
        filename: 'vulnerable/01_prototype_pollution.js',
        line: 3,
        severity: 'CRITICAL',
        snippet: 'target[k1][k2] = val;'
      },
      {
        ruleId: 'JS-SEC-002',
        filename: 'vulnerable/02_dom_xss.js',
        line: 4,
        severity: 'HIGH',
        snippet: 'element.innerHTML = payload;'
      }
    ];

    const head = [
      // 01_prototype_pollution is kept (existing)
      {
        ruleId: 'JS-SEC-001',
        filename: 'vulnerable/01_prototype_pollution.js',
        line: 3,
        severity: 'CRITICAL',
        snippet: 'target[k1][k2] = val;'
      },
      // 02_dom_xss is missing from head (fixed!)
      // 03_command_injection is newly added (new!)
      {
        ruleId: 'JS-SEC-003',
        filename: 'vulnerable/03_command_injection.js',
        line: 5,
        severity: 'CRITICAL',
        snippet: 'child_process.exec(cmd);'
      }
    ];

    const result = commenter.compare(baseline, head);

    assert.equal(result.baselineCount, 2);
    assert.equal(result.headCount, 2);
    assert.equal(result.newFindings.length, 1);
    assert.equal(result.fixedFindings.length, 1);
    assert.equal(result.existingFindings.length, 1);

    assert.equal(result.newFindings[0].ruleId, 'JS-SEC-003');
    assert.equal(result.fixedFindings[0].ruleId, 'JS-SEC-002');
    assert.equal(result.existingFindings[0].ruleId, 'JS-SEC-001');

    // Should block because JS-SEC-003 is CRITICAL >= failOnSeverity=HIGH
    assert.equal(result.shouldBlock, true);
    assert.equal(result.exitCode, 1);
  });

  test('passes gating when new findings are below failOnSeverity threshold', () => {
    const customCommenter = new SarifDifferentialCommenter({
      rootDir: path.resolve('tests/fixtures'),
      failOnSeverity: 'HIGH'
    });

    const baseline = [];
    const head = [
      {
        ruleId: 'JS-SEC-011',
        filename: 'vulnerable/11_weak_crypto.js',
        line: 3,
        severity: 'MEDIUM', // Below HIGH
        snippet: 'crypto.createHash("md5")'
      }
    ];

    const result = customCommenter.compare(baseline, head);
    assert.equal(result.newFindings.length, 1);
    assert.equal(result.blockingFindings.length, 0);
    assert.equal(result.shouldBlock, false);
    assert.equal(result.exitCode, 0);
  });

  test('generates well-formed markdown PR comment with collapsible cards and receipts', () => {
    const diffResult = {
      baselineCount: 1,
      headCount: 2,
      newFindings: [
        {
          ruleId: 'JS-SEC-003',
          name: 'Command Injection',
          severity: 'CRITICAL',
          filename: 'tests/fixtures/vulnerable/03_command_injection.js',
          line: 5,
          cweId: 'CWE-78',
          owasp2026: 'A03:2026',
          cvssScore: 9.8,
          message: 'Potential remote command execution via unescaped shell invocation',
          snippet: 'exec(cmd, callback);',
          patch: {
            diff: '--- a/03_command_injection.js\n+++ b/03_command_injection.js\n@@ -5,1 +5,1 @@\n- exec(cmd);\n+ execFile(cmd);',
            receipt: {
              patchHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
              status: 'VERIFIED_SAFE'
            }
          }
        }
      ],
      fixedFindings: [
        {
          ruleId: 'JS-SEC-002',
          filename: 'tests/fixtures/vulnerable/02_dom_xss.js'
        }
      ],
      existingFindings: [],
      blockingFindings: [{}],
      shouldBlock: true,
      failOnSeverity: 'HIGH'
    };

    const comment = commenter.generateMarkdownComment(diffResult);

    assert.ok(comment.includes('<!-- js-ts-vulncore-pr-comment -->'));
    assert.ok(comment.includes('SECURITY GATE FAILED: PULL REQUEST BLOCKED'));
    assert.ok(comment.includes('Newly Introduced'));
    assert.ok(comment.includes('Remediated in PR'));
    assert.ok(comment.includes('<details open>'));
    assert.ok(comment.includes('JS-SEC-003'));
    assert.ok(comment.includes('Recommended Safe Remediation Diff'));
    assert.ok(comment.includes('Cryptographic Receipt'));
    assert.ok(comment.includes('VERIFIED_SAFE'));
    assert.ok(comment.includes('Remediated in This Pull Request'));
    assert.ok(comment.includes('JS-SEC-002'));
  });

  test('synthesizes verified safe patch automatically when real file is on disk', () => {
    const realFileFinding = {
      ruleId: 'JS-SEC-001',
      filename: 'vulnerable/01_prototype_pollution.js',
      line: 3,
      severity: 'CRITICAL',
      snippet: 'target[key1][key2] = value;'
    };

    const result = commenter.compare([], [realFileFinding]);
    assert.equal(result.newFindings.length, 1);
    const patchedFinding = result.newFindings[0];

    assert.ok(patchedFinding.patch, 'Patch must be synthesized');
    assert.ok(patchedFinding.patch.diff.includes('---'));
    assert.ok(patchedFinding.patch.diff.includes('+++'));
    assert.equal(patchedFinding.patch.receipt.status, 'VERIFIED_SAFE');
    assert.equal(patchedFinding.patch.verified, true);
  });
});
