// Role: Unit Test Suite for Markdown & SARIF Reporters
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { MarkdownReporter } from '../src/reporter/markdown_reporter.mjs';
import { JsonReporter } from '../src/reporter/json_reporter.mjs';
import { Finding } from '../src/rules/base_rule.mjs';

describe('Security Reporters Validation', () => {
  const dummyFinding = new Finding({
    ruleId: 'JS-SEC-001',
    ruleName: 'Prototype Pollution & SSPI',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-1321',
    owasp2026: 'A08:2026',
    message: 'Prototype Pollution test finding',
    filename: 'test.js',
    line: 10,
    column: 5,
    snippet: 'target[k1][k2] = val;',
    taintTrace: ['req.body', 'target[k1][k2]']
  });

  it('generates valid Markdown report with severity table and snippet', () => {
    const md = MarkdownReporter.generate({
      sastFindings: [dummyFinding],
      scaFindings: [],
      targetPath: '/app',
      durationMs: 42
    });

    assert.ok(md.includes('# 🛡️ Executive Security Audit Report'));
    assert.ok(md.includes('JS-SEC-001'));
    assert.ok(md.includes('CRITICAL'));
    assert.ok(md.includes('CWE-1321'));
    assert.ok(md.includes('target[k1][k2] = val;'));
  });

  it('generates valid OASIS SARIF 2.1.0 output', () => {
    const sarifStr = JsonReporter.generateSarif({
      sastFindings: [dummyFinding],
      scaFindings: [],
      targetPath: '/app'
    });

    const parsed = JSON.parse(sarifStr);
    assert.strictEqual(parsed.version, '2.1.0');
    assert.ok(parsed.runs.length > 0);
    assert.strictEqual(parsed.runs[0].tool.driver.name, 'js-ts-vulncore');
    assert.strictEqual(parsed.runs[0].results.length, 1);
    assert.strictEqual(parsed.runs[0].results[0].ruleId, 'JS-SEC-001');
    assert.strictEqual(parsed.runs[0].results[0].level, 'error');
  });

  it('generates machine-readable JSON telemetry', () => {
    const jsonStr = JsonReporter.generateJson({
      sastFindings: [dummyFinding],
      scaFindings: [],
      targetPath: '/app',
      durationMs: 42
    });

    const parsed = JSON.parse(jsonStr);
    assert.strictEqual(parsed.scanner, 'js-ts-vulncore');
    assert.strictEqual(parsed.summary.totalFindings, 1);
    assert.strictEqual(parsed.summary.counts.CRITICAL, 1);
    assert.strictEqual(parsed.summary.passed, false);
  });
});
