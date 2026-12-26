// Role: Comprehensive Test Suite for 12 Core Security Rules
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JsTsScanner } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');
const SAFE_DIR = path.join(__dirname, 'fixtures', 'safe');

describe('12 Core Security Rules Validation', () => {
  const scanner = new JsTsScanner();

  it('detects JS-SEC-001 Prototype Pollution in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '01_prototype_pollution.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0, 'Expected findings in 01_prototype_pollution.js');
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-001'));
  });

  it('detects JS-SEC-002 DOM XSS in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '02_dom_xss.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-002'));
  });

  it('detects JS-SEC-003 Command Injection in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '03_command_injection.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-003'));
  });

  it('detects JS-SEC-004 ReDoS in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '04_redos.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-004'));
  });

  it('detects JS-SEC-005 Path Traversal in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '05_path_traversal.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-005'));
  });

  it('detects JS-SEC-006 SSRF in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '06_ssrf.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-006'));
  });

  it('detects JS-SEC-007 NoSQL Injection in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '07_nosql_injection.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-007'));
  });

  it('detects JS-SEC-008 Unsafe Deserialization in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '08_unsafe_deserialization.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-008'));
  });

  it('detects JS-SEC-009 Hardcoded Secrets in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '09_hardcoded_secrets.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-009'));
  });

  it('detects JS-SEC-010 CORS & PostMessage in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '10_cors_postmessage.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-010'));
  });

  it('detects JS-SEC-011 Weak Crypto in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '11_weak_crypto.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-011'));
  });

  it('detects JS-SEC-012 Open Redirect in vulnerable fixture', () => {
    const file = path.join(VULN_DIR, '12_open_redirect.js');
    const findings = scanner.scanFile(file);
    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-012'));
  });

  it('detects ReDoS in constructor new RegExp instantiation', () => {
    const code = 'const r = new RegExp("([a-zA-Z0-9]+)+$");';
    const findings = scanner.scanCode(code, 'dynamic_regex.js');
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-004'), 'Expected JS-SEC-004 finding on new RegExp');
  });

  it('detects Code Injection in constructor new Function instantiation', () => {
    const code = 'const fn = new Function("a", req.query.code);';
    const findings = scanner.scanCode(code, 'dynamic_function.js');
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-003'), 'Expected JS-SEC-003 finding on new Function');
  });

  it('detects Open Redirect with tainted URL flowing through ternary expression', () => {
    const code = 'const target = isValid ? "/home" : req.query.target; res.redirect(target);';
    const findings = scanner.scanCode(code, 'ternary_redirect.js');
    assert.ok(findings.some((f) => f.ruleId === 'JS-SEC-012'), 'Expected JS-SEC-012 finding on ternary redirect');
  });

  it('produces 0 false positives across all 12 safe fixtures', () => {
    const safeFiles = fs.readdirSync(SAFE_DIR).filter((f) => f.endsWith('.js'));
    assert.strictEqual(safeFiles.length, 12, 'Expected 12 safe fixture files');

    for (const sf of safeFiles) {
      const fullPath = path.join(SAFE_DIR, sf);
      const findings = scanner.scanFile(fullPath);
      assert.strictEqual(findings.length, 0, `Expected 0 findings in safe fixture ${sf}, got ${findings.length}`);
    }
  });
});
