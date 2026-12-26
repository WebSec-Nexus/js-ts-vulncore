// Role: Test Suite for DiffGenerator & Interactive Remediation Engine
import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DiffGenerator, JsTsScanner, Finding } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');

describe('DiffGenerator Core Remediation Templates', () => {
  const diffGen = new DiffGenerator();
  const scanner = new JsTsScanner();

  it('generates remediation for JS-SEC-001 Prototype Pollution', () => {
    const file = path.join(VULN_DIR, '01_prototype_pollution.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file);
    const pFindings = findings.filter((f) => f.ruleId === 'JS-SEC-001');
    assert.ok(pFindings.length > 0);

    const fix = diffGen.getRemediationFixes(source, pFindings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('__proto__'));
    assert.ok(fix.replacementText.includes('Object.hasOwn'));

    const diff = diffGen.generateUnifiedDiff('01_prototype_pollution.js', source, [pFindings[0]]);
    assert.ok(diff.includes('--- a/01_prototype_pollution.js'));
    assert.ok(diff.includes('+++ b/01_prototype_pollution.js'));
    assert.ok(diff.includes('@@ -'));
    assert.ok(diff.includes('+'));
    assert.ok(diff.includes('-'));
  });

  it('generates remediation for JS-SEC-002 DOM XSS (innerHTML -> textContent)', () => {
    const file = path.join(VULN_DIR, '02_dom_xss.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-002');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('.textContent ='));

    const res = diffGen.applyRemediation(source, findings);
    assert.strictEqual(res.appliedFixes.length, 1);
    assert.ok(res.patchedSource.includes('.textContent ='));
    assert.ok(!res.patchedSource.includes('.innerHTML ='));
  });

  it('generates remediation for JS-SEC-003 Command Injection (exec -> execFile)', () => {
    const file = path.join(VULN_DIR, '03_command_injection.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-003');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('execFile'));

    const res = diffGen.applyRemediation(source, findings);
    assert.ok(res.patchedSource.includes('execFile'));
  });

  it('generates remediation for JS-SEC-004 ReDoS', () => {
    const file = path.join(VULN_DIR, '04_redos.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-004');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('{1,64}'));
  });

  it('generates remediation for JS-SEC-005 Path Traversal (path.basename)', () => {
    const file = path.join(VULN_DIR, '05_path_traversal.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-005');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('path.basename'));
  });

  it('generates remediation for JS-SEC-006 SSRF (host allowlist validation)', () => {
    const file = path.join(VULN_DIR, '06_ssrf.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-006');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('parsedUrl'));
    assert.ok(fix.replacementText.includes('allowlist'));
  });

  it('generates remediation for JS-SEC-007 NoSQL Injection ($where -> parameterization)', () => {
    const file = path.join(VULN_DIR, '07_nosql_injection.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-007');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('String('));
  });

  it('generates remediation for JS-SEC-008 Unsafe Deserialization (JSON.parse)', () => {
    const file = path.join(VULN_DIR, '08_unsafe_deserialization.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-008');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('JSON.parse'));
  });

  it('generates remediation for JS-SEC-009 Hardcoded Secrets (process.env substitution)', () => {
    const file = path.join(VULN_DIR, '09_hardcoded_secrets.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-009');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('process.env.'));
  });

  it('generates remediation for JS-SEC-010 CORS & postMessage (explicit origin)', () => {
    const file = path.join(VULN_DIR, '10_cors_postmessage.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-010');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('window.location.origin'));
  });

  it('generates remediation for JS-SEC-011 Weak Crypto (crypto.randomBytes)', () => {
    const file = path.join(VULN_DIR, '11_weak_crypto.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-011');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('crypto.randomBytes'));
  });

  it('generates remediation for JS-SEC-012 Open Redirect (safe relative check)', () => {
    const file = path.join(VULN_DIR, '12_open_redirect.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file).filter((f) => f.ruleId === 'JS-SEC-012');
    assert.ok(findings.length > 0);

    const fix = diffGen.getRemediationFixes(source, findings[0]);
    assert.strictEqual(fix.canAutoFix, true);
    assert.ok(fix.replacementText.includes('startsWith'));
  });

  it('generates remediation from custom DSL rule remediation field', () => {
    const source = `const parsed = dangerousParser(input);\nconsole.log(parsed);`;
    const mockFinding = {
      ruleId: 'CUSTOM-PARSER',
      line: 1,
      column: 1,
      message: 'Dangerous parser used',
      remediation: {
        description: 'Use standard JSON.parse instead',
        replacement: 'const parsed = JSON.parse(input);'
      }
    };

    const fix = diffGen.getRemediationFixes(source, mockFinding);
    assert.strictEqual(fix.canAutoFix, true);
    assert.strictEqual(fix.replacementText, 'const parsed = JSON.parse(input);');

    const res = diffGen.applyRemediation(source, [mockFinding]);
    assert.strictEqual(res.appliedFixes.length, 1);
    assert.ok(res.patchedSource.includes('const parsed = JSON.parse(input);'));

    const diff = diffGen.generateUnifiedDiff('custom.js', source, [mockFinding]);
    assert.ok(diff.includes('--- a/custom.js'));
    assert.ok(diff.includes('+++ b/custom.js'));
    assert.ok(diff.includes('-const parsed = dangerousParser(input);'));
    assert.ok(diff.includes('+const parsed = JSON.parse(input);'));
  });

  it('returns empty string when original source and patched source are identical', () => {
    const diff = diffGen.generateUnifiedDiff('clean.js', 'const x = 1;', []);
    assert.strictEqual(diff, '');
  });
});
