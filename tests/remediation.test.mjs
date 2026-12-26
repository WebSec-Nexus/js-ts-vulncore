// Role: Unit and Integration Test Suite for Interactive Remediation Diff Generator
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DiffGenerator } from '../src/remediation/diff_generator.mjs';
import { JsTsScanner } from '../src/index.mjs';
import { DslRuleLoader } from '../src/rules/dsl_loader.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable');
const DSL_DIR = path.join(__dirname, 'fixtures', 'dsl');

describe('Interactive Remediation - DiffGenerator Unit Tests', () => {
  const diffGen = new DiffGenerator({ contextRadius: 2 });
  const scanner = new JsTsScanner();

  it('generates safe remediation replacement for DOM XSS (JS-SEC-002)', () => {
    const vulnCode = `
function renderUserGreeting() {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');
  document.getElementById('greeting').innerHTML = 'Hello ' + name;
}
`;
    const findings = scanner.scanCode(vulnCode, 'xss.js');
    const xssFinding = findings.find((f) => f.ruleId === 'JS-SEC-002');
    assert.ok(xssFinding, 'Should detect DOM XSS');

    const fix = diffGen.getRemediationFixes(vulnCode, xssFinding);
    assert.strictEqual(fix.canAutoFix, true);
    assert.strictEqual(fix.ruleId, 'JS-SEC-002');
    assert.ok(fix.replacementText.includes('.textContent ='), 'Should replace innerHTML with textContent');
  });

  it('generates safe remediation replacement for Command Injection (JS-SEC-003)', () => {
    const vulnCode = `
const { exec } = require('child_process');
function pingHost(req, res) {
  const host = req.query.host;
  exec('ping -c 4 ' + host, (err, stdout) => {
    res.send(stdout);
  });
}
`;
    const findings = scanner.scanCode(vulnCode, 'cmd.js');
    const cmdFinding = findings.find((f) => f.ruleId === 'JS-SEC-003');
    assert.ok(cmdFinding, 'Should detect Command Injection');

    const fix = diffGen.getRemediationFixes(vulnCode, cmdFinding);
    assert.strictEqual(fix.canAutoFix, true);
    assert.strictEqual(fix.ruleId, 'JS-SEC-003');
    assert.ok(fix.replacementText.includes('execFile('), 'Should convert exec to parameterized execFile');
  });

  it('generates safe remediation replacement for Weak Crypto (JS-SEC-011)', () => {
    const vulnCode = `
function generateResetToken() {
  const token = Math.random().toString(36).substring(2);
  return token;
}
`;
    const findings = scanner.scanCode(vulnCode, 'crypto.js');
    const cryptoFinding = findings.find((f) => f.ruleId === 'JS-SEC-011');
    assert.ok(cryptoFinding, 'Should detect Weak Crypto');

    const fix = diffGen.getRemediationFixes(vulnCode, cryptoFinding);
    assert.strictEqual(fix.canAutoFix, true);
    assert.strictEqual(fix.ruleId, 'JS-SEC-011');
    assert.ok(fix.replacementText.includes('crypto.randomBytes'), 'Should replace Math.random with crypto.randomBytes');
  });

  it('generates safe remediation for custom DSL rule with remediation spec', () => {
    const loader = new DslRuleLoader();
    const [cookieRule] = loader.loadFromFile(path.join(DSL_DIR, 'insecure_cookie.yaml'));
    const testScanner = new JsTsScanner();
    testScanner.ruleManager.register(cookieRule);

    const sampleCode = `
function setSessionCookie(res) {
  res.cookie('session', '123', { httpOnly: true });
}
`;
    const findings = testScanner.scanCode(sampleCode, 'cookie.js');
    const cookieFinding = findings.find((f) => f.ruleId === 'CUSTOM-001');
    assert.ok(cookieFinding, 'Should detect custom DSL insecure cookie');

    const fix = diffGen.getRemediationFixes(sampleCode, cookieFinding);
    assert.strictEqual(fix.canAutoFix, true);
    assert.strictEqual(fix.ruleId, 'CUSTOM-001');
    assert.ok(fix.replacementText.includes('secure: true'), 'Should inject secure: true');
  });
});

describe('Interactive Remediation - Unified Diff Standard Compliance', () => {
  const diffGen = new DiffGenerator({ contextRadius: 3 });
  const scanner = new JsTsScanner();

  it('adheres strictly to unified diff format specification (--- a/, +++ b/, @@ -L,N +L,N @@)', () => {
    const file = path.join(VULN_DIR, '02_dom_xss.js');
    const source = fs.readFileSync(file, 'utf8');
    const findings = scanner.scanFile(file);

    const diff = diffGen.generateUnifiedDiff('02_dom_xss.js', source, findings);
    assert.ok(diff.length > 0, 'Unified diff should not be empty');

    // Verify headers
    const lines = diff.split('\n');
    assert.strictEqual(lines[0], '--- a/02_dom_xss.js', 'Must include source header --- a/...');
    assert.strictEqual(lines[1], '+++ b/02_dom_xss.js', 'Must include target header +++ b/...');

    // Verify hunk header @@ -L,N +L,N @@
    const hunkHeader = lines[2];
    assert.match(hunkHeader, /^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/, 'Must follow standard @@ -L,N +L,N @@ format');

    // Verify presence of context lines (' '), deletion lines ('-'), addition lines ('+')
    const diffBody = lines.slice(3);
    const hasDeletion = diffBody.some((l) => l.startsWith('-') && !l.startsWith('---'));
    const hasAddition = diffBody.some((l) => l.startsWith('+') && !l.startsWith('+++'));
    const hasContext = diffBody.some((l) => l.startsWith(' '));

    assert.strictEqual(hasDeletion, true, 'Diff must contain deleted line (-)');
    assert.strictEqual(hasAddition, true, 'Diff must contain added line (+)');
    assert.strictEqual(hasContext, true, 'Diff must contain unchanged context line ( )');
  });

  it('returns empty string when there are no findings or no differences', () => {
    const safeSource = 'const greeting = "Hello Safe World";';
    const diff = diffGen.generateUnifiedDiff('safe.js', safeSource, []);
    assert.strictEqual(diff, '');
  });
});

describe('Interactive Remediation - applyRemediation Safe Code Verification', () => {
  const diffGen = new DiffGenerator();
  const scanner = new JsTsScanner();

  it('applies DOM XSS remediation and scanning fixed code yields 0 findings', () => {
    const file = path.join(VULN_DIR, '02_dom_xss.js');
    const source = fs.readFileSync(file, 'utf8');
    const initialFindings = scanner.scanCode(source, 'dom_xss.js');
    assert.ok(initialFindings.some((f) => f.ruleId === 'JS-SEC-002'), 'Must detect initial DOM XSS');

    const result = diffGen.applyRemediation(source, initialFindings);
    assert.ok(result.appliedFixes.length > 0, 'Should apply at least one fix');
    assert.ok(!result.patchedSource.includes('.innerHTML ='), 'Fixed code should not have innerHTML assignment');
    assert.ok(result.patchedSource.includes('.textContent ='), 'Fixed code should use textContent');

    const scanAfterFix = scanner.scanCode(result.patchedSource, 'dom_xss.js');
    const remainingXss = scanAfterFix.filter((f) => f.ruleId === 'JS-SEC-002');
    assert.strictEqual(remainingXss.length, 0, 'Fixed code must yield 0 DOM XSS findings!');
  });

  it('applies Command Injection remediation and scanning fixed code yields 0 findings', () => {
    const file = path.join(VULN_DIR, '03_command_injection.js');
    const source = fs.readFileSync(file, 'utf8');
    const initialFindings = scanner.scanCode(source, 'cmd.js');
    assert.ok(initialFindings.some((f) => f.ruleId === 'JS-SEC-003'), 'Must detect initial Command Injection');

    const result = diffGen.applyRemediation(source, initialFindings);
    assert.ok(result.appliedFixes.length > 0, 'Should apply fix');

    const scanAfterFix = scanner.scanCode(result.patchedSource, 'cmd.js');
    const remainingCmd = scanAfterFix.filter((f) => f.ruleId === 'JS-SEC-003');
    assert.strictEqual(remainingCmd.length, 0, 'Fixed code must yield 0 Command Injection findings!');
  });

  it('applies Weak Crypto remediation and scanning fixed code yields 0 findings', () => {
    const file = path.join(VULN_DIR, '11_weak_crypto.js');
    const source = fs.readFileSync(file, 'utf8');
    const initialFindings = scanner.scanCode(source, 'crypto.js');
    assert.ok(initialFindings.some((f) => f.ruleId === 'JS-SEC-011'), 'Must detect initial Weak Crypto');

    const result = diffGen.applyRemediation(source, initialFindings);
    assert.ok(result.appliedFixes.length > 0, 'Should apply fix');

    const scanAfterFix = scanner.scanCode(result.patchedSource, 'crypto.js');
    const remainingCrypto = scanAfterFix.filter((f) => f.ruleId === 'JS-SEC-011');
    assert.strictEqual(remainingCrypto.length, 0, 'Fixed code must yield 0 Weak Crypto findings!');
  });

  it('applies Custom DSL cookie remediation and scanning fixed code yields 0 findings', () => {
    const loader = new DslRuleLoader();
    const [cookieRule] = loader.loadFromFile(path.join(DSL_DIR, 'insecure_cookie.yaml'));
    const customScanner = new JsTsScanner();
    customScanner.ruleManager.register(cookieRule);

    const sampleFile = path.join(DSL_DIR, 'sample_code.js');
    const sampleCode = fs.readFileSync(sampleFile, 'utf8');
    const initialFindings = customScanner.scanCode(sampleCode, 'sample_code.js');
    const cookieFindings = initialFindings.filter((f) => f.ruleId === 'CUSTOM-001');
    assert.strictEqual(cookieFindings.length, 1);

    const result = diffGen.applyRemediation(sampleCode, cookieFindings);
    assert.strictEqual(result.appliedFixes.length, 1);

    const scanAfterFix = customScanner.scanCode(result.patchedSource, 'sample_code.js');
    const remainingCookieFindings = scanAfterFix.filter((f) => f.ruleId === 'CUSTOM-001');
    assert.strictEqual(remainingCookieFindings.length, 0, 'Fixed code must yield 0 CUSTOM-001 findings!');
  });
});
