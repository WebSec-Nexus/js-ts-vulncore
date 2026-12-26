// Role: Test Suite for Milestone 3.1 CLI Commands (heal, attack-surface, zk-prove, zk-verify)
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.mjs');

describe('Milestone 3.1 CLI Execution Tests', () => {
  const tmpDir = path.join(os.tmpdir(), `vulncore-cli-m3-${Date.now()}`);

  it('prints help manual containing heal, attack-surface, zk-prove, and zk-verify commands', () => {
    const output = execSync(`node "${CLI_PATH}" --help`, { encoding: 'utf8' });
    assert.ok(output.includes('js-ts-vulncore heal [target] [options]'));
    assert.ok(output.includes('js-ts-vulncore attack-surface [target] [options]'));
    assert.ok(output.includes('js-ts-vulncore zk-prove [target] [options]'));
    assert.ok(output.includes('js-ts-vulncore zk-verify <proof.json>'));
  });

  it('executes heal command in dry-run mode on a vulnerable file', () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const target = path.join(tmpDir, 'vuln_dom.js');
    fs.writeFileSync(
      target,
      `function greet() { const name = location.search; document.getElementById('g').innerHTML = name; }\n`,
      'utf8'
    );

    const output = execSync(`node "${CLI_PATH}" heal "${target}" --dry-run`, { encoding: 'utf8' });
    assert.ok(output.includes('Autonomous Healing Receipt'));
    assert.ok(output.includes('HEALED'));
    assert.ok(output.includes('JS-SEC-002'));
    assert.ok(output.includes('UNSAT'));
  });

  it('executes heal command on a directory outputting JSON report', () => {
    const subDir = path.join(tmpDir, 'heal_json_dir');
    fs.mkdirSync(subDir, { recursive: true });
    fs.writeFileSync(path.join(subDir, 'safe.js'), 'const a = 10;\n', 'utf8');

    const output = execSync(`node "${CLI_PATH}" heal "${subDir}" --format=json --dry-run`, { encoding: 'utf8' });
    const parsed = JSON.parse(output);
    assert.strictEqual(parsed.totalFiles, 1);
    assert.strictEqual(parsed.cleanFiles, 1);
    assert.strictEqual(parsed.receipts.length, 1);
  });

  it('executes attack-surface command in text, json, and markdown formats', () => {
    const target = path.join(tmpDir, 'routes.js');
    fs.writeFileSync(
      target,
      `app.get('/users', authGuard, (req, res) => { const q = req.query.q; res.send(q); });\n`,
      'utf8'
    );

    // Text format
    const textOut = execSync(`node "${CLI_PATH}" attack-surface "${target}"`, { encoding: 'utf8' });
    assert.ok(textOut.includes('Quantitative Attack Surface Analytics'));
    assert.ok(textOut.includes('Composite ASI Score'));
    assert.ok(textOut.includes('/users'));

    // JSON format
    const jsonOut = execSync(`node "${CLI_PATH}" attack-surface "${target}" --format=json`, { encoding: 'utf8' });
    const parsed = JSON.parse(jsonOut);
    assert.strictEqual(parsed.totalEntryPoints, 1);
    assert.strictEqual(parsed.authPoints, 1);
    assert.ok(parsed.asi > 0);

    // Markdown format
    const mdOut = execSync(`node "${CLI_PATH}" attack-surface "${target}" --format=md`, { encoding: 'utf8' });
    assert.ok(mdOut.includes('Differential Attack Surface Analytics Report'));
    assert.ok(mdOut.includes('Composite ASI'));
  });

  it('executes attack-surface with --baseline producing differential report', () => {
    const baseFile = path.join(tmpDir, 'base.js');
    const currFile = path.join(tmpDir, 'curr.js');
    fs.writeFileSync(baseFile, `app.get('/api/test', (req, res) => res.send('ok'));\n`, 'utf8');
    fs.writeFileSync(
      currFile,
      `app.get('/api/test', (req, res) => res.send('ok'));\napp.post('/api/danger', (req, res) => exec(req.body));\n`,
      'utf8'
    );

    const diffOut = execSync(
      `node "${CLI_PATH}" attack-surface "${currFile}" --baseline="${baseFile}" --format=text`,
      { encoding: 'utf8' }
    );
    assert.ok(diffOut.includes('Attack Surface Differential Report'));
    assert.ok(diffOut.includes('Exposure Status   : EXPANDED'));
    assert.ok(diffOut.includes('[+] Added Entry Points'));
  });

  it('executes zk-prove and zk-verify in end-to-end cryptographic proof verification workflow', () => {
    const cleanDir = path.join(tmpDir, 'clean_zk_dir');
    fs.mkdirSync(cleanDir, { recursive: true });
    fs.writeFileSync(path.join(cleanDir, 'auth.js'), 'export function authenticateUser() { return true; }\n', 'utf8');

    const proofFile = path.join(tmpDir, 'compliance_proof.json');

    // Generate ZK proof to file
    execSync(`node "${CLI_PATH}" zk-prove "${cleanDir}" --standards=OWASP-2026,SOC2-TYPE-II --output="${proofFile}"`, {
      encoding: 'utf8'
    });

    assert.ok(fs.existsSync(proofFile));
    const proofJson = JSON.parse(fs.readFileSync(proofFile, 'utf8'));
    assert.strictEqual(proofJson.publicInputs.compliancePassed, true);
    assert.strictEqual(proofJson.challenge.length, 64);

    // Verify ZK proof
    const verifyOut = execSync(`node "${CLI_PATH}" zk-verify "${proofFile}"`, { encoding: 'utf8' });
    assert.ok(verifyOut.includes('Zero-Knowledge Compliance Verification Report'));
    assert.ok(verifyOut.includes('FULLY COMPLIANT'));
  });
});
