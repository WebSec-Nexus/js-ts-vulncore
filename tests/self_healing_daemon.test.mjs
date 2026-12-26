// Role: Test Suite for Self-Healing Daemon, SMT Exploit Reachability Proofs & Receipts
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {
  SelfHealingDaemon,
  HealingReceipt,
  JsTsScanner
} from '../src/index.mjs';

describe('Autonomous Self-Healing Daemon Suite', () => {
  const tmpDir = path.join(os.tmpdir(), `vulncore-heal-test-${Date.now()}`);

  it('initializes SelfHealingDaemon with default and custom options', () => {
    const daemon = new SelfHealingDaemon({
      workspaceDir: tmpDir,
      autoCommit: false,
      dryRun: true,
      author: 'Tester <tester@vulncore.local>'
    });
    assert.strictEqual(daemon.autoCommit, false);
    assert.strictEqual(daemon.dryRun, true);
    assert.strictEqual(daemon.author, 'Tester <tester@vulncore.local>');
  });

  it('heals a clean file returning a CLEAN receipt without modifications', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const cleanFile = path.join(tmpDir, 'clean_sample.js');
    fs.writeFileSync(cleanFile, 'function add(a, b) { return a + b; }\n', 'utf8');

    const daemon = new SelfHealingDaemon({ workspaceDir: tmpDir, dryRun: false });
    const receipt = await daemon.healFile(cleanFile);

    assert.strictEqual(receipt instanceof HealingReceipt, true);
    assert.strictEqual(receipt.status, 'CLEAN');
    assert.strictEqual(receipt.targetedCount, 0);
    assert.strictEqual(receipt.eliminatedCount, 0);
    assert.strictEqual(receipt.originalSha256, receipt.patchedSha256);
    assert.strictEqual(receipt.smtVerified, true);
    assert.strictEqual(receipt.smtStatus, 'UNSAT');
    assert.ok(receipt.receiptId.startsWith('heal-receipt-'));
  });

  it('heals a vulnerable DOM-XSS file in dryRun mode without modifying disk', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const vulnFile = path.join(tmpDir, 'dom_xss_test.js');
    const originalCode = `
function renderUserGreeting() {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');
  document.getElementById('greeting').innerHTML = 'Hello ' + name;
}
`;
    fs.writeFileSync(vulnFile, originalCode, 'utf8');

    const events = [];
    const daemon = new SelfHealingDaemon({ workspaceDir: tmpDir, dryRun: true });

    daemon.on('file_scanned', (e) => events.push(['file_scanned', e]));
    daemon.on('vulnerability_found', (e) => events.push(['vulnerability_found', e]));
    daemon.on('patch_synthesized', (e) => events.push(['patch_synthesized', e]));
    daemon.on('smt_verified', (e) => events.push(['smt_verified', e]));
    daemon.on('healed', (e) => events.push(['healed', e]));

    const receipt = await daemon.healFile(vulnFile);

    // Verify receipt metrics
    assert.strictEqual(receipt.status, 'HEALED');
    assert.strictEqual(receipt.targetedCount, 1);
    assert.strictEqual(receipt.eliminatedCount, 1);
    assert.ok(receipt.eliminatedRuleIds.includes('JS-SEC-002'));
    assert.strictEqual(receipt.smtVerified, true);
    assert.strictEqual(receipt.smtStatus, 'UNSAT');
    assert.ok(receipt.patchDiff.includes('textContent'));
    assert.ok(receipt.receiptHash.length === 64);

    // In dryRun, file on disk must remain unchanged
    const diskContent = fs.readFileSync(vulnFile, 'utf8');
    assert.strictEqual(diskContent, originalCode);

    // Verify emitted events
    const eventNames = events.map((e) => e[0]);
    assert.ok(eventNames.includes('file_scanned'));
    assert.ok(eventNames.includes('vulnerability_found'));
    assert.ok(eventNames.includes('patch_synthesized'));
    assert.ok(eventNames.includes('smt_verified'));
    assert.ok(eventNames.includes('healed'));
  });

  it('applies verified patch to disk in active mode and eliminates vulnerability', async () => {
    fs.mkdirSync(tmpDir, { recursive: true });
    const vulnFile = path.join(tmpDir, 'cmd_inj_test.js');
    const originalCode = `
const { exec } = require('child_process');
function runPing(req, res) {
  const host = req.query.host;
  exec('ping -c 4 ' + host, (err, out) => { res.send(out); });
}
`;
    fs.writeFileSync(vulnFile, originalCode, 'utf8');

    const daemon = new SelfHealingDaemon({ workspaceDir: tmpDir, dryRun: false });
    const receipt = await daemon.healFile(vulnFile);

    assert.strictEqual(receipt.status, 'HEALED');
    assert.strictEqual(receipt.eliminatedCount, 1);
    assert.ok(receipt.eliminatedRuleIds.includes('JS-SEC-003'));

    // Verify file on disk has been modified and repaired
    const repairedCode = fs.readFileSync(vulnFile, 'utf8');
    assert.notStrictEqual(repairedCode, originalCode);

    // Rescanning the repaired file with SAST scanner must yield 0 command injection findings
    const scanner = new JsTsScanner();
    const findings = scanner.scanCode(repairedCode, vulnFile);
    const cmdFindings = findings.filter((f) => f.ruleId === 'JS-SEC-003');
    assert.strictEqual(cmdFindings.length, 0, 'Repaired code must have zero command injection findings');
  });

  it('heals an entire directory and aggregates multi-file statistics', async () => {
    const subDir = path.join(tmpDir, 'sub_heal_dir');
    fs.mkdirSync(subDir, { recursive: true });

    fs.writeFileSync(path.join(subDir, 'clean1.js'), 'const x = 1;\n', 'utf8');
    fs.writeFileSync(
      path.join(subDir, 'vuln1.js'),
      `function greet() { document.body.innerHTML = location.search; }\n`,
      'utf8'
    );

    const daemon = new SelfHealingDaemon({ workspaceDir: subDir, dryRun: false });
    const result = await daemon.healDirectory(subDir);

    assert.strictEqual(result.totalFiles, 2);
    assert.strictEqual(result.scannedFiles, 2);
    assert.strictEqual(result.healedFiles, 1);
    assert.strictEqual(result.cleanFiles, 1);
    assert.strictEqual(result.eliminatedVulnerabilities, 1);
    assert.strictEqual(result.receipts.length, 2);
  });

  it('starts watcher and cleans up gracefully with stop() handle', () => {
    const daemon = new SelfHealingDaemon({ workspaceDir: tmpDir });
    const handle = daemon.startWatcher(tmpDir, { watchIntervalMs: 100 });
    assert.ok(handle);
    assert.strictEqual(typeof handle.stop, 'function');
    handle.stop();
  });

  it('serializes HealingReceipt to JSON and formats readable report', () => {
    const receipt = new HealingReceipt({
      status: 'HEALED',
      filePath: 'src/app.js',
      originalSha256: 'a'.repeat(64),
      patchedSha256: 'b'.repeat(64),
      diffSha256: 'c'.repeat(64),
      eliminatedRuleIds: ['JS-SEC-002'],
      targetedCount: 1,
      eliminatedCount: 1,
      smtVerified: true,
      smtStatus: 'UNSAT',
      smtProofCertificate: 'UNSAT: Exploit path mathematically blocked'
    });

    const json = receipt.toJSON();
    assert.strictEqual(json.status, 'HEALED');
    assert.strictEqual(json.smtStatus, 'UNSAT');
    assert.strictEqual(json.eliminatedCount, 1);

    const report = receipt.formatReport();
    assert.ok(report.includes('Autonomous Healing Receipt'));
    assert.ok(report.includes('JS-SEC-002'));
    assert.ok(report.includes('UNSAT'));
  });

  it('integrates with JsTsScanner.prototype.healFile and healDirectory', async () => {
    const scanner = new JsTsScanner();
    const testFile = path.join(tmpDir, 'scanner_heal_test.js');
    fs.writeFileSync(testFile, 'export function test() { return 42; }\n', 'utf8');

    const receipt = await scanner.healFile(testFile);
    assert.strictEqual(receipt.status, 'CLEAN');

    const dirResult = await scanner.healDirectory(tmpDir);
    assert.ok(dirResult.totalFiles > 0);
  });
});
