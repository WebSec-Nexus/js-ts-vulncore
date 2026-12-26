import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const CLI_PATH = path.resolve('bin/cli.mjs');
const FIXTURES_DIR = path.resolve('tests/fixtures');

describe('Milestone 3.4 CLI End-to-End Suite', () => {
  it('executes kms-sign and verifies receipt with kms-verify', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-cli-kms-'));
    const receiptFile = path.join(tmpDir, 'receipt.json');
    const payload = 'Confidential hardware attestation quote';

    const signRes = spawnSync(process.execPath, [
      CLI_PATH,
      'kms-sign',
      payload,
      '--provider=MOCK_HSM',
      `--output=${receiptFile}`,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(signRes.status, 0, `kms-sign failed: ${signRes.stderr}`);
    assert.ok(fs.existsSync(receiptFile));

    const verifyRes = spawnSync(process.execPath, [
      CLI_PATH,
      'kms-verify',
      payload,
      receiptFile,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(verifyRes.status, 0, `kms-verify failed: ${verifyRes.stderr}`);
    const verifyJson = JSON.parse(verifyRes.stdout);
    assert.equal(verifyJson.verified, true);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('executes kms-audit for hardware key provenance reporting', () => {
    const auditRes = spawnSync(process.execPath, [
      CLI_PATH,
      'kms-audit',
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(auditRes.status, 0, `kms-audit failed: ${auditRes.stderr}`);
    const audit = JSON.parse(auditRes.stdout);
    assert.equal(audit.found, true);
    assert.equal(audit.compliant, true);
  });

  it('executes pqc-sign and verifies quantum-resistant receipt with pqc-verify', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-cli-pqc-'));
    const receiptFile = path.join(tmpDir, 'pqc-receipt.json');
    const payload = 'Post-quantum ML-DSA attestation manifest';

    const signRes = spawnSync(process.execPath, [
      CLI_PATH,
      'pqc-sign',
      payload,
      '--pqc-level=ML_DSA_65',
      `--output=${receiptFile}`,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(signRes.status, 0, `pqc-sign failed: ${signRes.stderr}`);
    assert.ok(fs.existsSync(receiptFile));

    const verifyRes = spawnSync(process.execPath, [
      CLI_PATH,
      'pqc-verify',
      payload,
      receiptFile,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(verifyRes.status, 0, `pqc-verify failed: ${verifyRes.stderr}`);
    const verifyJson = JSON.parse(verifyRes.stdout);
    assert.equal(verifyJson.verified, true);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('executes refine-patch to iteratively eliminate findings with zero regression', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulncore-cli-refine-'));
    const targetFile = path.join(tmpDir, 'vuln.js');

    const sampleCode = `
function deepMerge(target, key1, key2, val) {
  target[key1][key2] = val;
  return target;
}
    `.trim();

    fs.writeFileSync(targetFile, sampleCode, 'utf8');

    const refineRes = spawnSync(process.execPath, [
      CLI_PATH,
      'refine-patch',
      targetFile,
      '--in-place',
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(refineRes.status, 0, `refine-patch failed: ${refineRes.stderr}`);
    const report = JSON.parse(refineRes.stdout);
    assert.equal(report.allConverged, true);
    assert.equal(report.totalFindings >= 1, true);

    const updatedSource = fs.readFileSync(targetFile, 'utf8');
    assert.ok(updatedSource.includes('__proto__') || updatedSource.includes('constructor'));

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
