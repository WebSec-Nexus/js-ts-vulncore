import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');
const FIXTURES_DIR = path.resolve('tests/fixtures');
const TMP_DIR = path.resolve('tests/fixtures/tmp_m33');

describe('Milestone 3.3 CLI End-to-End Suite', () => {
  it('executes enclave-quote and generates verifiable JSON quote', () => {
    const res = spawnSync(process.execPath, [
      CLI_PATH,
      'enclave-quote',
      FIXTURES_DIR,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(res.status, 0, `enclave-quote failed: ${res.stderr}`);
    const quote = JSON.parse(res.stdout);
    assert.equal(quote.enclaveType, 'INTEL_SGX');
    assert.ok(quote.signature);
    assert.ok(quote.reportData);
  });

  it('executes enclave-quote --tee=AMD_SEV_SNP and verifies quote with enclave-verify', () => {
    if (!fs.existsSync(TMP_DIR)) fs.mkdirSync(TMP_DIR, { recursive: true });
    const quoteFile = path.join(TMP_DIR, 'quote_sev.json');

    const quoteRes = spawnSync(process.execPath, [
      CLI_PATH,
      'enclave-quote',
      FIXTURES_DIR,
      '--tee=AMD_SEV_SNP',
      `--output=${quoteFile}`
    ], { encoding: 'utf8' });

    assert.equal(quoteRes.status, 0);
    assert.ok(fs.existsSync(quoteFile));

    const verifyRes = spawnSync(process.execPath, [
      CLI_PATH,
      'enclave-verify',
      quoteFile,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(verifyRes.status, 0, `enclave-verify failed: ${verifyRes.stderr}`);
    const receipt = JSON.parse(verifyRes.stdout);
    assert.equal(receipt.verified, true);
    assert.equal(receipt.status, 'VALID');
  });

  it('executes sbom-generate to produce CycloneDX and SPDX SBOM files', () => {
    if (!fs.existsSync(TMP_DIR)) fs.mkdirSync(TMP_DIR, { recursive: true });
    const cdxFile = path.join(TMP_DIR, 'cyclonedx.json');
    const spdxFile = path.join(TMP_DIR, 'spdx.json');

    const cdxRes = spawnSync(process.execPath, [
      CLI_PATH,
      'sbom-generate',
      process.cwd(),
      '--standard=cyclonedx',
      `--output=${cdxFile}`
    ], { encoding: 'utf8' });
    assert.equal(cdxRes.status, 0);
    assert.ok(fs.existsSync(cdxFile));

    const spdxRes = spawnSync(process.execPath, [
      CLI_PATH,
      'sbom-generate',
      process.cwd(),
      '--standard=spdx',
      `--output=${spdxFile}`
    ], { encoding: 'utf8' });
    assert.equal(spdxRes.status, 0);
    assert.ok(fs.existsSync(spdxFile));
  });

  it('executes sbom-drift to compare SBOMs and generates signed drift report', () => {
    if (!fs.existsSync(TMP_DIR)) fs.mkdirSync(TMP_DIR, { recursive: true });
    const baseFile = path.join(TMP_DIR, 'base.json');
    const currFile = path.join(TMP_DIR, 'curr.json');

    fs.writeFileSync(baseFile, JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [{ name: 'express', version: '4.18.2' }]
    }));

    fs.writeFileSync(currFile, JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { name: 'express', version: '4.19.2' },
        { name: 'axios', version: '1.6.0' }
      ]
    }));

    const driftRes = spawnSync(process.execPath, [
      CLI_PATH,
      'sbom-drift',
      baseFile,
      currFile,
      '--sign',
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(driftRes.status, 0, `sbom-drift failed: ${driftRes.stderr}`);
    const data = JSON.parse(driftRes.stdout);
    assert.ok(data.driftReport);
    assert.ok(data.receipt);
    assert.equal(data.receipt.verified, true);
    assert.equal(data.driftReport.addedComponents.length, 1);
  });

  it('executes cve-synthesize on advisory and generates verified DSL rule', () => {
    if (!fs.existsSync(TMP_DIR)) fs.mkdirSync(TMP_DIR, { recursive: true });
    const advFile = path.join(TMP_DIR, 'advisory.json');

    fs.writeFileSync(advFile, JSON.stringify({
      cve: {
        id: 'CVE-2026-7777',
        descriptions: [{ lang: 'en', value: 'Command injection in test-pkg' }],
        weaknesses: [{ description: [{ lang: 'en', value: 'CWE-78' }] }],
        metrics: {
          cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL' } }]
        }
      }
    }));

    const synthRes = spawnSync(process.execPath, [
      CLI_PATH,
      'cve-synthesize',
      advFile,
      '--format=json'
    ], { encoding: 'utf8' });

    assert.equal(synthRes.status, 0, `cve-synthesize failed: ${synthRes.stderr}`);
    const receipt = JSON.parse(synthRes.stdout);
    assert.equal(receipt.verified, true);
    assert.equal(receipt.positiveTriggered, true);
    assert.equal(receipt.negativeSuppressed, true);
    assert.equal(receipt.smtVerified, true);

    // Cleanup temp dir
    try {
      fs.rmSync(TMP_DIR, { recursive: true, force: true });
    } catch {}
  });
});
