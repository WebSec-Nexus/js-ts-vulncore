// Role: CLI Milestone 5.4 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 5.4 Execution Tests', async (t) => {
  await t.test('executes photonic-accel command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'photonic-accel', '--source=req.body.cmd', '--sink=child_process.exec'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('ALL-OPTICAL PHOTONIC TAINT ACCELERATOR RECEIPT'));
    assert.ok(res.stdout.includes('Interferometer Mesh:'));
    assert.ok(res.stdout.includes('Execution Latency:'));
    assert.ok(res.stdout.includes('Taint Reachability:'));
  });

  await t.test('executes photonic-accel command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'photonic-accel', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(typeof parsed.opticalWavelength, 'number');
    assert.equal(typeof parsed.signatureDigest, 'string');
    assert.equal(typeof parsed.taintReachability, 'boolean');
  });

  await t.test('executes byzantine-consensus command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'byzantine-consensus', '--validators=4', '--height=1'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('BYZANTINE CODEBASE CONSENSUS FINALIZED RECEIPT'));
    assert.ok(res.stdout.includes('Quorum Size Required:'));
    assert.ok(res.stdout.includes('New State Root:'));
    assert.ok(res.stdout.includes('VERIFIED (PASS)'));
  });

  await t.test('executes byzantine-consensus command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'byzantine-consensus', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(parsed.quorumSize, 3);
    assert.equal(typeof parsed.signatureDigest, 'string');
    assert.equal(typeof parsed.newStateRoot, 'string');
  });

  await t.test('executes lattice-snark command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'lattice-snark', '--patch=PATCH-TEST-01', '--taint=0'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('POST-QUANTUM LATTICE zk-SNARK PROOF VERIFICATION RECEIPT'));
    assert.ok(res.stdout.includes('PATCH-TEST-01'));
    assert.ok(res.stdout.includes('Polynomial Ring:'));
    assert.ok(res.stdout.includes('SUCCINCT_PROOF_VERIFIED (PASS)'));
  });

  await t.test('executes lattice-snark command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'lattice-snark', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(parsed.verified, true);
    assert.equal(parsed.ringDimension, 256);
    assert.equal(parsed.modulus, 8380417);
    assert.equal(typeof parsed.signatureDigest, 'string');
  });
});
