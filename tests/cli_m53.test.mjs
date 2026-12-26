// Role: CLI Milestone 5.3 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 5.3 Execution Tests', async (t) => {
  await t.test('executes anyon-braid command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'anyon-braid', '--strands=4', '--model=FIBONACCI'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('ANYON BRAID TAINT RECEIPT'));
    assert.ok(res.stdout.includes('FIBONACCI'));
    assert.ok(res.stdout.includes('Topological Writhe:'));
    assert.ok(res.stdout.includes('Artin Relations:'));
  });

  await t.test('executes anyon-braid command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'anyon-braid', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(parsed.model, 'FIBONACCI');
    assert.equal(typeof parsed.signatureDigest, 'string');
  });

  await t.test('executes mems-attest command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'mems-attest', '--host=runner-test'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('MEMS HARDWARE SIDE-CHANNEL ATTESTATION RECEIPT'));
    assert.ok(res.stdout.includes('mems-attest-'));
    assert.ok(res.stdout.includes('Hardware Status:'));
    assert.ok(res.stdout.includes('NIST TVLA t-Score:'));
  });

  await t.test('executes mems-attest command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'mems-attest', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('mems-attest-'));
    assert.equal(parsed.status, 'HARDWARE_INTEGRITY_VERIFIED');
    assert.equal(typeof parsed.signatureDigest, 'string');
  });

  await t.test('executes pool-swap command (bounty-to-patch) with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'pool-swap', '--bounty=1000', '--min-out=10'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('VULNERABILITY LIQUIDITY POOL RECEIPT'));
    assert.ok(res.stdout.includes('liq-rec-'));
    assert.ok(res.stdout.includes('SWAP_BOUNTY_FOR_PATCH'));
  });

  await t.test('executes pool-swap command (patch-to-bounty) with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'pool-swap', '--action=patch-to-bounty', '--patch=50', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('liq-rec-'));
    assert.equal(parsed.action, 'SWAP_PATCH_FOR_BOUNTY');
    assert.ok(parsed.amountOut > 0);
    assert.equal(typeof parsed.signatureDigest, 'string');
  });
});
