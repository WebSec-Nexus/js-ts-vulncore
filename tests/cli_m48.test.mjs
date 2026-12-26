// Role: CLI Milestone 4.8 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 4.8 Execution Tests', async (t) => {
  await t.test('executes stdp-learn command with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'stdp-learn', '--pre=src_param', '--post=sink_exec', '--baseline=5.0'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Neuromorphic Event-Driven STDP Taint Learner'));
    assert.ok(res.stdout.includes('STDP-RECEIPT-'));
    assert.ok(res.stdout.includes('Potentiations'));
  });

  await t.test('executes stdp-learn command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'stdp-learn', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('STDP-RECEIPT-'));
    assert.ok(parsed.sinkAttentionCalibrations.length > 0);
    assert.equal(typeof parsed.receiptHash, 'string');
  });

  await t.test('executes rollup-attest command with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'rollup-attest', '--source=ARBITRUM_NITRO', '--target=ZKSYNC_ERA'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Heterogeneous ZK Cross-Rollup State Attestation Bridge'));
    assert.ok(res.stdout.includes('ROLLUP-ATTEST-'));
    assert.ok(res.stdout.includes('Recursive SNARK Verified'));
  });

  await t.test('executes rollup-attest command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'rollup-attest', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('ROLLUP-ATTEST-'));
    assert.equal(parsed.validityAttested, true);
    assert.equal(parsed.fraudProofWindowPassed, true);
  });

  await t.test('executes cyber-range command with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'cyber-range', '--rounds=2'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Autonomous Decentralized Cyber-Range & Multi-Swarm Simulation'));
    assert.ok(res.stdout.includes('RANGE-RECEIPT-'));
    assert.ok(res.stdout.includes('PRESERVED'));
  });

  await t.test('executes cyber-range command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'cyber-range', '--rounds=1', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('RANGE-RECEIPT-'));
    assert.equal(parsed.systemIntegrityPreserved, true);
    assert.equal(parsed.defenseSuccessRatePercentage, 100.0);
  });
});
