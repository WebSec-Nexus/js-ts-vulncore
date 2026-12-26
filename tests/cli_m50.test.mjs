// Role: CLI Milestone 5.0 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 5.0 Execution Tests', async (t) => {
  await t.test('executes cognitive-reason command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'cognitive-reason', '--attack-type=PROTOTYPE_POLLUTION', '--source=req.body.__proto__', '--sink=Object.assign'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Neuromorphic Cognitive Reasoning & Neutralization Receipt'));
    assert.ok(res.stdout.includes('cog-'));
    assert.ok(res.stdout.includes('Target Sink:      Object.assign'));
    assert.ok(res.stdout.includes('Neutralization Actions'));
  });

  await t.test('executes cognitive-reason command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'cognitive-reason', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('cog-'));
    assert.equal(typeof parsed.confidenceScore, 'number');
    assert.ok(Array.isArray(parsed.neutralizationPlan.actions));
  });

  await t.test('executes fabric-attest command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'fabric-attest', '--quorum=0.75'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Heterogeneous Hardware Enclave Fabric Receipt'));
    assert.ok(res.stdout.includes('fabric-'));
    assert.ok(res.stdout.includes('Quorum Reached:   YES'));
    assert.ok(res.stdout.includes('Attested Nodes:   4/4'));
  });

  await t.test('executes fabric-attest command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'fabric-attest', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('fabric-'));
    assert.equal(parsed.quorumReached, true);
    assert.equal(typeof parsed.signature, 'string');
  });

  await t.test('executes ledger-commit command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'ledger-commit', '--finding-id=JS-SEC-001', '--source=req.body.obj', '--sink=merge'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Zero-Knowledge Verification Ledger Receipt'));
    assert.ok(res.stdout.includes('rec-zk-'));
    assert.ok(res.stdout.includes('Audit Status:     VALID'));
  });

  await t.test('executes ledger-commit command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'ledger-commit', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('rec-zk-'));
    assert.equal(typeof parsed.merkleRoot, 'string');
    assert.equal(typeof parsed.signature, 'string');
  });
});
