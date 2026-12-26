// Role: CLI Milestone 5.2 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 5.2 Execution Tests', async (t) => {
  await t.test('executes qkd-sim command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'qkd-sim', '--pulses=256', '--noise=0.005'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Quantum Key Distribution (BB84) SAST Telemetry Receipt'));
    assert.ok(res.stdout.includes('qkd-rec-'));
    assert.ok(res.stdout.includes('Distilled Key:    256 bits'));
    assert.ok(res.stdout.includes('Link Status:      SECURE_KEY_DISTRIBUTED'));
  });

  await t.test('executes qkd-sim command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'qkd-sim', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('qkd-rec-'));
    assert.equal(parsed.status, 'SECURE_KEY_DISTRIBUTED');
    assert.equal(typeof parsed.sha256Seal, 'string');
  });

  await t.test('executes twin-sync command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'twin-sync', '--heap-used=50000000', '--syscalls=read,write,openat'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Cyber-Physical Digital Twin & Live State Synchronizer Receipt'));
    assert.ok(res.stdout.includes('twin-rec-'));
    assert.ok(res.stdout.includes('Stability State:'));
  });

  await t.test('executes twin-sync command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'twin-sync', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('twin-rec-'));
    assert.equal(typeof parsed.lyapunovExponent, 'number');
    assert.equal(typeof parsed.sha256Seal, 'string');
  });

  await t.test('executes blind-rollup command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'blind-rollup', '--workers=3', '--threshold=2'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Blind Taint Rollup Receipt'));
    assert.ok(res.stdout.includes('btr-rec-'));
    assert.ok(res.stdout.includes('Worker Quorum:      3 nodes'));
    assert.ok(res.stdout.includes('Rollup Status:      VERIFIED_ROLLUP'));
  });

  await t.test('executes blind-rollup command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'blind-rollup', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('btr-rec-'));
    assert.equal(parsed.status, 'VERIFIED_ROLLUP');
    assert.equal(parsed.workerQuorumCount, 3);
    assert.equal(typeof parsed.sha256Seal, 'string');
  });
});
