// Role: CLI Milestone 4.9 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 4.9 Execution Tests', async (t) => {
  await t.test('executes cellular-heal command with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'cellular-heal', '--width=10', '--height=10', '--bleed=2'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Cellular Automata Memory Healing Receipt'));
    assert.ok(res.stdout.includes('ca-heal-'));
    assert.ok(res.stdout.includes('VERIFIED: true'));
    assert.ok(res.stdout.includes('+----------+')); // ASCII grid
  });

  await t.test('executes cellular-heal command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'cellular-heal', '--width=8', '--height=8', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('ca-heal-'));
    assert.equal(parsed.converged, true);
    assert.equal(typeof parsed.gridDigest, 'string');
  });

  await t.test('executes oracle-consensus command with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'oracle-consensus', '--advisory=CVE-2026-9001', '--package=safe-buffer-guard', '--cvss=9.5'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Quantum-Resilient Oracle Consensus Receipt'));
    assert.ok(res.stdout.includes('oracle-rcpt-'));
    assert.ok(res.stdout.includes('ATTESTED'));
    assert.ok(res.stdout.includes('Verified Valid  : true'));
  });

  await t.test('executes oracle-consensus command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'oracle-consensus', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('oracle-rcpt-'));
    assert.equal(parsed.status, 'ATTESTED');
    assert.equal(typeof parsed.quantumAggregateDigest, 'string');
    assert.equal(typeof parsed.merkleRoot, 'string');
  });

  await t.test('executes jit-prove command with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'jit-prove', '--fn=bounds_check', '--expr=x * 2 + y', '--samples=12'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Zero-Knowledge JIT Bytecode Equivalence Receipt'));
    assert.ok(res.stdout.includes('zk-jit-'));
    assert.ok(res.stdout.includes('FORMALLY PROVEN EQUIVALENT'));
    assert.ok(res.stdout.includes('Verified Valid  : true'));
  });

  await t.test('executes jit-prove command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'jit-prove', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('zk-jit-'));
    assert.equal(parsed.isEquivalent, true);
    assert.equal(typeof parsed.fiatShamirChallenge, 'string');
    assert.equal(typeof parsed.quotientDigest, 'string');
  });
});
