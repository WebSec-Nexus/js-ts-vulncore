// Role: CLI Milestone 5.5 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 5.5 Execution Tests', async (t) => {
  await t.test('executes ising-anneal command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'ising-anneal', '--source=req.body.param', '--sink=child_process.exec'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Quantum Spin-Glass Ising Annealing Receipt'));
    assert.ok(res.stdout.includes('Ground State Energy :'));
    assert.ok(res.stdout.includes('Exploit Reachability:'));
    assert.ok(res.stdout.includes('VALID'));
  });

  await t.test('executes ising-anneal command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'ising-anneal', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(typeof parsed.groundStateEnergy, 'number');
    assert.equal(typeof parsed.tunnelingFidelity, 'number');
    assert.equal(parsed.verified, true);
  });

  await t.test('executes state-slasher command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'state-slasher', '--validator=node-bad-01', '--height=500'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Cross-Chain Slashing & Equivocation Receipt'));
    assert.ok(res.stdout.includes('Confiscated Stake  :'));
    assert.ok(res.stdout.includes('Whistleblower Bounty:'));
    assert.ok(res.stdout.includes('VALID'));
  });

  await t.test('executes state-slasher command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'state-slasher', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(parsed.confiscatedStake, 250000);
    assert.equal(parsed.whistleblowerBounty, 37500);
    assert.equal(parsed.insuranceDeposit, 212500);
    assert.equal(parsed.verified, true);
  });

  await t.test('executes reservoir-transient command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'reservoir-transient', '--neurons=64', '--events=12'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Neuromorphic Reservoir Transient Receipt'));
    assert.ok(res.stdout.includes('Reservoir Dimension : 64 Neurons'));
    assert.ok(res.stdout.includes('Transient Latency   :'));
    assert.ok(res.stdout.includes('VALID'));
  });

  await t.test('executes reservoir-transient command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'reservoir-transient', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId);
    assert.equal(parsed.reservoirSize, 64);
    assert.equal(typeof parsed.meanTransientLatencyNs, 'number');
    assert.equal(parsed.verified, true);
  });
});
