// Role: CLI Milestone 5.1 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 5.1 Execution Tests', async (t) => {
  await t.test('executes diffusion-verify command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'diffusion-verify', '--patch-id=patch-cli-test', '--target-node=auth_handler', '--energy=0.4'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Spatio-Temporal Graph Neural Diffusion Receipt'));
    assert.ok(res.stdout.includes('diff-rec-'));
    assert.ok(res.stdout.includes('Target Node:      auth_handler'));
    assert.ok(res.stdout.includes('Status:           VERIFIED_SAFE'));
  });

  await t.test('executes diffusion-verify command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'diffusion-verify', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('diff-rec-'));
    assert.equal(typeof parsed.maxPerturbation, 'number');
    assert.equal(typeof parsed.sha256Seal, 'string');
  });

  await t.test('executes federated-gov command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'federated-gov', '--proposal-id=prop-gov-cli', '--quorum=0.5'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Zero-Knowledge Federated Governance Execution Receipt'));
    assert.ok(res.stdout.includes('gov-rec-'));
    assert.ok(res.stdout.includes('Quorum Reached:   YES'));
    assert.ok(res.stdout.includes('Approved:         YES'));
  });

  await t.test('executes federated-gov command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'federated-gov', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('gov-rec-'));
    assert.equal(parsed.quorumReached, true);
    assert.equal(parsed.approved, true);
    assert.equal(typeof parsed.sha256Seal, 'string');
  });

  await t.test('executes lattice-eval command with exit code 0', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'lattice-eval', '--source=req.body.param', '--sink=child_process.exec'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Post-Quantum Lattice Encrypted AST Evaluation Receipt'));
    assert.ok(res.stdout.includes('lat-rec-'));
    assert.ok(res.stdout.includes('Nodes Evaluated:  3'));
    assert.ok(res.stdout.includes('Tainted Sinks:    1'));
  });

  await t.test('executes lattice-eval command with --format=json', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'lattice-eval', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('lat-rec-'));
    assert.equal(parsed.totalNodesEvaluated, 3);
    assert.equal(parsed.taintedSinksDetected, 1);
    assert.equal(typeof parsed.sha256Seal, 'string');
  });
});
