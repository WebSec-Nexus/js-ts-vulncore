// Role: CLI Milestone 3.2 Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 3.2 Execution Tests', async (t) => {
  const tmpDir = path.join(os.tmpdir(), `vulncore-m32-cli-${Date.now()}`);
  fs.mkdirSync(tmpDir, { recursive: true });

  const safeWorkerPath = path.join(tmpDir, 'safe_worker.js');
  fs.writeFileSync(safeWorkerPath, `
    export default {
      async fetch(request, env) {
        return new Response("Safe Edge Response");
      }
    };
  `, 'utf8');

  const vulnWorkerPath = path.join(tmpDir, 'vuln_worker.js');
  fs.writeFileSync(vulnWorkerPath, `
    let cachedUser;
    export default {
      async fetch(request, env) {
        cachedUser = request.headers.get('Authorization');
        return new Response("OK");
      }
    };
  `, 'utf8');

  const safeFnPath = path.join(tmpDir, 'safe_fn.js');
  fs.writeFileSync(safeFnPath, `
    function(input) {
      if (typeof input !== 'object' || input === null) return {};
      const res = {};
      for (const k of Object.keys(input)) {
        if (k === '__proto__' || k === 'constructor') continue;
        res[k] = input[k];
      }
      return res;
    }
  `, 'utf8');

  await t.test('executes edge-audit command on safe worker with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'edge-audit', safeWorkerPath], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Edge Runtime Audit'));
    assert.ok(res.stdout.includes('PASSED'));
  });

  await t.test('executes edge-audit command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'edge-audit', safeWorkerPath, '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.runtime, 'cloudflare-workers');
    assert.equal(parsed.passed, true);
  });

  await t.test('executes edge-audit command on vulnerable worker with non-zero exit code', () => {
    const res = spawnSync('node', [CLI_PATH, 'edge-audit', vulnWorkerPath], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 1);
    assert.ok(res.stdout.includes('EDGE-SEC-001'));
  });

  await t.test('executes fuzz command on safe function with exit code 0', () => {
    const res = spawnSync('node', [CLI_PATH, 'fuzz', safeFnPath, '--sink=PROTOTYPE_POLLUTION'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Dynamic Fuzzing Daemon'));
    assert.ok(res.stdout.includes('RESILIENT'));
  });

  await t.test('executes fuzz command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'fuzz', safeFnPath, '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('FUZZ-RECEIPT-'));
    assert.equal(parsed.status, 'RESILIENT');
  });

  await t.test('executes mpc-audit command with valid flow', () => {
    const res = spawnSync('node', [CLI_PATH, 'mpc-audit', '--services=AuthService,PaymentService', '--param=userToken'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('MPC Differential Taint Audit'));
    assert.ok(res.stdout.includes('Secret Sharing'));
    assert.ok(res.stdout.includes('VALID'));
  });

  await t.test('executes mpc-audit command with --sanitize flag and --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'mpc-audit', '--services=AuthService,PaymentService', '--param=userToken', '--sanitize', '--format=json'], {
      encoding: 'utf8'
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(parsed.receiptId.startsWith('MPC-RECEIPT-'));
    assert.equal(parsed.taintClassification, 'SAFE');
    assert.equal(parsed.reachabilityStatus, 'SAFE_FLOW');
    assert.equal(parsed.verified, true);
  });

  // Clean up
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
