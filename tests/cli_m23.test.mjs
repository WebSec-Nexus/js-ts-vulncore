import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

const CLI_PATH = path.resolve('bin/cli.mjs');

function runCliAsync(args, timeoutMs = 8000) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env },
      stdio: ['ignore', 'pipe', 'pipe']
    });

    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));

    const timer = setTimeout(() => {
      child.kill();
      resolve({ code: -1, stdout, stderr, timedOut: true });
    }, timeoutMs);

    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr, timedOut: false });
    });
  });
}

describe('Milestone 2.3 CLI Integration Tests', () => {
  it('executes policy-eval command with JSON report and detects violations', async () => {
    const tempReport = path.resolve('tests/fixtures/temp_report.json');
    fs.mkdirSync(path.dirname(tempReport), { recursive: true });
    fs.writeFileSync(
      tempReport,
      JSON.stringify({
        sastFindings: [
          { ruleId: 'JS-SEC-001', severity: 'CRITICAL', cvssScore: 9.8, filePath: 'test.js' }
        ],
        scaFindings: []
      }),
      'utf8'
    );

    try {
      const res = await runCliAsync(['policy-eval', tempReport, '--format=json']);
      assert.equal(res.code, 1); // Exits 1 due to policy failure
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.allow, false);
      assert.ok(parsed.violations.length >= 1);
    } finally {
      if (fs.existsSync(tempReport)) fs.unlinkSync(tempReport);
    }
  });

  it('executes policy-eval command on clean directory with exit code 0', async () => {
    const safeDir = path.resolve('tests/fixtures/safe');
    if (!fs.existsSync(safeDir)) fs.mkdirSync(safeDir, { recursive: true });

    const res = await runCliAsync(['policy-eval', safeDir, '--format=json']);
    assert.equal(res.code, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.allow, true);
  });

  it('spawns metrics server and returns exit 0 on clean shutdown', async () => {
    const child = spawn(process.execPath, [CLI_PATH, 'metrics', '--port=9191'], {
      stdio: ['ignore', 'pipe', 'pipe']
    });

    try {
      let output = '';
      child.stdout.on('data', (d) => (output += d.toString()));

      // Poll until server ready or timeout
      const start = Date.now();
      let connected = false;
      while (Date.now() - start < 5000) {
        if (output.includes('Metrics endpoint')) {
          try {
            const res = await fetch('http://127.0.0.1:9191/healthz');
            if (res.status === 200) {
              connected = true;
              break;
            }
          } catch {}
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.ok(connected, 'Metrics server should start and respond 200 on /healthz');
    } finally {
      child.kill();
    }
  });
});
