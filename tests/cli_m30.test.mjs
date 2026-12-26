import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const CLI_PATH = path.resolve('bin/cli.mjs');

test('CLI Milestone 3.0 Execution Tests', async (t) => {
  await t.test('executes symbolic command on vulnerable fixture', () => {
    const res = spawnSync('node', [CLI_PATH, 'symbolic', 'tests/fixtures/vulnerable/03_command_injection.js'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Real-Time Dynamic Symbolic Execution'));
    assert.ok(res.stdout.includes('Paths Explored'));
  });

  await t.test('executes symbolic command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'symbolic', 'tests/fixtures/vulnerable/03_command_injection.js', '--format=json'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(typeof parsed.pathsExplored === 'number');
    assert.ok(Array.isArray(parsed.sinkReachability));
  });

  await t.test('executes poc-synth command on vulnerable fixture', () => {
    const res = spawnSync('node', [CLI_PATH, 'poc-synth', 'tests/fixtures/vulnerable/01_prototype_pollution.js'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Automated Exploit Proof-of-Concept Synthesizer'));
    assert.ok(res.stdout.includes('JS-SEC-001'));
  });

  await t.test('executes poc-synth command with --execute sandbox verification', () => {
    const res = spawnSync('node', [CLI_PATH, 'poc-synth', 'tests/fixtures/vulnerable/01_prototype_pollution.js', '--execute'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('VERIFIED IMPACT') || res.stdout.includes('Receipt: poc-'));
  });

  await t.test('executes poc-synth command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'poc-synth', 'tests/fixtures/vulnerable/01_prototype_pollution.js', '--format=json'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(Array.isArray(parsed));
    assert.ok(parsed.length > 0);
    assert.equal(parsed[0].ruleId, 'JS-SEC-001');
  });

  await t.test('executes bridge command on workspace directory', () => {
    const res = spawnSync('node', [CLI_PATH, 'bridge', './src'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('Polyglot Semantic AST Bridge'));
  });

  await t.test('executes bridge command with --format=json', () => {
    const res = spawnSync('node', [CLI_PATH, 'bridge', './src', '--format=json'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.ok(Array.isArray(parsed.nodes));
    assert.ok(typeof parsed.count === 'number');
  });

  await t.test('executes bridge command with --mermaid topology export', () => {
    const res = spawnSync('node', [CLI_PATH, 'bridge', './src', '--mermaid'], {
      encoding: 'utf8',
    });
    assert.equal(res.status, 0);
    assert.ok(res.stdout.includes('graph LR'));
    assert.ok(res.stdout.includes('JS_TS_Core'));
  });
});
