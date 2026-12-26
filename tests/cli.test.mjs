// Role: Unit Test Suite for CLI Executable
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.join(__dirname, '..', 'bin', 'cli.mjs');

describe('CLI Execution Tests', () => {
  it('executes rules command', () => {
    const res = spawnSync(process.execPath, [CLI_PATH, 'rules'], { encoding: 'utf8' });
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('JS-SEC-001'));
    assert.ok(res.stdout.includes('JS-SEC-012'));
  });

  it('executes cvss calculation command', () => {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'cvss', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('Score    : 9.8'));
    assert.ok(res.stdout.includes('Severity : CRITICAL'));
  });

  it('executes cve-lookup command', () => {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'cve-lookup', 'CVE-2019-10744'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('Prototype Pollution in lodash defaultsDeep'));
    assert.ok(res.stdout.includes('CVSS Score  : 9.8'));
  });

  it('executes scan on safe fixtures with exit code 0', () => {
    const safeDir = path.join(__dirname, 'fixtures', 'safe');
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', safeDir, '--fail-on-severity=HIGH'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('Total Findings: 0'));
  });

  it('fails with exit code 1 when scanning vulnerable fixtures with --fail-on-severity=HIGH', () => {
    const vulnDir = path.join(__dirname, 'fixtures', 'vulnerable');
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', vulnDir, '--fail-on-severity=HIGH'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(res.status, 1);
  });

  it('executes diff command generating unified diff patches', () => {
    const vulnFile = path.join(__dirname, 'fixtures', 'vulnerable', '02_dom_xss.js');
    const res = spawnSync(process.execPath, [CLI_PATH, 'diff', vulnFile], { encoding: 'utf8' });
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('--- a/'));
    assert.ok(res.stdout.includes('+++ b/'));
    assert.ok(res.stdout.includes('.textContent ='));
  });

  it('executes fix command in dry-run mode without mutating files', () => {
    const vulnFile = path.join(__dirname, 'fixtures', 'vulnerable', '02_dom_xss.js');
    const res = spawnSync(process.execPath, [CLI_PATH, 'fix', vulnFile, '--dry-run'], { encoding: 'utf8' });
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('DRY-RUN (simulation only)'));
    assert.ok(res.stdout.includes('Applied 1 fix(es)'));
  });

  it('executes scan command with --rules-dsl custom rule YAML file', () => {
    const tempRule = path.join(__dirname, 'fixtures', 'temp_cli_rule.yaml');
    fs.writeFileSync(
      tempRule,
      `
id: CLI-CUSTOM-RULE
name: Custom CLI Rule
severity: HIGH
pattern:
  nodeType: CallExpression
  callee: getElementById
`
    );

    try {
      const vulnDir = path.join(__dirname, 'fixtures', 'vulnerable');
      const res = spawnSync(
        process.execPath,
        [CLI_PATH, 'scan', vulnDir, `--rules-dsl=${tempRule}`, '--format=json'],
        { encoding: 'utf8' }
      );
      assert.strictEqual(res.status, 0);
      assert.ok(res.stdout.includes('CLI-CUSTOM-RULE'));
    } finally {
      if (fs.existsSync(tempRule)) fs.unlinkSync(tempRule);
    }
  });

  it('executes sca-sync and sca-query commands', () => {
    const syncRes = spawnSync(process.execPath, [CLI_PATH, 'sca-sync'], { encoding: 'utf8' });
    assert.strictEqual(syncRes.status, 0);
    assert.ok(syncRes.stdout.includes('Extended SCA Catalog Snapshot Manifest'));
    assert.ok(syncRes.stdout.includes('Manifest SHA :'));

    const queryRes = spawnSync(process.execPath, [CLI_PATH, 'sca-query', 'fast-xml-parser', '4.3.0'], {
      encoding: 'utf8'
    });
    assert.strictEqual(queryRes.status, 0);
    assert.ok(queryRes.stdout.includes('CVE-2024-41818'));
    assert.ok(queryRes.stdout.includes('fast-xml-parser'));
  });

  it('executes verify-patch command returning exit code 0 for safe patch', () => {
    const vulnFile = path.join(__dirname, 'fixtures', 'vulnerable', '02_dom_xss.js');
    const res = spawnSync(process.execPath, [CLI_PATH, 'verify-patch', vulnFile], {
      encoding: 'utf8'
    });
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('VERIFIED_SAFE'));
    assert.ok(res.stdout.includes('Receipt Hash'));
    assert.ok(res.stdout.includes('JS-SEC-002'));
  });

  it('executes scan command with --concurrency worker thread pool', () => {
    const safeDir = path.join(__dirname, 'fixtures', 'safe');
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', safeDir, '--concurrency=2'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(res.status, 0);
    assert.ok(res.stdout.includes('Scan Complete'));
  });

  it('executes graph command generating Mermaid and SVG topology', () => {
    const safeDir = path.join(__dirname, 'fixtures', 'safe');
    const mermaidRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'graph', safeDir, '--format=mermaid'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(mermaidRes.status, 0);
    assert.ok(mermaidRes.stdout.includes('graph TD'));

    const svgRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'graph', safeDir, '--format=svg'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(svgRes.status, 0);
    assert.ok(svgRes.stdout.includes('<svg xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(svgRes.stdout.includes('</svg>'));
  });

  it('executes scan command with --format=sarif and --export-graph', () => {
    const safeDir = path.join(__dirname, 'fixtures', 'safe');
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', safeDir, '--format=sarif', '--export-graph=mermaid'],
      { encoding: 'utf8' }
    );
    assert.strictEqual(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.strictEqual(parsed.version, '2.1.0');
    assert.ok(Array.isArray(parsed.runs[0].graphs));
  });

  it('fails with exit code 1 when target path does not exist', () => {
    const nonExistent = path.join(__dirname, 'fixtures', 'does_not_exist_xyz');
    const res = spawnSync(process.execPath, [CLI_PATH, 'scan', nonExistent], { encoding: 'utf8' });
    assert.strictEqual(res.status, 1);
    assert.ok(res.stderr.includes('Target directory not found'));

    const diffRes = spawnSync(process.execPath, [CLI_PATH, 'diff', nonExistent], { encoding: 'utf8' });
    assert.strictEqual(diffRes.status, 1);
    assert.ok(diffRes.stderr.includes('Target not found'));
  });
});
