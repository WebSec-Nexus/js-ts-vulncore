// Role: Unit Test Suite for SCA Lockfile Parsing and SemVer
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SemVer } from '../src/sca/semver.mjs';
import { MultiLockfileParser } from '../src/sca/npm_auditor.mjs';
import { ScaEngine } from '../src/sca/sca_engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SCA_DIR = path.join(__dirname, 'fixtures', 'sca');

describe('SemVer 2.0.0 Evaluator Tests', () => {
  it('parses valid version strings and handles comparisons', () => {
    const v1 = new SemVer('1.2.3');
    const v2 = new SemVer('1.2.4');
    const v3 = new SemVer('2.0.0');

    assert.strictEqual(v1.compare(v2), -1);
    assert.strictEqual(v2.compare(v1), 1);
    assert.strictEqual(v1.compare('1.2.3'), 0);
    assert.strictEqual(v3.compare(v1), 1);
  });

  it('evaluates caret, tilde, and OR ranges correctly', () => {
    const v = new SemVer('1.2.3');
    assert.ok(v.satisfies('^1.2.0'));
    assert.ok(v.satisfies('~1.2.0'));
    assert.ok(v.satisfies('< 2.0.0'));
    assert.ok(v.satisfies('< 1.0.0 || >= 1.2.0'));
    assert.strictEqual(v.satisfies('< 1.0.0'), false);
    assert.strictEqual(v.satisfies('^2.0.0'), false);
  });

  it('parses and compares 4-part versions correctly', () => {
    const v1 = new SemVer('1.2.3.4');
    const v2 = new SemVer('1.2.3.0');
    const v3 = new SemVer('1.2.3.5');

    assert.strictEqual(v1.valid, true);
    assert.strictEqual(v1.major, 1);
    assert.strictEqual(v1.minor, 2);
    assert.strictEqual(v1.patch, 3);
    assert.strictEqual(v1.revision, 4);

    assert.strictEqual(v1.compare(v2), 1);
    assert.strictEqual(v1.compare(v3), -1);
    assert.strictEqual(v1.compare('1.2.3.4'), 0);
    assert.ok(v1.satisfies('>= 1.2.3'));
    assert.ok(v1.satisfies('< 1.2.3.5'));
  });
});

describe('MultiLockfileParser & ScaEngine Tests', () => {
  it('parses package-lock.json v3 and audits vulnerabilities', () => {
    const lockPath = path.join(SCA_DIR, 'package-lock.json');
    const content = fs.readFileSync(lockPath, 'utf8');
    const pkgs = MultiLockfileParser.parsePackageLock(content);

    assert.ok(pkgs.length >= 3);
    const lodash = pkgs.find((p) => p.name === 'lodash');
    assert.ok(lodash);
    assert.strictEqual(lodash.version, '4.17.11');

    const engine = new ScaEngine();
    const findings = engine.auditPackages(pkgs, lockPath);

    assert.ok(findings.length > 0);
    assert.ok(findings.some((f) => f.package === 'lodash' && f.cveId === 'CVE-2019-10744'));
    assert.ok(findings.some((f) => f.package === 'axios' && f.cveId === 'CVE-2023-45857'));
  });

  it('parses pnpm-lock.yaml and audits packages', () => {
    const lockPath = path.join(SCA_DIR, 'pnpm-lock.yaml');
    const content = fs.readFileSync(lockPath, 'utf8');
    const pkgs = MultiLockfileParser.parsePnpmLock(content);

    assert.ok(pkgs.length >= 2);
    const engine = new ScaEngine();
    const findings = engine.auditPackages(pkgs, lockPath);
    assert.ok(findings.some((f) => f.package === 'lodash'));
  });

  it('parses yarn.lock and audits packages', () => {
    const lockPath = path.join(SCA_DIR, 'yarn.lock');
    const content = fs.readFileSync(lockPath, 'utf8');
    const pkgs = MultiLockfileParser.parseYarnLock(content);

    assert.ok(pkgs.length >= 2);
    const engine = new ScaEngine();
    const findings = engine.auditPackages(pkgs, lockPath);
    assert.ok(findings.some((f) => f.package === 'axios'));
  });
});
