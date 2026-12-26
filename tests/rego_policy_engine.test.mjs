import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  RegoPolicyEngine,
  DEFAULT_ENTERPRISE_POLICY
} from '../src/policy/rego_policy_engine.mjs';

describe('Enterprise OPA / Rego Policy Enforcement Engine', () => {
  it('allows clean scan results when no violations exist', () => {
    const engine = new RegoPolicyEngine();
    const result = engine.evaluate({
      findings: [
        { ruleId: 'JS-SEC-004', severity: 'MEDIUM', cvssScore: 6.5, filePath: 'src/utils.js', line: 10 }
      ],
      dependencies: [
        { name: 'lodash', version: '4.17.21', license: 'MIT' }
      ]
    });

    assert.equal(result.allow, true);
    assert.equal(result.violations.length, 0);
    assert.equal(result.summary.maxObservedCvss, 6.5);
  });

  it('rejects scan when finding exceeds maximum allowed CVSS score', () => {
    const engine = new RegoPolicyEngine({
      policy: { maxCvssScore: 7.0, maxCriticalFindings: 10 }
    });

    const result = engine.evaluate({
      findings: [
        { ruleId: 'JS-SEC-001', severity: 'CRITICAL', cvssScore: 9.8, filePath: 'src/merge.js', line: 15 }
      ]
    });

    assert.equal(result.allow, false);
    assert.equal(result.violations.length, 1);
    assert.equal(result.violations[0].rule, 'max_cvss_score_exceeded');
    assert.ok(result.violations[0].message.includes('9.8'));
  });

  it('detects prohibited CWE vulnerabilities', () => {
    const engine = new RegoPolicyEngine({
      policy: { disallowedCwes: ['CWE-78', 'CWE-1321'] }
    });

    const result = engine.evaluate({
      findings: [
        { ruleId: 'JS-SEC-003', severity: 'CRITICAL', cvssScore: 9.8, cwe: 'CWE-78', filePath: 'src/cmd.js', line: 5 }
      ]
    });

    assert.equal(result.allow, false);
    const violation = result.violations.find((v) => v.rule === 'disallowed_cwe_detected');
    assert.ok(violation);
    assert.equal(violation.severity, 'CRITICAL');
  });

  it('enforces maximum critical and high finding limits', () => {
    const engine = new RegoPolicyEngine({
      policy: { maxCriticalFindings: 0, maxHighFindings: 1 }
    });

    const result = engine.evaluate({
      findings: [
        { ruleId: 'JS-SEC-002', severity: 'HIGH', cvssScore: 7.5 },
        { ruleId: 'JS-SEC-005', severity: 'HIGH', cvssScore: 7.5 }
      ]
    });

    assert.equal(result.allow, false);
    const violation = result.violations.find((v) => v.rule === 'high_findings_limit_exceeded');
    assert.ok(violation);
  });

  it('detects prohibited and unapproved software licenses', () => {
    const engine = new RegoPolicyEngine({
      policy: {
        deniedLicenses: ['GPL-3.0', 'AGPL-3.0'],
        allowedLicenses: ['MIT', 'Apache-2.0']
      }
    });

    const result = engine.evaluate({
      dependencies: [
        { name: 'copyleft-pkg', version: '1.0.0', license: 'GPL-3.0' },
        { name: 'odd-license-pkg', version: '2.0.0', license: 'EPL-2.0' },
        { name: 'clean-pkg', version: '3.0.0', license: 'MIT' }
      ]
    });

    assert.equal(result.allow, false);
    assert.ok(result.violations.some((v) => v.rule === 'prohibited_license_detected'));
    assert.ok(result.violations.some((v) => v.rule === 'unapproved_license_detected'));
  });

  it('parses declarative Rego file syntax', () => {
    const rego = `
      package security.policy

      max_cvss_score := 7.2
      max_critical := 0
      max_high := 1
      denied_licenses := ["AGPL-3.0", "GPL-2.0"]
      allowed_licenses := ["MIT", "Apache-2.0"]
      disallowed_cwes := ["CWE-89", "CWE-78"]
    `;

    const engine = new RegoPolicyEngine();
    engine.parseRegoSource(rego);

    assert.equal(engine.policy.maxCvssScore, 7.2);
    assert.equal(engine.policy.maxCriticalFindings, 0);
    assert.equal(engine.policy.maxHighFindings, 1);
    assert.deepEqual(engine.policy.deniedLicenses, ['AGPL-3.0', 'GPL-2.0']);
    assert.deepEqual(engine.policy.allowedLicenses, ['MIT', 'Apache-2.0']);
    assert.deepEqual(engine.policy.disallowedCwes, ['CWE-89', 'CWE-78']);
  });
});
