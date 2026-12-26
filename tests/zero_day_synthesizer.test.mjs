import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AdvisoryIngestionEngine,
  NormalizedSecurityAdvisory,
  ZeroDayRuleSynthesizer,
  SynthesizedRuleReceipt,
  AdvisorySource
} from '../src/cve/zero_day_synthesizer.mjs';
import { JsTsScanner } from '../src/index.mjs';

describe('Autonomous Automated CVE Ingestion & Zero-Day Rule Synthesizer Suite', () => {
  it('normalizes NVD 2.0 API vulnerability JSON payload', () => {
    const engine = new AdvisoryIngestionEngine();
    const nvdPayload = {
      cve: {
        id: 'CVE-2026-9999',
        descriptions: [
          { lang: 'en', value: 'Command injection vulnerability in package test-exec before 2.0.0 via child_process.exec' }
        ],
        weaknesses: [
          { description: [{ lang: 'en', value: 'CWE-78' }] }
        ],
        metrics: {
          cvssMetricV31: [
            {
              cvssData: {
                baseScore: 9.8,
                vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
                baseSeverity: 'CRITICAL'
              }
            }
          ]
        },
        references: [
          { url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-9999' }
        ]
      }
    };

    const advisory = engine.ingest(nvdPayload);
    assert.ok(advisory instanceof NormalizedSecurityAdvisory);
    assert.equal(advisory.id, 'CVE-2026-9999');
    assert.equal(advisory.cveId, 'CVE-2026-9999');
    assert.equal(advisory.source, AdvisorySource.NVD_API_2_0);
    assert.equal(advisory.severity, 'CRITICAL');
    assert.equal(advisory.cvssScore, 9.8);
    assert.deepEqual(advisory.cweIds, ['CWE-78']);
  });

  it('normalizes GitHub Security Advisory (GHSA) REST payload', () => {
    const engine = new AdvisoryIngestionEngine();
    const ghsaPayload = {
      ghsa_id: 'GHSA-abcd-1234-wxyz',
      cve_id: 'CVE-2026-8888',
      summary: 'Prototype pollution in fast-merge',
      description: 'Object merge method allows __proto__ property injection',
      severity: 'high',
      cwes: ['CWE-1321'],
      vulnerabilities: [
        {
          package: { name: 'fast-merge' },
          vulnerable_version_range: '< 1.4.0'
        }
      ],
      references: ['https://github.com/advisories/GHSA-abcd-1234-wxyz']
    };

    const advisory = engine.ingest(ghsaPayload);
    assert.equal(advisory.id, 'GHSA-abcd-1234-wxyz');
    assert.equal(advisory.cveId, 'CVE-2026-8888');
    assert.equal(advisory.packageName, 'fast-merge');
    assert.equal(advisory.severity, 'HIGH');
    assert.deepEqual(advisory.cweIds, ['CWE-1321']);
  });

  it('normalizes Open Source Vulnerability (OSV) v1 payload', () => {
    const engine = new AdvisoryIngestionEngine();
    const osvPayload = {
      schema_version: '1.4.0',
      id: 'OSV-2026-5555',
      aliases: ['CVE-2026-5555'],
      summary: 'Arbitrary file read via path traversal in serve-dir',
      details: 'Unvalidated path parameter allows path traversal in fs.readFile',
      affected: [
        {
          package: { name: 'serve-dir' },
          ranges: [
            {
              events: [{ introduced: '0' }, { fixed: '1.2.0' }]
            }
          ]
        }
      ]
    };

    const advisory = engine.ingest(osvPayload);
    assert.equal(advisory.id, 'OSV-2026-5555');
    assert.equal(advisory.cveId, 'CVE-2026-5555');
    assert.equal(advisory.packageName, 'serve-dir');
    assert.equal(advisory.affectedVersions, '< 1.2.0');
  });

  it('synthesizes AST detection rule with dual positive/negative test fixtures', () => {
    const synth = new ZeroDayRuleSynthesizer();
    const adv = new NormalizedSecurityAdvisory({
      id: 'CVE-2026-7777',
      cveId: 'CVE-2026-7777',
      summary: 'Command injection via child_process.exec',
      cweIds: ['CWE-78'],
      severity: 'CRITICAL'
    });

    const ruleConfig = synth.synthesizeRule(adv);
    assert.equal(ruleConfig.id, 'SYNTH-CVE-2026-7777');
    assert.equal(ruleConfig.cwe, 'CWE-78');
    assert.equal(ruleConfig.severity, 'CRITICAL');
    assert.equal(ruleConfig.match.type, 'CallExpression');
    assert.equal(ruleConfig.match.property, 'exec');

    const snippets = synth.generateTestSnippets(ruleConfig);
    assert.ok(snippets.positiveSnippet.includes('exec(untrustedInput)'));
    assert.ok(snippets.negativeSnippet.includes('untrustedInput'));
    assert.ok(snippets.negativeSnippet.includes('exec('));
  });

  it('verifies synthesized rule via dual-fixture scanning and SMT solver', () => {
    const synth = new ZeroDayRuleSynthesizer();
    const adv = new NormalizedSecurityAdvisory({
      id: 'CVE-2026-1111',
      summary: 'Code execution vulnerability in script evaluation engine',
      cweIds: ['CWE-94'],
      severity: 'CRITICAL'
    });

    const ruleConfig = synth.synthesizeRule(adv);
    const receipt = synth.verifySynthesizedRule(ruleConfig);

    assert.ok(receipt instanceof SynthesizedRuleReceipt);
    assert.equal(receipt.positiveTriggered, true, 'Positive fixture must trigger finding');
    assert.equal(receipt.negativeSuppressed, true, 'Negative sanitized fixture must produce zero findings');
    assert.equal(receipt.smtVerified, true, 'SMT satisfiability constraints must verify reachability');
    assert.equal(receipt.verified, true);

    const summary = synth.formatReceipt(receipt);
    assert.ok(summary.includes('VERIFIED ZERO-DAY RULE'));
    assert.ok(summary.includes('SYNTH-CVE-2026-1111'));
  });

  it('synthesizes DOM XSS AssignmentExpression rule and verifies clean suppression', () => {
    const synth = new ZeroDayRuleSynthesizer();
    const adv = new NormalizedSecurityAdvisory({
      id: 'CVE-2026-2222',
      summary: 'DOM XSS via innerHTML assignment in widget renderer',
      cweIds: ['CWE-79'],
      severity: 'HIGH'
    });

    const ruleConfig = synth.synthesizeRule(adv);
    assert.equal(ruleConfig.match.type, 'AssignmentExpression');
    assert.equal(ruleConfig.match.property, 'innerHTML');

    const receipt = synth.verifySynthesizedRule(ruleConfig);
    assert.equal(receipt.verified, true);
    assert.equal(receipt.positiveTriggered, true);
    assert.equal(receipt.negativeSuppressed, true);
  });

  it('integrates seamlessly with JsTsScanner prototype methods', () => {
    const scanner = new JsTsScanner();
    const adv = {
      id: 'CVE-2026-3333',
      title: 'Server-side request forgery in request handler',
      cwe: 'CWE-918',
      severity: 'HIGH'
    };

    const ruleConfig = scanner.synthesizeZeroDayRule(adv);
    assert.equal(ruleConfig.cwe, 'CWE-918');

    const receipt = scanner.verifySynthesizedRule(ruleConfig);
    assert.equal(receipt.verified, true);
  });
});
