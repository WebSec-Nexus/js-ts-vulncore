import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  DifferentialSbomGenerator,
  DifferentialSbomReport,
  DriftReceipt,
  SbomStandard,
  CodebaseDriftWatcher
} from '../src/sbom/codebase_drift_sbom.mjs';
import { JsTsScanner } from '../src/index.mjs';

describe('Continuous Dynamic Codebase Drift Watcher & Differential SBOM Suite', () => {
  it('generates a valid CycloneDX 1.5 JSON SBOM for the current repository', () => {
    const generator = new DifferentialSbomGenerator({ standard: SbomStandard.CYCLONEDX_1_5 });
    const sbom = generator.generateSbom(process.cwd());

    assert.equal(sbom.bomFormat, 'CycloneDX');
    assert.equal(sbom.specVersion, '1.5');
    assert.ok(sbom.serialNumber.startsWith('urn:uuid:'));
    assert.equal(sbom.metadata.component.name, 'js-ts-vulncore');
    assert.ok(Array.isArray(sbom.components));
    assert.ok(sbom.components.length > 0);

    // Verify component structure
    const firstComp = sbom.components[0];
    assert.ok(firstComp.name);
    assert.ok(firstComp.version);
    assert.ok(firstComp.purl);
    assert.ok(Array.isArray(firstComp.licenses));
  });

  it('generates a valid SPDX 2.3 JSON SBOM for the current repository', () => {
    const generator = new DifferentialSbomGenerator({ standard: SbomStandard.SPDX_2_3 });
    const sbom = generator.generateSbom(process.cwd(), { standard: SbomStandard.SPDX_2_3 });

    assert.equal(sbom.spdxVersion, 'SPDX-2.3');
    assert.equal(sbom.dataLicense, 'CC0-1.0');
    assert.ok(sbom.SPDXID.startsWith('SPDXRef-DOCUMENT'));
    assert.ok(Array.isArray(sbom.packages));
    assert.ok(Array.isArray(sbom.relationships));

    const rootPkg = sbom.packages.find((p) => p.SPDXID === 'SPDXRef-RootPackage');
    assert.ok(rootPkg);
    assert.equal(rootPkg.name, 'js-ts-vulncore');
  });

  it('computes differential drift detecting added, removed, and modified components', () => {
    const generator = new DifferentialSbomGenerator();

    const baselineSbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { name: 'express', version: '4.18.2', hashes: [{ alg: 'SHA256', content: 'aaa111' }], licenses: [{ license: { id: 'MIT' } }] },
        { name: 'old-pkg', version: '1.0.0', hashes: [{ alg: 'SHA256', content: 'bbb222' }], licenses: [{ license: { id: 'Apache-2.0' } }] },
        { name: 'tamper-pkg', version: '2.0.0', hashes: [{ alg: 'SHA256', content: 'ccc333' }], licenses: [{ license: { id: 'MIT' } }] }
      ]
    };

    const currentSbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { name: 'express', version: '4.19.2', hashes: [{ alg: 'SHA256', content: 'aaa112' }], licenses: [{ license: { id: 'MIT' } }] },
        { name: 'new-pkg', version: '1.0.0', hashes: [{ alg: 'SHA256', content: 'ddd444' }], licenses: [{ license: { id: 'BSD-3-Clause' } }] },
        { name: 'tamper-pkg', version: '2.0.0', hashes: [{ alg: 'SHA256', content: 'tampered-hash-999' }], licenses: [{ license: { id: 'MIT' } }] }
      ]
    };

    const drift = generator.computeDrift(baselineSbom, currentSbom);

    assert.equal(drift.hasDrift(), true);
    assert.equal(drift.addedComponents.length, 1);
    assert.equal(drift.addedComponents[0].name, 'new-pkg');

    assert.equal(drift.removedComponents.length, 1);
    assert.equal(drift.removedComponents[0].name, 'old-pkg');

    assert.equal(drift.versionDeltas.length, 1);
    assert.equal(drift.versionDeltas[0].name, 'express');
    assert.equal(drift.versionDeltas[0].baselineVersion, '4.18.2');
    assert.equal(drift.versionDeltas[0].currentVersion, '4.19.2');

    assert.equal(drift.hashMismatches.length, 1);
    assert.equal(drift.hashMismatches[0].name, 'tamper-pkg');
    assert.equal(drift.hashMismatches[0].baselineHash, 'ccc333');
    assert.equal(drift.hashMismatches[0].currentHash, 'tampered-hash-999');

    assert.ok(drift.riskScoreDelta >= 10.0, 'Hash tampering should elevate risk delta');
  });

  it('detects newly introduced CVE/GHSA supply-chain vulnerabilities in drift', () => {
    const generator = new DifferentialSbomGenerator();

    const baselineSbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: []
    };

    // Adding vulnerable lodash 4.17.20
    const currentSbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      components: [
        { name: 'lodash', version: '4.17.20', hashes: [{ alg: 'SHA256', content: 'fff000' }] }
      ]
    };

    const drift = generator.computeDrift(baselineSbom, currentSbom);

    assert.equal(drift.hasDrift(), true);
    assert.ok(drift.vulnerabilityDeltas.length > 0);
    const vuln = drift.vulnerabilityDeltas[0];
    assert.equal(vuln.component, 'lodash');
    assert.ok(vuln.vulnerabilities.length > 0);
    assert.ok(vuln.vulnerabilities.some((v) => (v.cve || v.cveId || v.id || '').includes('CVE-') || v.package === 'lodash'));
  });

  it('cryptographically signs and verifies differential drift manifests', () => {
    const generator = new DifferentialSbomGenerator();
    const drift = new DifferentialSbomReport({
      reportId: 'DRIFT-TEST-001',
      addedComponents: [{ name: 'a' }],
      summary: { driftSeverity: 'LOW', baselineTotal: 1, currentTotal: 2, netChange: 1 }
    });

    const secretKey = 'test-audit-signing-secret';
    const receipt = generator.signDriftManifest(drift, secretKey);

    assert.ok(receipt instanceof DriftReceipt);
    assert.ok(receipt.signature.length > 0);
    assert.ok(receipt.manifestHash.length > 0);

    const valid = generator.verifyDriftManifest(drift, receipt, secretKey);
    assert.equal(valid, true);

    const invalidSecret = generator.verifyDriftManifest(drift, receipt, 'wrong-secret');
    assert.equal(invalidSecret, false);

    // Tampering report
    drift.addedComponents.push({ name: 'tampered' });
    const tampered = generator.verifyDriftManifest(drift, receipt, secretKey);
    assert.equal(tampered, false);
  });

  it('formats human-readable drift summary report cleanly', () => {
    const generator = new DifferentialSbomGenerator();
    const drift = new DifferentialSbomReport({
      reportId: 'DRIFT-FORMAT-001',
      standard: SbomStandard.CYCLONEDX_1_5,
      addedComponents: [{ name: 'axios', version: '1.6.0' }],
      versionDeltas: [{ name: 'react', baselineVersion: '18.2.0', currentVersion: '19.0.0', isUpgrade: true }],
      summary: { baselineTotal: 10, currentTotal: 11, netChange: 1, driftSeverity: 'LOW' }
    });

    const summary = generator.formatDriftSummary(drift);
    assert.ok(summary.includes('Differential SBOM & Codebase Drift Report'));
    assert.ok(summary.includes('DRIFT-FORMAT-001'));
    assert.ok(summary.includes('react: 18.2.0 ➔ 19.0.0 ⬆️'));
  });

  it('manages CodebaseDriftWatcher start and close lifecycle cleanly', () => {
    const watcher = new CodebaseDriftWatcher(process.cwd(), {
      debounceMs: 50,
      onDrift: () => {}
    });

    watcher.start();
    assert.equal(watcher.closed, false);

    watcher.close();
    assert.equal(watcher.closed, true);
    assert.equal(watcher.watcher, null);
    assert.equal(watcher._timer, null);
  });

  it('integrates seamlessly with JsTsScanner prototype methods', () => {
    const scanner = new JsTsScanner();
    const sbom = scanner.generateSbom(process.cwd());
    assert.ok(sbom.components.length > 0);

    const drift = scanner.computeSbomDrift(sbom, sbom);
    assert.equal(drift.hasDrift(), false);
  });
});
