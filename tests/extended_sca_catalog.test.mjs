// Role: Unit Test Suite for Extended SCA Catalog, OSV/GHSA Parser & Signed Snapshots
import { describe, it } from 'node:test';
import assert from 'node:assert';
import {
  ExtendedCatalogSync,
  CURATED_EXTENDED_ADVISORIES,
  parseOsv,
  parseGhsa,
  parseOsvEventsToRange,
  canonicalizeJson,
  computeSha256
} from '../src/sca/extended_catalog_sync.mjs';
import { ScaEngine } from '../src/sca/sca_engine.mjs';

describe('Canonical JSON & SHA-256 Hashing', () => {
  it('sorts keys deterministically regardless of insertion order', () => {
    const objA = { z: 1, b: 2, a: { y: 10, x: 20 } };
    const objB = { a: { x: 20, y: 10 }, b: 2, z: 1 };
    assert.strictEqual(canonicalizeJson(objA), canonicalizeJson(objB));
    assert.strictEqual(computeSha256(objA), computeSha256(objB));
  });

  it('handles null, undefined, arrays, and primitives correctly', () => {
    const payload = {
      title: 'Test Advisory',
      cve: null,
      tags: ['npm', 'security'],
      score: 7.5,
      active: true,
      extra: undefined
    };
    const canonical = canonicalizeJson(payload);
    assert.ok(canonical.startsWith('{"active":true'));
    assert.ok(!canonical.includes('"extra"'));
    assert.strictEqual(typeof computeSha256(canonical), 'string');
    assert.strictEqual(computeSha256(canonical).length, 64);
  });
});

describe('OSV & GHSA Parser & Range Normalizer', () => {
  it('converts OSV event lists to valid semver ranges', () => {
    const events1 = [{ introduced: '0' }, { fixed: '4.4.1' }];
    assert.strictEqual(parseOsvEventsToRange(events1), '< 4.4.1');

    const events2 = [{ introduced: '1.2.0' }, { fixed: '1.2.4' }];
    assert.strictEqual(parseOsvEventsToRange(events2), '>= 1.2.0 < 1.2.4');

    const events3 = [{ introduced: '1.0.0' }, { last_affected: '1.5.0' }];
    assert.strictEqual(parseOsvEventsToRange(events3), '>= 1.0.0 <= 1.5.0');

    const eventsMultiple = [
      { introduced: '1.0.0' },
      { fixed: '1.0.5' },
      { introduced: '2.0.0' },
      { fixed: '2.0.8' }
    ];
    assert.strictEqual(
      parseOsvEventsToRange(eventsMultiple),
      '>= 1.0.0 < 1.0.5 || >= 2.0.0 < 2.0.8'
    );
  });

  it('parses standard OSV JSON record into normalized advisory format', () => {
    const sampleOsv = {
      schema_version: '1.4.0',
      id: 'OSV-2024-9999',
      aliases: ['CVE-2024-99999', 'GHSA-xxxx-yyyy-zzzz'],
      summary: 'Prototype Pollution in sample-lib',
      details: 'Attacker controlled keys pollute prototype chain.',
      affected: [
        {
          package: {
            ecosystem: 'npm',
            name: 'sample-lib'
          },
          ranges: [
            {
              type: 'SEMVER',
              events: [{ introduced: '0' }, { fixed: '2.5.0' }]
            }
          ],
          database_specific: {
            cvss_score: 8.8,
            severity: 'HIGH',
            cwe_ids: ['CWE-1321']
          }
        }
      ]
    };

    const parsed = parseOsv(sampleOsv);
    assert.strictEqual(parsed.length, 1);
    assert.strictEqual(parsed[0].package, 'sample-lib');
    assert.strictEqual(parsed[0].cve, 'CVE-2024-99999');
    assert.strictEqual(parsed[0].vulnerableVersions, '< 2.5.0');
    assert.strictEqual(parsed[0].patchedVersions, '>= 2.5.0');
    assert.strictEqual(parsed[0].severity, 'HIGH');
    assert.strictEqual(parsed[0].cvssScore, 8.8);
    assert.strictEqual(parsed[0].cweId, 'CWE-1321');
  });

  it('parses GitHub Advisory (GHSA) record into normalized advisory format', () => {
    const sampleGhsa = {
      id: 'GHSA-1234-5678-90ab',
      cve_id: 'CVE-2024-8888',
      summary: 'SQL Injection in sample-orm',
      description: 'Raw SQL construction allows bypass of query validation.',
      severity: 'CRITICAL',
      cvss: {
        score: 9.8,
        vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
      },
      cwes: [{ cwe_id: 'CWE-89' }],
      vulnerabilities: [
        {
          package: {
            name: 'sample-orm',
            ecosystem: 'npm'
          },
          vulnerable_version_range: '< 3.1.2',
          first_patched_version: '3.1.2'
        }
      ]
    };

    const parsed = parseGhsa(sampleGhsa);
    assert.strictEqual(parsed.length, 1);
    assert.strictEqual(parsed[0].package, 'sample-orm');
    assert.strictEqual(parsed[0].cve, 'CVE-2024-8888');
    assert.strictEqual(parsed[0].vulnerableVersions, '< 3.1.2');
    assert.strictEqual(parsed[0].severity, 'CRITICAL');
    assert.strictEqual(parsed[0].cvssScore, 9.8);
    assert.strictEqual(parsed[0].cweId, 'CWE-89');
  });
});

describe('ExtendedCatalogSync Offline Indexing & Querying', () => {
  it('loads curated advisories and queries by package and version', () => {
    const sync = new ExtendedCatalogSync({ loadCurated: true });
    assert.ok(sync.getAllAdvisories().length >= CURATED_EXTENDED_ADVISORIES.length);

    // fast-xml-parser < 4.4.1
    const matchesVuln = sync.queryPackage('fast-xml-parser', '4.4.0');
    assert.ok(matchesVuln.length > 0);
    assert.strictEqual(matchesVuln[0].cve, 'CVE-2024-41818');

    const matchesSafe = sync.queryPackage('fast-xml-parser', '4.4.1');
    assert.strictEqual(matchesSafe.length, 0);

    // tar < 6.1.9
    const tarVuln = sync.queryPackage('tar', '6.1.0');
    assert.ok(tarVuln.length > 0);
    assert.strictEqual(tarVuln[0].cve, 'CVE-2021-37701');

    const tarSafe = sync.queryPackage('tar', '6.1.9');
    assert.strictEqual(tarSafe.length, 0);
  });

  it('imports OSV batch data and prevents duplicates', () => {
    const sync = new ExtendedCatalogSync({ loadCurated: false });
    assert.strictEqual(sync.getAllAdvisories().length, 0);

    const osvBatch = [
      {
        id: 'OSV-TEST-001',
        aliases: ['CVE-2024-11111'],
        summary: 'Test Adv 1',
        affected: [
          {
            package: { name: 'vuln-lib-a', ecosystem: 'npm' },
            ranges: [{ events: [{ introduced: '0' }, { fixed: '1.0.0' }] }]
          }
        ]
      },
      {
        id: 'OSV-TEST-002',
        aliases: ['CVE-2024-22222'],
        summary: 'Test Adv 2',
        affected: [
          {
            package: { name: 'vuln-lib-b', ecosystem: 'npm' },
            ranges: [{ events: [{ introduced: '2.0.0' }, { fixed: '2.5.0' }] }]
          }
        ]
      }
    ];

    const added = sync.importOsvBatch(osvBatch);
    assert.strictEqual(added.length, 2);
    assert.strictEqual(sync.getAllAdvisories().length, 2);

    // Re-importing duplicate records should be ignored
    const reAdded = sync.importOsvBatch(osvBatch);
    assert.strictEqual(reAdded.length, 0);
    assert.strictEqual(sync.getAllAdvisories().length, 2);
  });
});

describe('Cryptographic Snapshot Signing & Verification', () => {
  it('creates a signed snapshot and verifies integrity successfully', () => {
    const sync = new ExtendedCatalogSync({ loadCurated: true });
    const snapshot = sync.createSnapshot(null, { author: 'WebSec-Nexus' });

    assert.ok(snapshot.manifest);
    assert.strictEqual(snapshot.manifest.itemCount, snapshot.items.length);
    assert.ok(snapshot.manifest.manifestHash);
    assert.ok(snapshot.items.length > 0);

    const verifyResult = sync.verifySnapshot(snapshot);
    assert.strictEqual(verifyResult.valid, true);
    assert.strictEqual(verifyResult.error, null);
    assert.strictEqual(verifyResult.count, snapshot.items.length);
  });

  it('detects tampered advisory payload inside snapshot', () => {
    const sync = new ExtendedCatalogSync({ loadCurated: true });
    const snapshot = sync.createSnapshot();

    // Tamper with first advisory title
    const tampered = JSON.parse(JSON.stringify(snapshot));
    tampered.items[0].advisory.title = 'Malicious Tampered Title';

    const verifyResult = sync.verifySnapshot(tampered);
    assert.strictEqual(verifyResult.valid, false);
    assert.ok(verifyResult.error.includes('Checksum mismatch'));
  });

  it('detects tampered manifest hash', () => {
    const sync = new ExtendedCatalogSync({ loadCurated: true });
    const snapshot = sync.createSnapshot();

    const tampered = JSON.parse(JSON.stringify(snapshot));
    tampered.manifest.manifestHash = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef';

    const verifyResult = sync.verifySnapshot(tampered);
    assert.strictEqual(verifyResult.valid, false);
    assert.ok(verifyResult.error.includes('Manifest integrity signature mismatch'));
  });

  it('exports and imports verified bundle', () => {
    const sync1 = new ExtendedCatalogSync({ loadCurated: true });
    const bundleJson = sync1.exportBundle({ source: 'test-suite' });

    const sync2 = new ExtendedCatalogSync({ loadCurated: false });
    const result = sync2.importBundle(bundleJson, true);

    assert.strictEqual(result.valid, true);
    assert.strictEqual(result.imported, sync1.getAllAdvisories().length);
    assert.strictEqual(sync2.getAllAdvisories().length, sync1.getAllAdvisories().length);
  });
});

describe('ScaEngine Extended Catalog Integration', () => {
  it('detects extended curated advisories alongside built-in advisories', () => {
    const engine = new ScaEngine();
    const pkgs = [
      { name: 'lodash', version: '4.17.11' }, // in built-in KB (CVE-2019-10744)
      { name: 'fast-xml-parser', version: '4.3.0' }, // in extended catalog (CVE-2024-41818)
      { name: 'ws', version: '8.17.0' } // in extended catalog (CVE-2024-37890)
    ];

    const findings = engine.auditPackages(pkgs, 'package-lock.json');
    assert.ok(findings.length >= 3);

    const lodashFinding = findings.find((f) => f.package === 'lodash');
    assert.ok(lodashFinding);
    assert.strictEqual(lodashFinding.cveId, 'CVE-2019-10744');

    const xmlFinding = findings.find((f) => f.package === 'fast-xml-parser');
    assert.ok(xmlFinding);
    assert.strictEqual(xmlFinding.cveId, 'CVE-2024-41818');

    const wsFinding = findings.find((f) => f.package === 'ws');
    assert.ok(wsFinding);
    assert.strictEqual(wsFinding.cveId, 'CVE-2024-37890');
  });
});
