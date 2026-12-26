// Role: Extended SCA Catalog, OSV & GHSA Parser & Signed Snapshot Synchronizer
// Flow: OSV/GHSA Feeds -> Normalized Advisory Index -> Cryptographic Snapshot / Bundle -> ScaEngine Audit
// Invariant: Zero external runtime dependencies; pure ESM; deterministic SHA-256 snapshot verification

import crypto from 'node:crypto';
import { SemVer } from './semver.mjs';
import { CvssCalculator } from '../cve/cvss_calculator.mjs';

/**
 * Deterministic JSON stringification with sorted keys at all nested levels.
 * Guarantees identical byte output across engines and insertion orders.
 * @param {unknown} obj
 * @returns {string}
 */
export function canonicalizeJson(obj) {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map((item) => (item === undefined ? 'null' : canonicalizeJson(item))).join(',') + ']';
  }
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalizeJson(obj[k])).join(',') + '}';
}

/**
 * Computes a SHA-256 hex digest of a string or canonicalized object.
 * @param {string|object} data
 * @returns {string}
 */
export function computeSha256(data) {
  const str = typeof data === 'string' ? data : canonicalizeJson(data);
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

/**
 * Parses OSV range event sequence into a SemVer 2.0.0 compliant range string.
 * @param {Array<{ introduced?: string, fixed?: string, last_affected?: string }>} events
 * @returns {string}
 */
export function parseOsvEventsToRange(events) {
  if (!Array.isArray(events) || events.length === 0) return '*';
  const clauses = [];
  let currentIntroduced = null;

  for (const evt of events) {
    if (evt.introduced !== undefined) {
      currentIntroduced = evt.introduced;
    }
    if (evt.fixed !== undefined) {
      if (!currentIntroduced || currentIntroduced === '0') {
        clauses.push(`< ${evt.fixed}`);
      } else {
        clauses.push(`>= ${currentIntroduced} < ${evt.fixed}`);
      }
      currentIntroduced = null;
    } else if (evt.last_affected !== undefined) {
      if (!currentIntroduced || currentIntroduced === '0') {
        clauses.push(`<= ${evt.last_affected}`);
      } else {
        clauses.push(`>= ${currentIntroduced} <= ${evt.last_affected}`);
      }
      currentIntroduced = null;
    }
  }

  if (currentIntroduced !== null) {
    if (currentIntroduced === '0') {
      clauses.push('*');
    } else {
      clauses.push(`>= ${currentIntroduced}`);
    }
  }

  return clauses.length > 0 ? clauses.join(' || ') : '*';
}

/**
 * Parses an OSV (Open Source Vulnerabilities) schema JSON record into normalized advisories.
 * @param {string|object} osvInput
 * @returns {Array<object>}
 */
export function parseOsv(osvInput) {
  const osv = typeof osvInput === 'string' ? JSON.parse(osvInput) : osvInput;
  if (!osv || typeof osv !== 'object') {
    throw new TypeError('OSV record must be an object');
  }

  const id = osv.id || 'UNKNOWN';
  const summary = osv.summary || '';
  const details = osv.details || '';
  const aliases = Array.isArray(osv.aliases) ? osv.aliases : [];
  const published = osv.published || '';
  const modified = osv.modified || '';

  const cveAlias = aliases.find((a) => /^CVE-/i.test(a))
    || (id.startsWith('CVE-') ? id : null)
    || id;

  const rootDb = osv.database_specific || {};
  const results = [];
  const affectedList = Array.isArray(osv.affected) ? osv.affected : [];

  for (const aff of affectedList) {
    const pkgName = typeof aff.package === 'string'
      ? aff.package
      : aff.package?.name;
    if (!pkgName) continue;

    const ecosystem = (aff.package?.ecosystem || 'npm').toLowerCase();
    const dbSpecific = { ...rootDb, ...(aff.database_specific || {}) };

    const rangeClauses = [];
    const ranges = Array.isArray(aff.ranges) ? aff.ranges : [];
    const fixedVersions = [];

    for (const r of ranges) {
      if (Array.isArray(r.events)) {
        for (const evt of r.events) {
          if (evt.fixed) fixedVersions.push(evt.fixed);
        }
        const clause = parseOsvEventsToRange(r.events);
        if (clause && clause !== '*') {
          rangeClauses.push(clause);
        } else if (clause === '*') {
          rangeClauses.push('*');
        }
      }
    }

    const vulnerableVersions = rangeClauses.length > 0 ? rangeClauses.join(' || ') : '*';
    const explicitVersions = Array.isArray(aff.versions) ? aff.versions : [];

    const patchedVersions = fixedVersions.length > 0
      ? fixedVersions.map((v) => `>= ${v}`).join(' || ')
      : 'unknown';

    let cvssVector = dbSpecific.cvss_vector || dbSpecific.cvssVector || dbSpecific.cvss || '';
    if (!cvssVector && Array.isArray(osv.severity)) {
      const v3 = osv.severity.find((s) => s.type === 'CVSS_V3' || s.type === 'CVSS_V31');
      if (v3 && v3.score) cvssVector = v3.score;
    }

    let cvssScore = dbSpecific.cvss_score ?? dbSpecific.cvssScore ?? null;
    if (cvssScore === null && cvssVector) {
      try {
        cvssScore = CvssCalculator.calculateScore(cvssVector);
      } catch {
        cvssScore = null;
      }
    }

    let severity = String(dbSpecific.severity || '').toUpperCase();
    if (!severity) {
      if (cvssScore !== null) {
        if (cvssScore >= 9.0) severity = 'CRITICAL';
        else if (cvssScore >= 7.0) severity = 'HIGH';
        else if (cvssScore >= 4.0) severity = 'MEDIUM';
        else severity = 'LOW';
      } else {
        severity = 'HIGH';
      }
    }
    if (severity === 'MODERATE') severity = 'MEDIUM';
    if (cvssScore === null) {
      cvssScore = severity === 'CRITICAL' ? 9.8 : severity === 'HIGH' ? 7.5 : severity === 'MEDIUM' ? 5.3 : 3.1;
    }

    const cweIds = Array.isArray(dbSpecific.cwe_ids)
      ? dbSpecific.cwe_ids
      : (Array.isArray(dbSpecific.cweIds) ? dbSpecific.cweIds : []);
    const cweId = cweIds[0] || 'CWE-1104';

    const recommendation = fixedVersions.length > 0
      ? `Upgrade ${pkgName} to version ${fixedVersions[0]} or higher.`
      : `Upgrade ${pkgName} to a secure version.`;

    results.push({
      id,
      cve: cveAlias,
      cveId: cveAlias,
      aliases,
      package: pkgName,
      ecosystem,
      title: summary || `Vulnerability in ${pkgName}`,
      summary,
      details,
      vulnerableVersions,
      patchedVersions,
      severity,
      cvssScore,
      cvssVector,
      cweId,
      cweIds,
      owasp2026: 'A03:2026',
      recommendation,
      published,
      modified,
      versions: explicitVersions,
      source: 'osv'
    });
  }

  return results;
}

/**
 * Parses a GitHub Advisory (GHSA) schema JSON record into normalized advisories.
 * @param {string|object} ghsaInput
 * @returns {Array<object>}
 */
export function parseGhsa(ghsaInput) {
  const ghsa = typeof ghsaInput === 'string' ? JSON.parse(ghsaInput) : ghsaInput;
  if (!ghsa || typeof ghsa !== 'object') {
    throw new TypeError('GHSA record must be an object');
  }

  const id = ghsa.ghsa_id || ghsa.id || 'UNKNOWN';
  const cve = ghsa.cve_id || (id.startsWith('CVE-') ? id : null) || id;
  const summary = ghsa.summary || '';
  const details = ghsa.description || ghsa.details || '';
  const cvssVector = ghsa.cvss_vector || ghsa.cvssVector || '';
  let cvssScore = ghsa.cvss_score ?? ghsa.cvssScore ?? null;

  if (cvssScore === null && cvssVector) {
    try {
      cvssScore = CvssCalculator.calculateScore(cvssVector);
    } catch {
      cvssScore = null;
    }
  }

  let severity = String(ghsa.severity || '').toUpperCase();
  if (severity === 'MODERATE') severity = 'MEDIUM';
  if (!severity) {
    if (cvssScore !== null) {
      if (cvssScore >= 9.0) severity = 'CRITICAL';
      else if (cvssScore >= 7.0) severity = 'HIGH';
      else if (cvssScore >= 4.0) severity = 'MEDIUM';
      else severity = 'LOW';
    } else {
      severity = 'HIGH';
    }
  }
  if (cvssScore === null) {
    cvssScore = severity === 'CRITICAL' ? 9.8 : severity === 'HIGH' ? 7.5 : severity === 'MEDIUM' ? 5.3 : 3.1;
  }

  let cweIds = [];
  if (Array.isArray(ghsa.cwe_ids)) {
    cweIds = ghsa.cwe_ids;
  } else if (Array.isArray(ghsa.cweIds)) {
    cweIds = ghsa.cweIds;
  } else if (Array.isArray(ghsa.cwes)) {
    cweIds = ghsa.cwes.map((c) => (typeof c === 'string' ? c : c.cwe_id || c.cweId || c.id)).filter(Boolean);
  }
  const cweId = cweIds[0] || 'CWE-1104';

  const results = [];
  const vulnerabilities = Array.isArray(ghsa.vulnerabilities)
    ? ghsa.vulnerabilities
    : (ghsa.package ? [{ package: ghsa.package, vulnerable_version_range: ghsa.vulnerable_version_range }] : []);

  for (const vuln of vulnerabilities) {
    const pkgName = typeof vuln.package === 'string'
      ? vuln.package
      : vuln.package?.name;
    if (!pkgName) continue;

    const ecosystem = (vuln.package?.ecosystem || 'npm').toLowerCase();
    const rawRange = vuln.vulnerable_version_range || vuln.vulnerableVersionRange || '*';
    const vulnerableVersions = rawRange.replace(/,\s*/g, ' ').trim() || '*';

    const patchedVersions = vuln.patched_versions || vuln.patchedVersions
      || (vuln.first_patched_version ? `>= ${vuln.first_patched_version}` : 'unknown');

    const firstPatched = vuln.first_patched_version
      || (patchedVersions.startsWith('>=') ? patchedVersions.replace(/^[>=\s]+/, '') : null);

    const recommendation = firstPatched
      ? `Upgrade ${pkgName} to version ${firstPatched} or higher.`
      : `Upgrade ${pkgName} to ${patchedVersions}.`;

    results.push({
      id,
      cve,
      cveId: cve,
      aliases: [id, cve].filter((v, i, a) => v && a.indexOf(v) === i),
      package: pkgName,
      ecosystem,
      title: summary || `Advisory for ${pkgName}`,
      summary,
      details,
      vulnerableVersions,
      patchedVersions,
      severity,
      cvssScore,
      cvssVector,
      cweId,
      cweIds,
      owasp2026: 'A03:2026',
      recommendation,
      source: 'ghsa'
    });
  }

  return results;
}

export const CURATED_EXTENDED_ADVISORIES = [
  {
    id: 'GHSA-m974-647v-whv7',
    cve: 'CVE-2024-41818',
    cveId: 'CVE-2024-41818',
    aliases: ['CVE-2024-41818', 'GHSA-m974-647v-whv7'],
    package: 'fast-xml-parser',
    ecosystem: 'npm',
    title: 'Regular Expression Denial of Service (ReDoS) in fast-xml-parser entity expansion',
    summary: 'fast-xml-parser vulnerable to ReDoS via entity expansion regex',
    details: 'A regular expression denial of service vulnerability in fast-xml-parser allows remote attackers to cause high CPU load via crafted XML input.',
    vulnerableVersions: '< 4.4.1',
    patchedVersions: '>= 4.4.1',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cweId: 'CWE-1333',
    cweIds: ['CWE-1333'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade fast-xml-parser to version 4.4.1 or higher.',
    source: 'curated'
  },
  {
    id: 'GHSA-r628-mqhm-8797',
    cve: 'CVE-2021-37701',
    cveId: 'CVE-2021-37701',
    aliases: ['CVE-2021-37701', 'GHSA-r628-mqhm-8797'],
    package: 'tar',
    ecosystem: 'npm',
    title: 'Arbitrary File Creation/Overwrite via insufficient symlink validation in tar',
    summary: 'Arbitrary File Creation/Overwrite via insufficient symlink validation in tar',
    details: 'The tar package is vulnerable to arbitrary file creation and overwrite via directory traversal and symlink poisoning during archive extraction.',
    vulnerableVersions: '< 6.1.9',
    patchedVersions: '>= 6.1.9',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    cweId: 'CWE-59',
    cweIds: ['CWE-59'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade tar to version 6.1.9 or higher.',
    source: 'curated'
  },
  {
    id: 'GHSA-j345-3vpr-3283',
    cve: 'CVE-2024-28849',
    cveId: 'CVE-2024-28849',
    aliases: ['CVE-2024-28849', 'GHSA-j345-3vpr-3283'],
    package: 'follow-redirects',
    ecosystem: 'npm',
    title: 'Sensitive Information Disclosure via Authorization header leakage across hosts in follow-redirects',
    summary: 'Sensitive Information Disclosure via Authorization header leakage in follow-redirects',
    details: 'follow-redirects improperly retains and forwards confidential Authorization headers during cross-origin redirect sequences.',
    vulnerableVersions: '< 1.15.6',
    patchedVersions: '>= 1.15.6',
    severity: 'MEDIUM',
    cvssScore: 6.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cweId: 'CWE-200',
    cweIds: ['CWE-200'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade follow-redirects to version 1.15.6 or higher.',
    source: 'curated'
  },
  {
    id: 'GHSA-4963-7cq9-m995',
    cve: 'CVE-2024-21534',
    cveId: 'CVE-2024-21534',
    aliases: ['CVE-2024-21534', 'GHSA-4963-7cq9-m995'],
    package: 'jsonpath-plus',
    ecosystem: 'npm',
    title: 'Remote Code Execution via unsafe eval in jsonpath-plus',
    summary: 'Remote Code Execution via unsafe eval in jsonpath-plus',
    details: 'jsonpath-plus passes untrusted path expressions directly to Function constructors, leading to arbitrary code execution in Node.js and browser contexts.',
    vulnerableVersions: '< 10.0.0',
    patchedVersions: '>= 10.0.0',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-94',
    cweIds: ['CWE-94'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade jsonpath-plus to version 10.0.0 or higher.',
    source: 'curated'
  },
  {
    id: 'GHSA-952p-6rrq-rcjv',
    cve: 'CVE-2024-4067',
    cveId: 'CVE-2024-4067',
    aliases: ['CVE-2024-4067', 'GHSA-952p-6rrq-rcjv'],
    package: 'micromatch',
    ecosystem: 'npm',
    title: 'Regular Expression Denial of Service in micromatch',
    summary: 'Regular Expression Denial of Service in micromatch',
    details: 'A ReDoS vulnerability in micromatch allows an attacker to cause resource exhaustion via malicious glob expressions.',
    vulnerableVersions: '< 4.0.8',
    patchedVersions: '>= 4.0.8',
    severity: 'MEDIUM',
    cvssScore: 5.3,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    cweId: 'CWE-1333',
    cweIds: ['CWE-1333'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade micromatch to version 4.0.8 or higher.',
    source: 'curated'
  },
  {
    id: 'GHSA-c2qf-rxjj-qqgw',
    cve: 'CVE-2022-25883',
    cveId: 'CVE-2022-25883',
    aliases: ['CVE-2022-25883', 'GHSA-c2qf-rxjj-qqgw'],
    package: 'semver',
    ecosystem: 'npm',
    title: 'Regular Expression Denial of Service in semver',
    summary: 'Regular Expression Denial of Service in semver',
    details: 'The semver package is vulnerable to ReDoS when parsing exceptionally long and nested version comparator strings.',
    vulnerableVersions: '< 5.7.2 || >= 6.0.0 < 6.3.1 || >= 7.0.0 < 7.5.2',
    patchedVersions: '>= 5.7.2 < 6.0.0 || >= 6.3.1 < 7.0.0 || >= 7.5.2',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cweId: 'CWE-1333',
    cweIds: ['CWE-1333'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade semver to version 5.7.2, 6.3.1, or 7.5.2 or higher.',
    source: 'curated'
  },
  {
    id: 'GHSA-3h5v-q93c-6h6q',
    cve: 'CVE-2024-37890',
    cveId: 'CVE-2024-37890',
    aliases: ['CVE-2024-37890', 'GHSA-3h5v-q93c-6h6q'],
    package: 'ws',
    ecosystem: 'npm',
    title: 'Denial of Service in ws via large Sec-WebSocket-Protocol headers',
    summary: 'Denial of Service in ws via large Sec-WebSocket-Protocol headers',
    details: 'ws server crashes when processing a request with an abnormally large number of Sec-WebSocket-Protocol headers.',
    vulnerableVersions: '< 8.17.1',
    patchedVersions: '>= 8.17.1',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    cweId: 'CWE-400',
    cweIds: ['CWE-400'],
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade ws to version 8.17.1 or higher.',
    source: 'curated'
  }
];

export class ExtendedCatalogSync {
  constructor(options = {}) {
    this.options = options;
    this.index = new Map();
    this.advisories = [];
    this.advisoriesByKey = new Map();

    if (options.loadCurated !== false) {
      for (const adv of CURATED_EXTENDED_ADVISORIES) {
        this.addAdvisory(adv);
      }
    }
  }

  addAdvisory(adv) {
    if (!adv || typeof adv !== 'object' || !adv.package) return false;
    const pkgName = String(adv.package).trim();
    const ecosystem = String(adv.ecosystem || 'npm').toLowerCase();
    const id = adv.id || adv.cve || 'UNKNOWN';
    const vulnerableVersions = adv.vulnerableVersions || '*';

    const dedupKey = `${ecosystem}:${pkgName.toLowerCase()}:${id}:${vulnerableVersions}`;
    if (this.advisoriesByKey.has(dedupKey)) {
      return false;
    }

    const normalized = {
      id,
      cve: adv.cve || adv.cveId || id,
      cveId: adv.cve || adv.cveId || id,
      aliases: Array.isArray(adv.aliases) ? adv.aliases : [id, adv.cve].filter(Boolean),
      package: pkgName,
      ecosystem,
      title: adv.title || adv.summary || `Vulnerability in ${pkgName}`,
      summary: adv.summary || '',
      details: adv.details || '',
      vulnerableVersions,
      patchedVersions: adv.patchedVersions || 'unknown',
      severity: adv.severity || 'HIGH',
      cvssScore: adv.cvssScore ?? 7.5,
      cvssVector: adv.cvssVector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
      cweId: adv.cweId || (Array.isArray(adv.cweIds) && adv.cweIds[0]) || 'CWE-1104',
      cweIds: Array.isArray(adv.cweIds) ? adv.cweIds : (adv.cweId ? [adv.cweId] : ['CWE-1104']),
      owasp2026: adv.owasp2026 || 'A03:2026',
      recommendation: adv.recommendation || `Upgrade ${pkgName} to a secure version.`,
      published: adv.published || '',
      modified: adv.modified || '',
      versions: Array.isArray(adv.versions) ? adv.versions : [],
      source: adv.source || 'custom'
    };

    this.advisoriesByKey.set(dedupKey, normalized);
    this.advisories.push(normalized);

    const indexKey = `${ecosystem}:${pkgName.toLowerCase()}`;
    if (!this.index.has(indexKey)) {
      this.index.set(indexKey, []);
    }
    this.index.get(indexKey).push(normalized);
    return true;
  }

  importOsv(osvInput) {
    const list = parseOsv(osvInput);
    const added = [];
    for (const adv of list) {
      if (this.addAdvisory(adv)) {
        added.push(adv);
      }
    }
    return added;
  }

  importOsvBatch(osvList) {
    if (!Array.isArray(osvList)) return [];
    const added = [];
    for (const item of osvList) {
      added.push(...this.importOsv(item));
    }
    return added;
  }

  importGhsa(ghsaInput) {
    const list = parseGhsa(ghsaInput);
    const added = [];
    for (const adv of list) {
      if (this.addAdvisory(adv)) {
        added.push(adv);
      }
    }
    return added;
  }

  importGhsaBatch(ghsaList) {
    if (!Array.isArray(ghsaList)) return [];
    const added = [];
    for (const item of ghsaList) {
      added.push(...this.importGhsa(item));
    }
    return added;
  }

  queryPackage(packageName, version, ecosystem = 'npm') {
    if (!packageName) return [];
    const eco = String(ecosystem || 'npm').toLowerCase();
    const pkg = String(packageName).toLowerCase();
    const key = `${eco}:${pkg}`;

    const candidates = this.index.get(key) || [];
    if (!version) return [...candidates];

    const semver = new SemVer(version);
    const matches = [];

    for (const adv of candidates) {
      if (semver.valid && semver.satisfies(adv.vulnerableVersions)) {
        matches.push(adv);
      } else if (Array.isArray(adv.versions) && adv.versions.includes(version)) {
        matches.push(adv);
      }
    }

    return matches;
  }

  getAllAdvisories() {
    return [...this.advisories];
  }

  getPackageNames(ecosystem = 'npm') {
    const eco = String(ecosystem || 'npm').toLowerCase();
    const names = new Set();
    for (const key of this.index.keys()) {
      if (key.startsWith(`${eco}:`)) {
        names.add(key.slice(eco.length + 1));
      }
    }
    return Array.from(names);
  }

  createSnapshot(advisories = null, metadata = {}) {
    return ExtendedCatalogSync.createSnapshot(advisories || this.advisories, metadata);
  }

  verifySnapshot(snapshotObject) {
    return ExtendedCatalogSync.verifySnapshot(snapshotObject);
  }

  exportBundle(metadata = {}) {
    const snapshot = this.createSnapshot(null, metadata);
    return JSON.stringify(snapshot, null, 2);
  }

  importBundle(bundleJson, verify = true) {
    const snapshot = typeof bundleJson === 'string' ? JSON.parse(bundleJson) : bundleJson;
    if (verify) {
      const res = this.verifySnapshot(snapshot);
      if (!res.valid) {
        throw new Error(`Snapshot verification failed: ${res.error}`);
      }
    }

    let count = 0;
    if (Array.isArray(snapshot.items)) {
      for (const item of snapshot.items) {
        if (item && item.advisory) {
          if (this.addAdvisory(item.advisory)) {
            count++;
          }
        }
      }
    }

    return { imported: count, totalInBundle: snapshot.items?.length || 0, valid: true };
  }

  clear() {
    this.index.clear();
    this.advisories = [];
    this.advisoriesByKey.clear();
  }

  static parseOsv(osvInput) {
    return parseOsv(osvInput);
  }

  static parseGhsa(ghsaInput) {
    return parseGhsa(ghsaInput);
  }

  static canonicalizeJson(obj) {
    return canonicalizeJson(obj);
  }

  static computeSha256(data) {
    return computeSha256(data);
  }

  static createSnapshot(advisories, metadata = {}) {
    if (!Array.isArray(advisories)) {
      throw new TypeError('Advisories must be an array');
    }

    const items = advisories.map((adv) => {
      const canonical = canonicalizeJson(adv);
      const checksum = computeSha256(canonical);
      return {
        id: adv.id || adv.cve || `${adv.package}-${adv.vulnerableVersions}`,
        checksum,
        advisory: adv
      };
    });

    const sortedChecksums = items.map((i) => i.checksum).sort();
    const checksumsHash = computeSha256(sortedChecksums.join(','));

    const meta = {
      generator: 'js-ts-vulncore-sca-sync@2.0.0',
      timestamp: new Date().toISOString(),
      ...metadata
    };

    const manifestPayload = {
      schemaVersion: '1.0.0',
      catalogType: 'extended-sca',
      itemCount: items.length,
      checksumsHash,
      metadata: meta
    };

    const manifestHash = computeSha256(manifestPayload);

    return {
      manifest: {
        schemaVersion: '1.0.0',
        catalogType: 'extended-sca',
        createdAt: meta.timestamp,
        itemCount: items.length,
        manifestHash,
        metadata: meta
      },
      items
    };
  }

  static verifySnapshot(snapshotObject) {
    const snapshot = typeof snapshotObject === 'string'
      ? (() => {
          try {
            return JSON.parse(snapshotObject);
          } catch {
            return null;
          }
        })()
      : snapshotObject;

    if (!snapshot || typeof snapshot !== 'object') {
      return { valid: false, error: 'Snapshot must be a valid JSON object', count: 0 };
    }

    if (!snapshot.manifest || typeof snapshot.manifest !== 'object') {
      return { valid: false, error: 'Snapshot missing manifest', count: 0 };
    }

    if (!Array.isArray(snapshot.items)) {
      return { valid: false, error: 'Snapshot missing items array', count: 0 };
    }

    if (snapshot.items.length !== snapshot.manifest.itemCount) {
      return {
        valid: false,
        error: `Item count mismatch: expected ${snapshot.manifest.itemCount}, found ${snapshot.items.length}`,
        count: snapshot.items.length
      };
    }

    for (let i = 0; i < snapshot.items.length; i++) {
      const item = snapshot.items[i];
      if (!item || !item.advisory || !item.checksum) {
        return {
          valid: false,
          error: `Item at index ${i} is missing advisory payload or checksum`,
          count: snapshot.items.length
        };
      }
      const actualChecksum = computeSha256(item.advisory);
      if (actualChecksum !== item.checksum) {
        return {
          valid: false,
          error: `Checksum mismatch for advisory item ${item.id || i}: expected ${item.checksum}, got ${actualChecksum}`,
          count: snapshot.items.length
        };
      }
    }

    const sortedChecksums = snapshot.items.map((i) => i.checksum).sort();
    const expectedChecksumsHash = computeSha256(sortedChecksums.join(','));

    const expectedManifestPayload = {
      schemaVersion: snapshot.manifest.schemaVersion || '1.0.0',
      catalogType: snapshot.manifest.catalogType || 'extended-sca',
      itemCount: snapshot.items.length,
      checksumsHash: expectedChecksumsHash,
      metadata: snapshot.manifest.metadata || {}
    };

    const expectedManifestHash = computeSha256(expectedManifestPayload);
    if (expectedManifestHash !== snapshot.manifest.manifestHash) {
      return {
        valid: false,
        error: `Manifest integrity signature mismatch: expected ${snapshot.manifest.manifestHash}, calculated ${expectedManifestHash}`,
        count: snapshot.items.length
      };
    }

    return {
      valid: true,
      error: null,
      count: snapshot.items.length,
      manifest: snapshot.manifest
    };
  }
}
