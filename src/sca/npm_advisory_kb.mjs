// Role: Curated npm Supply Chain Vulnerability Advisory Database
// Flow: Package Name & Version Lookup -> Matched Advisory with CVSS & OWASP 2026 Supply Chain Metadata
// Invariant: Mapped to A03:2026 (Software Supply Chain Failures), CWE-1104, CWE-1395; zero external calls

export const NPM_ADVISORIES = [
  {
    package: 'lodash',
    cve: 'CVE-2019-10744',
    title: 'Prototype Pollution in lodash.defaultsDeep',
    vulnerableVersions: '< 4.17.12',
    patchedVersions: '>= 4.17.12',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-1321',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade lodash to version 4.17.12 or higher.'
  },
  {
    package: 'lodash',
    cve: 'CVE-2020-8203',
    title: 'Prototype Pollution in lodash.zipObjectDeep',
    vulnerableVersions: '< 4.17.21',
    patchedVersions: '>= 4.17.21',
    severity: 'HIGH',
    cvssScore: 7.4,
    cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H',
    cweId: 'CWE-1321',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade lodash to version 4.17.21 or higher.'
  },
  {
    package: 'minimist',
    cve: 'CVE-2020-7598',
    title: 'Prototype Pollution in minimist constructor parsing',
    vulnerableVersions: '< 0.2.1 || >= 1.0.0 < 1.2.3',
    patchedVersions: '>= 0.2.1 < 1.0.0 || >= 1.2.3',
    severity: 'MEDIUM',
    cvssScore: 5.3,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    cweId: 'CWE-1321',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade minimist to 0.2.1 or 1.2.3+.'
  },
  {
    package: 'axios',
    cve: 'CVE-2023-45857',
    title: 'SSRF & Credential Leakage via Cross-Domain Redirects in Axios',
    vulnerableVersions: '< 1.6.0',
    patchedVersions: '>= 1.6.0',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cweId: 'CWE-918',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade axios to version 1.6.0 or higher.'
  },
  {
    package: 'axios',
    cve: 'CVE-2024-39338',
    title: 'Axios Server-Side Request Forgery via protocol relative URLs',
    vulnerableVersions: '< 1.7.4',
    patchedVersions: '>= 1.7.4',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cweId: 'CWE-918',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade axios to version 1.7.4 or higher.'
  },
  {
    package: 'jsonwebtoken',
    cve: 'CVE-2022-23529',
    title: 'jsonwebtoken Insecure Key Verification & Arbitrary Code Execution',
    vulnerableVersions: '< 9.0.0',
    patchedVersions: '>= 9.0.0',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-94',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade jsonwebtoken to version 9.0.0 or higher.'
  },
  {
    package: 'node-forge',
    cve: 'CVE-2022-24771',
    title: 'RSA PKCS#1 v1.5 Signature Verification Forgery in node-forge',
    vulnerableVersions: '< 1.3.0',
    patchedVersions: '>= 1.3.0',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-347',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade node-forge to version 1.3.0 or higher.'
  },
  {
    package: 'fast-json-patch',
    cve: 'CVE-2021-44906',
    title: 'Prototype Pollution in fast-json-patch _applyOperation',
    vulnerableVersions: '< 3.1.1',
    patchedVersions: '>= 3.1.1',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-1321',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade fast-json-patch to version 3.1.1 or higher.'
  },
  {
    package: 'express-fileupload',
    cve: 'CVE-2022-27260',
    title: 'Prototype Pollution in express-fileupload parseKeys',
    vulnerableVersions: '< 1.3.1',
    patchedVersions: '>= 1.3.1',
    severity: 'HIGH',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    cweId: 'CWE-1321',
    owasp2026: 'A03:2026',
    recommendation: 'Upgrade express-fileupload to version 1.3.1 or higher.'
  },
  {
    package: 'ua-parser-js',
    cve: 'CVE-2021-42013',
    title: 'Supply Chain Compromise & Cryptominer Injection in ua-parser-js',
    vulnerableVersions: '0.7.29 || 0.8.0 || 1.0.0',
    patchedVersions: '0.7.30 || 0.8.1 || 1.0.1',
    severity: 'CRITICAL',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-506',
    owasp2026: 'A03:2026',
    recommendation: 'Immediately upgrade ua-parser-js to 0.7.30, 0.8.1, or 1.0.1 and rotate local credentials.'
  },
  {
    package: 'request',
    cve: 'CWE-1104',
    title: 'Deprecated & Unmaintained Package: request is officially retired',
    vulnerableVersions: '*',
    patchedVersions: 'none',
    severity: 'MEDIUM',
    cvssScore: 5.3,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
    cweId: 'CWE-1104',
    owasp2026: 'A03:2026',
    recommendation: 'Migrate to modern native fetch, undici, or axios.'
  }
];

export class NpmAdvisoryKb {
  constructor() {
    this.advisories = NPM_ADVISORIES;
    this.index = new Map();
    for (const adv of this.advisories) {
      if (!this.index.has(adv.package)) {
        this.index.set(adv.package, []);
      }
      this.index.get(adv.package).push(adv);
    }
  }

  getAdvisoriesForPackage(packageName) {
    return this.index.get(packageName) || [];
  }

  getAllPackages() {
    return Array.from(this.index.keys());
  }
}
