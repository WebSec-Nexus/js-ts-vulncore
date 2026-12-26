// Role: Node.js Runtime & Ecosystem CVE Knowledge Base (12 Core Entries)
// Flow: CVE Identifier Query -> Detailed Security Metadata, CVSS v3.1 Vector & Remediation
// Invariant: Zero external calls; pure ESM; 12 real-world curated CVE records

export const CVE_ENTRIES = [
  {
    cve: 'CVE-2023-45857',
    component: 'axios',
    title: 'Axios Cross-Domain Authorization Header Leakage & SSRF',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cweId: 'CWE-918',
    affected: '< 1.6.0',
    description: 'Axios does not clear confidential Authorization and Cookie headers when following cross-origin redirects.',
    remediation: 'Upgrade to axios >= 1.6.0.'
  },
  {
    cve: 'CVE-2022-23529',
    component: 'jsonwebtoken',
    title: 'jsonwebtoken Arbitrary Code Execution in verify()',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-94',
    affected: '< 9.0.0',
    description: 'Passing a maliciously crafted secretOrPublicKey object with a custom toString/valueOf method allows RCE.',
    remediation: 'Upgrade to jsonwebtoken >= 9.0.0.'
  },
  {
    cve: 'CVE-2019-10744',
    component: 'lodash',
    title: 'Prototype Pollution in lodash defaultsDeep',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-1321',
    affected: '< 4.17.12',
    description: 'A malicious payload with a constructor/prototype property leads to modification of the global Object.prototype.',
    remediation: 'Upgrade to lodash >= 4.17.12.'
  },
  {
    cve: 'CVE-2020-8203',
    component: 'lodash',
    title: 'Prototype Pollution in lodash zipObjectDeep',
    cvssScore: 7.4,
    cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H',
    cweId: 'CWE-1321',
    affected: '< 4.17.21',
    description: 'zipObjectDeep can be tricked into modifying properties on Object.prototype.',
    remediation: 'Upgrade to lodash >= 4.17.21.'
  },
  {
    cve: 'CVE-2020-7598',
    component: 'minimist',
    title: 'Prototype Pollution in minimist',
    cvssScore: 5.3,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N',
    cweId: 'CWE-1321',
    affected: '< 0.2.1 || >= 1.0.0 < 1.2.3',
    description: 'Minimist before 1.2.3 parses arguments such that constructor.prototype properties can be overwritten.',
    remediation: 'Upgrade to minimist >= 1.2.3 or 0.2.1.'
  },
  {
    cve: 'CVE-2021-42013',
    component: 'ua-parser-js',
    title: 'Supply Chain Compromise & Cryptominer Malware Injection',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-506',
    affected: '0.7.29, 0.8.0, 1.0.0',
    description: 'The maintainer account was compromised to publish versions containing password stealers and XMRig miners.',
    remediation: 'Upgrade to 0.7.30, 0.8.1, or 1.0.1 immediately.'
  },
  {
    cve: 'CVE-2022-24771',
    component: 'node-forge',
    title: 'RSA Signature Forgery in node-forge',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-347',
    affected: '< 1.3.0',
    description: 'Lenient verification of PKCS#1 v1.5 padding allows attackers to forge valid signatures.',
    remediation: 'Upgrade to node-forge >= 1.3.0.'
  },
  {
    cve: 'CVE-2021-44906',
    component: 'fast-json-patch',
    title: 'Prototype Pollution in fast-json-patch',
    cvssScore: 9.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-1321',
    affected: '< 3.1.1',
    description: 'Unchecked property modification in JSON patch operations.',
    remediation: 'Upgrade to fast-json-patch >= 3.1.1.'
  },
  {
    cve: 'CVE-2022-27260',
    component: 'express-fileupload',
    title: 'Prototype Pollution in express-fileupload parseKeys',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    cweId: 'CWE-1321',
    affected: '< 1.3.1',
    description: 'parseKeys option allows prototype pollution through multi-part file fields.',
    remediation: 'Upgrade to express-fileupload >= 1.3.1.'
  },
  {
    cve: 'CVE-2024-21892',
    component: 'node',
    title: 'Node.js Permission Model Code Execution via Inspector',
    cvssScore: 8.1,
    cvssVector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    cweId: 'CWE-281',
    affected: '< 20.11.1 || < 21.6.2',
    description: 'Flaw in Node.js permission model allowing bypass through the internal inspector protocol.',
    remediation: 'Upgrade Node.js to 20.11.1+ or 21.6.2+.'
  },
  {
    cve: 'CVE-2023-30589',
    component: 'node',
    title: 'HTTP Request Smuggling in Node.js llhttp Parser',
    cvssScore: 7.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N',
    cweId: 'CWE-444',
    affected: '< 18.16.1 || < 20.3.1',
    description: 'The llhttp parser strictly handles CRLF sequences but mishandles certain chunk extensions.',
    remediation: 'Upgrade Node.js to 18.16.1+ or 20.3.1+.'
  },
  {
    cve: 'CVE-2022-35256',
    component: 'node',
    title: 'Node.js HTTP Request Smuggling via Invalid Transfer-Encoding',
    cvssScore: 6.5,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    cweId: 'CWE-444',
    affected: '< 18.9.1 || < 16.17.1',
    description: 'Header parsing errors with unexpected characters in Transfer-Encoding headers lead to smuggling.',
    remediation: 'Upgrade Node.js to 18.9.1+ or 16.17.1+.'
  }
];

export class CveKnowledgeBase {
  constructor() {
    this.entries = CVE_ENTRIES;
    this.index = new Map();
    for (const item of this.entries) {
      this.index.set(item.cve.toUpperCase(), item);
    }
  }

  get(cveId) {
    return this.index.get(String(cveId).toUpperCase()) || null;
  }

  findByComponent(componentName) {
    return this.entries.filter((e) => e.component.toLowerCase() === componentName.toLowerCase());
  }

  getAll() {
    return this.entries;
  }
}
