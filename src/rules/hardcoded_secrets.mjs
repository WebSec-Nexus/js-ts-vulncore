// Role: JS-SEC-009 Hardcoded Secrets, Tokens & Private Keys Detection Rule
// Invariant: CWE-798, CVSS 7.7, OWASP A07:2026; detects AWS keys, JWT secrets, private keys, database passwords

import { BaseRule } from './base_rule.mjs';

export class HardcodedSecretsRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-009',
      name: 'Hardcoded Secrets, Tokens & Private Keys',
      severity: 'HIGH',
      cvssScore: 7.7,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      cweId: 'CWE-798',
      owasp2026: 'A07:2026',
      description: 'Detects hardcoded cloud credentials, private cryptographic keys, database URIs with passwords, or API tokens.'
    });

    this.patterns = [
      { name: 'AWS Access Key ID', regex: /AKIA[0-9A-Z]{16}/g },
      { name: 'RSA / OpenSSH Private Key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
      { name: 'GitHub Personal Access Token', regex: /(?:ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})/g },
      { name: 'JSON Web Token (JWT)', regex: /eyJ[A-Za-z0-9-_=]+\.eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]+/g },
      { name: 'Database URI with Password', regex: /(?:mongodb|postgres|mysql):\/\/[^:\s]+:([^\s@]+)@[^\s]+/g },
      { name: 'Generic Hardcoded Secret Constant', regex: /(?:jwt_secret|api_key|app_secret|private_key)\s*=\s*['"][a-zA-Z0-9_\-\.\!@#$%^&*]{16,}['"]/gi }
    ];
  }

  run({ sourceCode, filename }) {
    const findings = [];
    if (!sourceCode) return findings;

    const lines = sourceCode.split(/\r?\n/);
    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const lineText = lines[lineIdx];
      const lineNum = lineIdx + 1;

      // Skip comment annotations or documentation
      if (lineText.trim().startsWith('//') || lineText.trim().startsWith('*')) {
        continue;
      }

      for (const p of this.patterns) {
        p.regex.lastIndex = 0;
        if (p.regex.test(lineText)) {
          findings.push(this.createFinding({
            message: `Hardcoded Secret: Found plaintext ${p.name} embedded in source code. Use environment variables.`,
            filename,
            line: lineNum,
            column: 1,
            sourceCode,
            taintTrace: [p.name]
          }));
          break;
        }
      }
    }

    return findings;
  }
}
