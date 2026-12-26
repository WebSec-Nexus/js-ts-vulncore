// Role: JS-SEC-011 Weak Cryptography & Predictable Tokens Detection Rule
// Invariant: CWE-327 / CWE-330, CVSS 7.5, OWASP A04:2026; checks Math.random tokens & broken hashing algorithms

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class WeakCryptoRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-011',
      name: 'Weak Cryptography & Predictable Tokens',
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      cweId: 'CWE-330',
      owasp2026: 'A04:2026',
      description: 'Detects use of Math.random() for security tokens or broken cryptographic algorithms (MD5, SHA1, DES, RC4).'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);

        // 1. Math.random() used in token generation context
        if (calleeStr === 'Math.random' || calleeStr.endsWith('.random')) {
          const isSecurityTokenContext =
            /token|secret|session|nonce|password|auth|verify|otp|code/i.test(sourceCode);
          if (isSecurityTokenContext) {
            findings.push(this.createFinding({
              message: `Weak PRNG: 'Math.random()' is not cryptographically secure. Use 'crypto.randomBytes()' or 'crypto.randomUUID()'.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: ['Math.random()']
            }));
          }
        }

        // 2. crypto.createHash('md5') / crypto.createHash('sha1')
        if (calleeStr === 'crypto.createHash' || calleeStr === 'createHash') {
          const algo = node.arguments?.[0]?.value;
          if (typeof algo === 'string' && ['md5', 'sha1'].includes(algo.toLowerCase())) {
            findings.push(this.createFinding({
              message: `Broken Cryptographic Algorithm: Insecure hash '${algo.toUpperCase()}' is vulnerable to collision attacks. Use SHA-256 or SHA-512.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: [`createHash('${algo}')`]
            }));
          }
        }

        // 3. crypto.createCipher / DES / RC4
        if (calleeStr === 'crypto.createCipher' || calleeStr === 'createCipher') {
          const cipher = node.arguments?.[0]?.value;
          if (typeof cipher === 'string' && /des|rc4|blowfish/i.test(cipher)) {
            findings.push(this.createFinding({
              message: `Broken Cipher: Deprecated and vulnerable cipher algorithm '${cipher}'. Use AES-256-GCM.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: [`createCipher('${cipher}')`]
            }));
          }
        }
      }

      for (const k of Object.keys(node)) {
        if (k === 'loc') continue;
        const child = node[k];
        if (Array.isArray(child)) {
          for (const item of child) walk(item);
        } else if (child && typeof child === 'object') {
          walk(child);
        }
      }
    };

    walk(ast);
    return findings;
  }

  nodeToString(node) {
    if (!node) return '';
    if (node.type === NodeTypes.IDENTIFIER) return node.name;
    if (node.type === NodeTypes.LITERAL) return String(node.value);
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      return `${this.nodeToString(node.object)}.${this.nodeToString(node.property)}`;
    }
    return '';
  }
}
