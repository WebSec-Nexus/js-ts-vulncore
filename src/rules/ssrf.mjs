// Role: JS-SEC-006 Server-Side Request Forgery (SSRF) Detection Rule
// Invariant: CWE-918, CVSS 8.6, OWASP A01:2026; checks HTTP client requests using untrusted target URLs

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class SsrfRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-006',
      name: 'Server-Side Request Forgery (SSRF)',
      severity: 'HIGH',
      cvssScore: 8.6,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N',
      cweId: 'CWE-918',
      owasp2026: 'A01:2026',
      description: 'Detects HTTP client calls (axios, fetch, http.get) issued against untrusted user-supplied URLs without domain boundary validation.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const httpSinks = new Set([
      'axios.get', 'axios.post', 'axios', 'fetch',
      'http.get', 'http.request', 'https.get', 'https.request',
      'got', 'superagent.get'
    ]);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (httpSinks.has(calleeStr)) {
          const urlArg = node.arguments?.[0];
          const urlTaint = taintEngine ? taintEngine.evaluateTaint(urlArg) : null;
          const hasWhitelist = sourceCode.includes('ALLOWED_HOSTS') ||
                               sourceCode.includes('whitelist') ||
                               sourceCode.includes('isAllowedDomain');

          if (urlTaint && !hasWhitelist) {
            findings.push(this.createFinding({
              message: `SSRF: Untrusted user input flows into network request '${calleeStr}' without domain whitelist verification.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: urlTaint.variableChain
            }));
          } else if (!urlTaint && urlArg) {
            const raw = this.nodeToString(urlArg);
            if ((raw.includes('req.query') || raw.includes('req.body') || raw.includes('targetUrl')) && !hasWhitelist) {
              findings.push(this.createFinding({
                message: `SSRF: Dynamic network request '${calleeStr}(${raw})' issued without domain whitelist.`,
                filename,
                line: node.loc?.line || 1,
                column: node.loc?.column || 1,
                sourceCode,
                taintTrace: [raw]
              }));
            }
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
