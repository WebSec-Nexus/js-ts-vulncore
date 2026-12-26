// Role: JS-SEC-010 Insecure CORS & PostMessage Origin Misconfiguration Detection Rule
// Invariant: CWE-345 / CWE-942, CVSS 7.5, OWASP A01:2026; checks wildcard CORS headers & postMessage('*')

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class CorsPostmessageRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-010',
      name: 'Insecure CORS & PostMessage Origin Misconfiguration',
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N',
      cweId: 'CWE-942',
      owasp2026: 'A01:2026',
      description: 'Detects overly permissive CORS Access-Control-Allow-Origin: * headers or postMessage with wildcard targetOrigin.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      // 1. postMessage(data, '*')
      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (calleeStr === 'postMessage' || calleeStr.endsWith('.postMessage')) {
          const targetOriginArg = node.arguments?.[1];
          if (targetOriginArg && targetOriginArg.type === NodeTypes.LITERAL && targetOriginArg.value === '*') {
            findings.push(this.createFinding({
              message: `Insecure PostMessage: Wildcard targetOrigin '*' permits any embedded iframe or external window to intercept transmitted data.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: [`postMessage(..., '*')`]
            }));
          }
        }

        // 2. CORS header: res.header('Access-Control-Allow-Origin', '*')
        if (['header', 'setHeader', 'set'].some((m) => calleeStr.endsWith(`.${m}`))) {
          const headerName = node.arguments?.[0]?.value;
          const headerVal = node.arguments?.[1]?.value;
          if (
            typeof headerName === 'string' &&
            headerName.toLowerCase() === 'access-control-allow-origin' &&
            headerVal === '*'
          ) {
            findings.push(this.createFinding({
              message: `Insecure CORS: Wildcard 'Access-Control-Allow-Origin: *' allows any domain to read authenticated API responses.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: [`Access-Control-Allow-Origin: *`]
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
