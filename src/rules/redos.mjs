// Role: JS-SEC-004 Regular Expression Denial of Service (ReDoS) Detection Rule
// Invariant: CWE-1333, CVSS 7.5, OWASP A05:2026; detects nested quantifiers & catastrophic backtracking

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class RedosRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-004',
      name: 'Regular Expression Denial of Service (ReDoS)',
      severity: 'HIGH',
      cvssScore: 7.5,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      cweId: 'CWE-1333',
      owasp2026: 'A05:2026',
      description: 'Detects regular expressions with nested quantifiers or overlapping groups susceptible to catastrophic exponential backtracking.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const redosPatterns = [
      /\([a-zA-Z0-9_\-\.\\]+\+\)\+/i,        // (a+)+
      /\([a-zA-Z0-9_\-\.\\]+\*\)\*/i,        // (a*)*
      /\([a-zA-Z0-9_\-\.\\]+\+\)\*/i,        // (a+)*
      /\([a-zA-Z0-9_\-\.\\]+\*\)\+/i,        // (a*)+
      /\(\[[^\]]+\]\+\)\+/i,                 // ([a-z]+)+
      /\(\[[^\]]+\]\+\)\*/i,                 // ([a-z]+)*
      /\((?:[a-zA-Z0-9]+)\|[a-zA-Z0-9]+\)\+/i // (a|aa)+
    ];

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      // 1. Literal RegExp: /pattern/flags
      if (node.type === NodeTypes.LITERAL && node.isRegExp) {
        const regexStr = String(node.value);
        for (const pattern of redosPatterns) {
          if (pattern.test(regexStr)) {
            findings.push(this.createFinding({
              message: `ReDoS: Catastrophic backtracking vulnerability detected in regular expression literal '${regexStr}'.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: [regexStr]
            }));
            break;
          }
        }
      }

      // 2. new RegExp(pattern) or RegExp(pattern)
      if (
        (node.type === NodeTypes.CALL_EXPRESSION || node.type === NodeTypes.NEW_EXPRESSION || node.type === 'NewExpression') &&
        (node.callee?.name === 'RegExp' || node.callee?.value === 'RegExp')
      ) {
        const patternArg = node.arguments?.[0];
        if (patternArg && patternArg.type === NodeTypes.LITERAL) {
          const strVal = String(patternArg.value);
          for (const pattern of redosPatterns) {
            if (pattern.test(strVal)) {
              findings.push(this.createFinding({
                message: `ReDoS: Catastrophic backtracking vulnerability in dynamic RegExp('${strVal}').`,
                filename,
                line: node.loc?.line || 1,
                column: node.loc?.column || 1,
                sourceCode,
                taintTrace: [strVal]
              }));
              break;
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
}
