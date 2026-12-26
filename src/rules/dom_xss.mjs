// Role: JS-SEC-002 DOM-based & Server-Side XSS Detection Rule
// Invariant: CWE-79, CVSS 8.2, OWASP A05:2026; checks innerHTML, document.write, dangerouslySetInnerHTML

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class DomXssRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-002',
      name: 'DOM-based & Server-Side Cross-Site Scripting (XSS)',
      severity: 'HIGH',
      cvssScore: 8.2,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N',
      cweId: 'CWE-79',
      owasp2026: 'A05:2026',
      description: 'Detects untrusted input injected into raw HTML sinks such as innerHTML, document.write, or dangerouslySetInnerHTML without sanitization.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const taintedVars = taintEngine ? taintEngine.taintedVars : new Map();

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      // 1. Assignment to innerHTML / outerHTML: el.innerHTML = untrusted
      if (node.type === NodeTypes.ASSIGNMENT_EXPRESSION && node.left?.type === NodeTypes.MEMBER_EXPRESSION) {
        const propName = node.left.property?.name;
        if (propName === 'innerHTML' || propName === 'outerHTML') {
          const rightTaint = taintEngine ? taintEngine.evaluateTaint(node.right) : null;
          const isSanitized = rightTaint && rightTaint.sanitizers.some((s) => s.includes('sanitize') || s.includes('escape'));

          if (rightTaint && !isSanitized) {
            findings.push(this.createFinding({
              message: `Cross-Site Scripting (XSS): Untrusted variable flowing into '${propName}' without sanitization.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: rightTaint.variableChain
            }));
          } else if (!rightTaint) {
            const rawExpr = this.nodeToString(node.right);
            if (rawExpr.includes('req.') || rawExpr.includes('location.') || rawExpr.includes('searchParams')) {
              findings.push(this.createFinding({
                message: `Cross-Site Scripting (XSS): Direct untrusted expression flowing into '${propName}'.`,
                filename,
                line: node.loc?.line || 1,
                column: node.loc?.column || 1,
                sourceCode,
                taintTrace: [rawExpr]
              }));
            }
          }
        }
      }

      // 2. document.write(untrusted)
      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (calleeStr === 'document.write' || calleeStr === 'document.writeln') {
          const arg = node.arguments?.[0];
          const argTaint = taintEngine ? taintEngine.evaluateTaint(arg) : null;
          const isSanitized = argTaint && argTaint.sanitizers.some((s) => s.includes('sanitize') || s.includes('escape'));

          if (argTaint && !isSanitized) {
            findings.push(this.createFinding({
              message: `DOM XSS: Untrusted user input passed into '${calleeStr}'.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: argTaint.variableChain
            }));
          }
        }
      }

      // 3. React dangerouslySetInnerHTML={{ __html: untrusted }}
      if (node.type === 'JSXAttribute' && node.name === 'dangerouslySetInnerHTML') {
        const rightTaint = taintEngine ? taintEngine.evaluateTaint(node.value) : null;
        const isSanitized = sourceCode.includes('DOMPurify.sanitize') || (rightTaint && rightTaint.sanitizers.length > 0);

        if (!isSanitized) {
          findings.push(this.createFinding({
            message: `React XSS: 'dangerouslySetInnerHTML' rendered without verified DOMPurify sanitization.`,
            filename,
            line: node.loc?.line || 1,
            column: node.loc?.column || 1,
            sourceCode,
            taintTrace: rightTaint ? rightTaint.variableChain : ['dangerouslySetInnerHTML']
          }));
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
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      return `${this.nodeToString(node.object)}.${this.nodeToString(node.property)}`;
    }
    return '';
  }
}
