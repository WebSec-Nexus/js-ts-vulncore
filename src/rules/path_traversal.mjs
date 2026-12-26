// Role: JS-SEC-005 Path Traversal & Arbitrary File Access Detection Rule
// Invariant: CWE-22, CVSS 8.6, OWASP A01:2026; checks fs APIs with unconstrained user inputs

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class PathTraversalRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-005',
      name: 'Path Traversal & Arbitrary File Access',
      severity: 'HIGH',
      cvssScore: 8.6,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
      cweId: 'CWE-22',
      owasp2026: 'A01:2026',
      description: 'Detects untrusted input used in filesystem operations without path normalization or path.basename() containment.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const fsSinks = new Set([
      'fs.readFile', 'fs.readFileSync', 'fs.createReadStream',
      'fs.writeFile', 'fs.writeFileSync', 'fs.createWriteStream',
      'fs.unlink', 'fs.unlinkSync', 'readFile', 'readFileSync',
      'writeFile', 'writeFileSync'
    ]);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (fsSinks.has(calleeStr)) {
          const pathArg = node.arguments?.[0];
          const pathTaint = taintEngine ? taintEngine.evaluateTaint(pathArg) : null;
          const isSanitized = (pathTaint && pathTaint.sanitizers.some((s) => s.includes('basename'))) ||
                              sourceCode.includes('path.basename');

          if (pathTaint && !isSanitized) {
            findings.push(this.createFinding({
              message: `Path Traversal: Tainted user input passed to filesystem operation '${calleeStr}' without path.basename() containment.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: pathTaint.variableChain
            }));
          } else if (!pathTaint && pathArg) {
            const raw = this.nodeToString(pathArg);
            if ((raw.includes('req.') || raw.includes('params') || raw.includes('query')) && !isSanitized) {
              findings.push(this.createFinding({
                message: `Path Traversal: Untrusted path expression '${raw}' passed to '${calleeStr}'.`,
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
    if (node.type === NodeTypes.CALL_EXPRESSION) {
      return `${this.nodeToString(node.callee)}(...)`;
    }
    if (node.type === NodeTypes.BINARY_EXPRESSION) {
      return `${this.nodeToString(node.left)} + ${this.nodeToString(node.right)}`;
    }
    return '';
  }
}
