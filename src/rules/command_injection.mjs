// Role: JS-SEC-003 Command & Code Injection Detection Rule
// Invariant: CWE-78 / CWE-94, CVSS 9.8, OWASP A05:2026; checks exec, execSync, eval, Function

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class CommandInjectionRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-003',
      name: 'Command & Code Injection',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cweId: 'CWE-78',
      owasp2026: 'A05:2026',
      description: 'Detects untrusted input dynamically executed in operating system shells or runtime evaluation contexts.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const commandSinks = new Set([
      'exec', 'execSync', 'child_process.exec', 'child_process.execSync',
      'eval', 'Function', 'vm.runInContext', 'vm.runInThisContext', 'vm.runInNewContext'
    ]);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === NodeTypes.CALL_EXPRESSION || node.type === NodeTypes.NEW_EXPRESSION || node.type === 'NewExpression') {
        const calleeStr = this.nodeToString(node.callee);
        if (commandSinks.has(calleeStr)) {
          const args = node.arguments || [];
          let argTaint = null;
          let activeArg = args[0];

          for (const a of args) {
            const t = taintEngine ? taintEngine.evaluateTaint(a) : null;
            if (t) {
              argTaint = t;
              activeArg = a;
              break;
            }
          }

          const isQuoted = argTaint && argTaint.sanitizers.some((s) => s.includes('quote') || s.includes('escape'));

          if (argTaint && !isQuoted) {
            findings.push(this.createFinding({
              message: `Command Injection: Untrusted user input executed in '${calleeStr}'.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: argTaint.variableChain
            }));
          } else if (!argTaint && activeArg) {
            for (const a of args) {
              const rawExpr = this.nodeToString(a);
              if (rawExpr.includes('req.') || rawExpr.includes('process.argv') || rawExpr.includes('input')) {
                findings.push(this.createFinding({
                  message: `Command Injection: Dynamic command execution string '${rawExpr}' passed to '${calleeStr}'.`,
                  filename,
                  line: node.loc?.line || 1,
                  column: node.loc?.column || 1,
                  sourceCode,
                  taintTrace: [rawExpr]
                }));
                break;
              }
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
    if (node.type === NodeTypes.TEMPLATE_LITERAL) {
      return '`' + (node.quasis || []).map((q) => q.value).join('${...}') + '`';
    }
    if (node.type === NodeTypes.BINARY_EXPRESSION) {
      return `${this.nodeToString(node.left)} + ${this.nodeToString(node.right)}`;
    }
    return '';
  }
}
