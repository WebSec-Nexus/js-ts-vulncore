// Role: JS-SEC-001 Prototype Pollution & SSPI Detection Rule
// Invariant: CWE-1321, CVSS 9.8, OWASP A08:2026; checks recursive merges & unguarded bracket assignments

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class PrototypePollutionRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-001',
      name: 'Prototype Pollution & SSPI',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cweId: 'CWE-1321',
      owasp2026: 'A08:2026',
      description: 'Detects unsafe object property assignment or deep merge routines lacking __proto__ / constructor guards.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const taintedVars = taintEngine ? taintEngine.taintedVars : new Map();

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      // 1. Check dynamic nested bracket assignment: target[k1][k2] = val or obj[prop] = val
      if (node.type === NodeTypes.ASSIGNMENT_EXPRESSION && node.left?.type === NodeTypes.MEMBER_EXPRESSION) {
        const mem = node.left;
        if (mem.computed) {
          const propName = this.getIdentifierOrLiteral(mem.property);
          const objNode = mem.object;

          // Check if parent object is also a computed member expression: target[k1][k2]
          if (objNode.type === NodeTypes.MEMBER_EXPRESSION && objNode.computed) {
            const hasGuard = this.hasPrototypeGuardInScope(sourceCode);
            if (!hasGuard) {
              findings.push(this.createFinding({
                message: `Potential Prototype Pollution via nested computed property assignment without '__proto__' or 'constructor' guard.`,
                filename,
                line: mem.loc?.line || 1,
                column: mem.loc?.column || 1,
                sourceCode,
                taintTrace: [`target[${this.getIdentifierOrLiteral(objNode.property)}][${propName}] = ...`]
              }));
            }
          }

          // Check if key is explicitly tainted from user input
          if (propName && taintedVars.has(propName)) {
            const taint = taintedVars.get(propName);
            findings.push(this.createFinding({
              message: `Prototype Pollution: Tainted key '${propName}' assigned to object without prototype guard.`,
              filename,
              line: mem.loc?.line || 1,
              column: mem.loc?.column || 1,
              sourceCode,
              taintTrace: taint.variableChain
            }));
          }
        }
      }

      // 2. Check Object.assign(target, untrusted)
      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (calleeStr === 'Object.assign' || calleeStr === 'lodash.merge' || calleeStr === 'merge') {
          const secondArg = node.arguments?.[1];
          if (secondArg) {
            const secondArgStr = this.nodeToString(secondArg);
            if (taintedVars.has(secondArgStr) || secondArgStr.startsWith('req.body')) {
              findings.push(this.createFinding({
                message: `Prototype Pollution risk: '${calleeStr}' merges untrusted user payload into object.`,
                filename,
                line: node.loc?.line || 1,
                column: node.loc?.column || 1,
                sourceCode,
                taintTrace: [secondArgStr]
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

  hasPrototypeGuardInScope(sourceCode) {
    if (!sourceCode) return false;
    return (
      sourceCode.includes('__proto__') ||
      sourceCode.includes('constructor') ||
      sourceCode.includes('hasOwnProperty') ||
      sourceCode.includes('Object.hasOwn')
    );
  }

  getIdentifierOrLiteral(node) {
    if (!node) return null;
    if (node.type === NodeTypes.IDENTIFIER) return node.name;
    if (node.type === NodeTypes.LITERAL) return String(node.value);
    return null;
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
