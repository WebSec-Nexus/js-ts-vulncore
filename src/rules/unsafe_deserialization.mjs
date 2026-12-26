// Role: JS-SEC-008 Unsafe Deserialization & Template Injection Detection Rule
// Invariant: CWE-502 / CWE-1336, CVSS 9.8, OWASP A08:2026; checks node-serialize, js-yaml unsafe load

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class UnsafeDeserializationRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-008',
      name: 'Unsafe Deserialization & Template Injection',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cweId: 'CWE-502',
      owasp2026: 'A08:2026',
      description: 'Detects execution of unsafe deserialization libraries (node-serialize, serialize-javascript) or unsafe YAML loading.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const unsafeSinks = new Set([
      'serialize.unserialize', 'nodeSerialize.unserialize',
      'node-serialize.unserialize', 'unserialize',
      'yaml.load', 'jsYaml.load'
    ]);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (unsafeSinks.has(calleeStr) || calleeStr.endsWith('.unserialize')) {
          const arg = node.arguments?.[0];
          const argTaint = taintEngine ? taintEngine.evaluateTaint(arg) : null;
          findings.push(this.createFinding({
            message: `Unsafe Deserialization: Call to dangerous deserializer '${calleeStr}' can allow Remote Code Execution via IIFE gadget payloads.`,
            filename,
            line: node.loc?.line || 1,
            column: node.loc?.column || 1,
            sourceCode,
            taintTrace: argTaint ? argTaint.variableChain : [calleeStr]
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
    if (node.type === NodeTypes.LITERAL) return String(node.value);
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      return `${this.nodeToString(node.object)}.${this.nodeToString(node.property)}`;
    }
    return '';
  }
}
