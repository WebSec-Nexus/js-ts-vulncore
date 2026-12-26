// Role: JS-SEC-007 NoSQL & SQL Injection in Node.js Detection Rule
// Invariant: CWE-89 / CWE-943, CVSS 9.8, OWASP A05:2026; checks MongoDB $where & unparameterized SQL queries

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class NosqlInjectionRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-007',
      name: 'NoSQL & SQL Injection in Node.js',
      severity: 'CRITICAL',
      cvssScore: 9.8,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cweId: 'CWE-89',
      owasp2026: 'A05:2026',
      description: 'Detects MongoDB $where clauses and dynamically concatenated SQL queries executed in database drivers.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const sqlSinks = new Set([
      'mysql.query', 'connection.query', 'pool.query',
      'client.query', 'sequelize.query', 'db.query'
    ]);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      // 1. MongoDB $where injection
      if (node.type === NodeTypes.OBJECT_LITERAL) {
        for (const prop of node.properties || []) {
          const keyName = prop.key ? prop.key.name : null;
          if (keyName === '$where') {
            const valTaint = taintEngine ? taintEngine.evaluateTaint(prop.value) : null;
            const valStr = this.nodeToString(prop.value);
            findings.push(this.createFinding({
              message: `NoSQL Injection: Dangerous '$where' JavaScript clause detected in MongoDB query.`,
              filename,
              line: prop.loc?.line || 1,
              column: prop.loc?.column || 1,
              sourceCode,
              taintTrace: valTaint ? valTaint.variableChain : [valStr]
            }));
          }
        }
      }

      // 2. Unparameterized SQL Query: pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "'")
      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (sqlSinks.has(calleeStr) || calleeStr.endsWith('.query')) {
          const queryArg = node.arguments?.[0];
          const queryTaint = taintEngine ? taintEngine.evaluateTaint(queryArg) : null;
          const isConcatenated = queryArg && (queryArg.type === NodeTypes.BINARY_EXPRESSION || queryArg.type === NodeTypes.TEMPLATE_LITERAL);

          if (queryTaint && isConcatenated) {
            findings.push(this.createFinding({
              message: `SQL Injection: Dynamically concatenated query string with user input passed to '${calleeStr}'. Use parameterized placeholders.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: queryTaint.variableChain
            }));
          } else if (isConcatenated && this.nodeToString(queryArg).includes('req.')) {
            findings.push(this.createFinding({
              message: `SQL Injection: Untrusted request parameter interpolated into '${calleeStr}'.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: [this.nodeToString(queryArg)]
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
    if (node.type === NodeTypes.BINARY_EXPRESSION) {
      return `${this.nodeToString(node.left)} + ${this.nodeToString(node.right)}`;
    }
    return '';
  }
}
