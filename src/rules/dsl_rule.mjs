// Role: Declarative Pattern-Matching Security Rule Evaluator (Custom Rule DSL)
// Flow: Declarative Rule Definition -> AST Node Traversal -> Pattern Matcher & Taint Evaluation -> Finding Synthesis
// Invariant: Inherits BaseRule; zero external dependencies; pure ESM; robust against incomplete ASTs

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class DslRule extends BaseRule {
  /**
   * @param {Object} spec Declarative DSL rule specification
   * @param {string} spec.id Unique rule identifier (e.g. 'CUSTOM-001')
   * @param {string} [spec.name] Human-readable rule name
   * @param {string} [spec.severity='HIGH'] CRITICAL | HIGH | MEDIUM | LOW | INFO
   * @param {number} [spec.cvssScore=7.5] CVSS v3.1 base score
   * @param {string} [spec.cvssVector] CVSS v3.1 vector string
   * @param {string} [spec.cweId='CWE-20'] CWE identifier
   * @param {string} [spec.owasp2026='A05:2026'] OWASP 2026 category
   * @param {string} [spec.description=''] Long-form description
   * @param {string} [spec.message=''] Finding message template
   * @param {Object} [spec.pattern] Pattern matching specification
   * @param {Object} [spec.match] Alias for pattern
   * @param {Object|string} [spec.remediation] Remediation template or guidance
   */
  constructor(spec = {}) {
    if (!spec.id) {
      throw new Error('DslRule requires an "id" property');
    }
    super({
      id: spec.id,
      name: spec.name || spec.id,
      severity: spec.severity || 'HIGH',
      cvssScore: spec.cvssScore !== undefined ? Number(spec.cvssScore) : 7.5,
      cvssVector: spec.cvssVector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
      cweId: spec.cweId || 'CWE-20',
      owasp2026: spec.owasp2026 || 'A05:2026',
      description: spec.description || ''
    });

    this.message = spec.message || `${this.name} pattern violation detected.`;
    this.pattern = spec.pattern || spec.match || {};
    this.remediation = spec.remediation || null;
  }

  /**
   * Evaluates the AST and taintEngine against the rule's declarative pattern.
   * @param {Object} context
   * @param {Object} context.ast
   * @param {string} context.sourceCode
   * @param {string} context.filename
   * @param {Object} [context.taintEngine]
   * @returns {Finding[]}
   */
  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    if (!ast) return findings;

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      const matchResult = this.matchesNode(node, { sourceCode, filename, taintEngine });
      if (matchResult && matchResult.matched) {
        const line = node.loc?.line || matchResult.line || 1;
        const column = node.loc?.column || matchResult.column || 1;
        const findingMsg = matchResult.message || this.formatMessage(node);

        const finding = this.createFinding({
          message: findingMsg,
          filename,
          line,
          column,
          sourceCode,
          taintTrace: matchResult.taintTrace || []
        });

        if (this.remediation) {
          finding.remediation = this.remediation;
        }

        findings.push(finding);
      }

      for (const key of Object.keys(node)) {
        if (key === 'loc') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) {
            walk(item);
          }
        } else if (child && typeof child === 'object') {
          walk(child);
        }
      }
    };

    walk(ast);
    return findings;
  }

  /**
   * Tests whether an AST node satisfies the declarative pattern.
   */
  matchesNode(node, { sourceCode, filename, taintEngine }) {
    const pat = this.pattern;
    if (!pat || Object.keys(pat).length === 0) return { matched: false };

    // 1. Node Type constraint
    const targetTypes = pat.nodeType || pat.nodeTypes;
    if (targetTypes) {
      const typeList = Array.isArray(targetTypes) ? targetTypes : [targetTypes];
      if (!typeList.includes(node.type) && !typeList.includes('*')) {
        return { matched: false };
      }
    }

    // 2. Callee constraint (for CallExpression / NewExpression)
    const calleeConstraint = pat.callee || pat.callees;
    if (calleeConstraint) {
      if (node.type !== NodeTypes.CALL_EXPRESSION && node.type !== NodeTypes.NEW_EXPRESSION && node.type !== 'NewExpression') {
        return { matched: false };
      }
      const calleeStr = this.nodeToString(node.callee);
      if (!this.matchesStringOrPattern(calleeStr, calleeConstraint)) {
        return { matched: false };
      }
    }

    // 3. Property constraint (for MemberExpression or assignments to member)
    const propConstraint = pat.property || pat.properties;
    if (propConstraint) {
      let propStr = '';
      if (node.type === NodeTypes.MEMBER_EXPRESSION) {
        propStr = this.getMemberPropertyName(node);
      } else if (node.type === NodeTypes.ASSIGNMENT_EXPRESSION && node.left?.type === NodeTypes.MEMBER_EXPRESSION) {
        propStr = this.getMemberPropertyName(node.left);
      } else if (node.type === NodeTypes.CALL_EXPRESSION && node.callee?.type === NodeTypes.MEMBER_EXPRESSION) {
        propStr = this.getMemberPropertyName(node.callee);
      } else if (node.type === NodeTypes.CALL_EXPRESSION && node.callee?.type === NodeTypes.IDENTIFIER) {
        propStr = node.callee.name;
      } else {
        return { matched: false };
      }
      if (!this.matchesStringOrPattern(propStr, propConstraint)) {
        return { matched: false };
      }
    }

    // 4. Operator constraint (for BinaryExpression or AssignmentExpression)
    const opConstraint = pat.operator || pat.operators;
    if (opConstraint) {
      if (!node.operator || !this.matchesStringOrPattern(node.operator, opConstraint)) {
        return { matched: false };
      }
    }

    // 5. Argument constraints (for CallExpression / NewExpression)
    let taintTrace = [];
    if (pat.arguments) {
      if (node.type !== NodeTypes.CALL_EXPRESSION && node.type !== NodeTypes.NEW_EXPRESSION && node.type !== 'NewExpression') {
        return { matched: false };
      }
      const args = node.arguments || [];
      const constraints = Array.isArray(pat.arguments) ? pat.arguments : [pat.arguments];

      for (const c of constraints) {
        if (c.index !== undefined) {
          const targetArg = args[c.index];
          if (!targetArg) return { matched: false };
          const res = this.testArgumentConstraint(targetArg, c, taintEngine);
          if (!res.matched) return { matched: false };
          if (res.trace) taintTrace.push(...res.trace);
        } else {
          // If no index specified, at least one argument must satisfy constraint
          let satisfied = false;
          for (const arg of args) {
            const res = this.testArgumentConstraint(arg, c, taintEngine);
            if (res.matched) {
              satisfied = true;
              if (res.trace) taintTrace.push(...res.trace);
              break;
            }
          }
          if (!satisfied) return { matched: false };
        }
      }
    }

    // 6. Snippet / Regex constraint on source code
    const snippetPat = pat.snippetRegex || pat.regex;
    if (snippetPat && sourceCode) {
      const lineNum = node.loc?.line;
      let targetText = '';
      if (lineNum) {
        const lines = sourceCode.split(/\r?\n/);
        targetText = lines[lineNum - 1] || '';
      } else {
        targetText = this.nodeToString(node);
      }
      const regex = snippetPat instanceof RegExp ? snippetPat : new RegExp(snippetPat);
      if (!regex.test(targetText)) {
        return { matched: false };
      }
    }

    // 7. General contains / notContains on string representation of the node
    if (pat.contains) {
      const nodeStr = this.nodeToString(node);
      if (!nodeStr.includes(pat.contains)) return { matched: false };
    }
    if (pat.notContains) {
      const nodeStr = this.nodeToString(node);
      if (nodeStr.includes(pat.notContains)) return { matched: false };
    }

    // 8. General isTainted constraint on the node itself
    if (pat.isTainted) {
      let nodeTainted = false;
      if (taintEngine) {
        const t = taintEngine.evaluateTaint(node);
        if (t) {
          nodeTainted = true;
          taintTrace.push(...(t.variableChain || []));
        } else {
          const nodeStr = this.nodeToString(node);
          if (taintEngine.taintedVars?.has(nodeStr)) {
            nodeTainted = true;
            taintTrace.push(nodeStr);
          }
        }
      }
      if (!nodeTainted) return { matched: false };
    }

    return {
      matched: true,
      taintTrace: Array.from(new Set(taintTrace)),
      line: node.loc?.line,
      column: node.loc?.column
    };
  }

  /**
   * Tests a single argument AST node against a constraint specification.
   */
  testArgumentConstraint(arg, constraint, taintEngine) {
    const trace = [];

    // Type constraint
    if (constraint.type) {
      const allowedTypes = Array.isArray(constraint.type) ? constraint.type : [constraint.type];
      if (!allowedTypes.includes(arg.type)) return { matched: false };
    }

    // Literal Value constraint
    if (constraint.value !== undefined) {
      if (arg.value !== constraint.value) return { matched: false };
    }

    const argStr = this.nodeToString(arg);

    // Contains constraint
    if (constraint.contains) {
      if (!argStr.includes(constraint.contains)) return { matched: false };
    }

    // Not Contains constraint
    if (constraint.notContains) {
      if (argStr.includes(constraint.notContains)) return { matched: false };
    }

    // Matches Regex constraint
    if (constraint.matches) {
      const regex = constraint.matches instanceof RegExp ? constraint.matches : new RegExp(constraint.matches);
      if (!regex.test(argStr)) return { matched: false };
    }

    // Taint constraint
    if (constraint.isTainted) {
      let isTainted = false;
      if (taintEngine) {
        const t = taintEngine.evaluateTaint(arg);
        if (t) {
          isTainted = true;
          if (t.variableChain?.length) trace.push(...t.variableChain);
        } else if (taintEngine.taintedVars) {
          if (taintEngine.taintedVars.has(argStr)) {
            isTainted = true;
            trace.push(argStr);
          } else if (arg.name && taintEngine.taintedVars.has(arg.name)) {
            isTainted = true;
            trace.push(arg.name);
          }
        }
        if (!isTainted && (argStr.includes('req.') || argStr.includes('process.argv') || argStr.includes('query.') || argStr.includes('params.'))) {
          isTainted = true;
          trace.push(argStr);
        }
      }
      if (!isTainted) return { matched: false };
    }

    return { matched: true, trace };
  }

  /**
   * Matches string against single string, list of strings, or regex pattern.
   */
  matchesStringOrPattern(value, pattern) {
    if (!value && value !== '') return false;
    if (Array.isArray(pattern)) {
      return pattern.some((p) => this.matchesStringOrPattern(value, p));
    }
    if (pattern instanceof RegExp) {
      return pattern.test(value);
    }
    if (typeof pattern === 'string') {
      if (pattern === value) return true;
      // Also match if callee is member chain and pattern is exact tail, e.g. 'exec' matches 'child_process.exec'
      if (value.endsWith('.' + pattern)) return true;
      try {
        if (pattern.startsWith('/') && pattern.lastIndexOf('/') > 0) {
          const lastSlash = pattern.lastIndexOf('/');
          const regex = new RegExp(pattern.slice(1, lastSlash), pattern.slice(lastSlash + 1));
          return regex.test(value);
        }
      } catch {
        // Fall back to string equality
      }
      return pattern === value;
    }
    return false;
  }

  getMemberPropertyName(memNode) {
    if (!memNode || !memNode.property) return '';
    if (memNode.property.name) return memNode.property.name;
    if (memNode.property.value !== undefined) return String(memNode.property.value);
    return this.nodeToString(memNode.property);
  }

  nodeToString(node) {
    if (!node) return '';
    if (node.type === NodeTypes.IDENTIFIER || node.type === 'Identifier') {
      return node.name || '';
    }
    if (node.type === NodeTypes.LITERAL || node.type === 'Literal') {
      return node.raw !== undefined ? String(node.raw) : (typeof node.value === 'string' ? `'${node.value}'` : String(node.value));
    }
    if (node.type === NodeTypes.MEMBER_EXPRESSION || node.type === 'MemberExpression') {
      const obj = this.nodeToString(node.object);
      const prop = this.nodeToString(node.property);
      return node.computed ? `${obj}[${prop}]` : `${obj}.${prop}`;
    }
    if (node.type === NodeTypes.CALL_EXPRESSION || node.type === 'CallExpression') {
      const callee = this.nodeToString(node.callee);
      const args = (node.arguments || []).map((a) => this.nodeToString(a)).join(', ');
      return `${callee}(${args})`;
    }
    if (node.type === NodeTypes.NEW_EXPRESSION || node.type === 'NewExpression') {
      const callee = this.nodeToString(node.callee);
      const args = (node.arguments || []).map((a) => this.nodeToString(a)).join(', ');
      return `new ${callee}(${args})`;
    }
    if (node.type === NodeTypes.BINARY_EXPRESSION || node.type === 'BinaryExpression') {
      return `${this.nodeToString(node.left)} ${node.operator || '+'} ${this.nodeToString(node.right)}`;
    }
    if (node.type === NodeTypes.ASSIGNMENT_EXPRESSION || node.type === 'AssignmentExpression') {
      return `${this.nodeToString(node.left)} ${node.operator || '='} ${this.nodeToString(node.right)}`;
    }
    if (node.type === NodeTypes.UNARY_EXPRESSION || node.type === 'UnaryExpression') {
      return `${node.operator || ''}${this.nodeToString(node.argument)}`;
    }
    if (node.type === NodeTypes.TEMPLATE_LITERAL || node.type === 'TemplateLiteral') {
      const quasis = (node.quasis || []).map((q) => q.value || '').join('${...}');
      return '`' + quasis + '`';
    }
    if (node.type === NodeTypes.ARRAY_LITERAL || node.type === 'ArrayLiteral') {
      return `[${(node.elements || []).map((e) => this.nodeToString(e)).join(', ')}]`;
    }
    if (node.type === NodeTypes.OBJECT_LITERAL || node.type === 'ObjectLiteral' || node.type === 'ObjectExpression') {
      const props = (node.properties || []).map((p) => {
        if (p.type === NodeTypes.PROPERTY || p.type === 'Property') {
          const k = this.nodeToString(p.key);
          const v = this.nodeToString(p.value);
          return `${k}: ${v}`;
        }
        return this.nodeToString(p);
      }).join(', ');
      return `{ ${props} }`;
    }
    if (node.type === NodeTypes.PROPERTY || node.type === 'Property') {
      const k = this.nodeToString(node.key);
      const v = this.nodeToString(node.value);
      return `${k}: ${v}`;
    }
    return node.name || node.value || '';
  }

  formatMessage(node) {
    let msg = this.message;
    if (msg.includes('${callee}') && node.callee) {
      msg = msg.replace(/\${callee}/g, this.nodeToString(node.callee));
    }
    if (msg.includes('${property}') && node.property) {
      msg = msg.replace(/\${property}/g, this.nodeToString(node.property));
    }
    return msg;
  }
}
