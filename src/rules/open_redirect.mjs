// Role: JS-SEC-012 Open URL Redirection Detection Rule
// Invariant: CWE-601, CVSS 6.1, OWASP A01:2026; checks res.redirect & window.location redirection

import { BaseRule } from './base_rule.mjs';
import { NodeTypes } from '../core/js_ts_ast_parser.mjs';

export class OpenRedirectRule extends BaseRule {
  constructor() {
    super({
      id: 'JS-SEC-012',
      name: 'Open URL Redirection',
      severity: 'MEDIUM',
      cvssScore: 6.1,
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
      cweId: 'CWE-601',
      owasp2026: 'A01:2026',
      description: 'Detects user-controlled input used directly in HTTP redirects (res.redirect) or client-side navigation without domain verification.'
    });
  }

  run({ ast, sourceCode, filename, taintEngine }) {
    const findings = [];
    const redirectSinks = new Set([
      'res.redirect', 'response.redirect',
      'location.replace', 'location.assign'
    ]);

    const walk = (node) => {
      if (!node || typeof node !== 'object') return;

      // 1. Call to res.redirect(url)
      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this.nodeToString(node.callee);
        if (redirectSinks.has(calleeStr) || calleeStr.endsWith('.redirect')) {
          const targetArg = node.arguments?.[0];
          const targetTaint = taintEngine ? taintEngine.evaluateTaint(targetArg) : null;
          const hasWhitelist = sourceCode.includes('ALLOWED_REDIRECTS') ||
                               sourceCode.includes('isSafeRedirect') ||
                               sourceCode.includes('whitelist');

          if (targetTaint && !hasWhitelist) {
            findings.push(this.createFinding({
              message: `Open Redirect: Untrusted parameter passed to '${calleeStr}' allows arbitrary phishing redirections.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: targetTaint.variableChain
            }));
          } else if (!targetTaint && targetArg) {
            const raw = this.nodeToString(targetArg);
            if ((raw.includes('req.query') || raw.includes('redirect_url') || raw.includes('returnUrl')) && !hasWhitelist) {
              findings.push(this.createFinding({
                message: `Open Redirect: User parameter '${raw}' redirected without origin whitelist.`,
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

      // 2. location.href = untrusted
      if (node.type === NodeTypes.ASSIGNMENT_EXPRESSION && node.left?.type === NodeTypes.MEMBER_EXPRESSION) {
        const leftStr = this.nodeToString(node.left);
        if (leftStr === 'location.href' || leftStr === 'window.location.href' || leftStr === 'window.location') {
          const targetTaint = taintEngine ? taintEngine.evaluateTaint(node.right) : null;
          const hasWhitelist = sourceCode.includes('ALLOWED_REDIRECTS') || sourceCode.includes('isSafeRedirect');

          if (targetTaint && !hasWhitelist) {
            findings.push(this.createFinding({
              message: `Client-Side Open Redirect: '${leftStr}' set to tainted input.`,
              filename,
              line: node.loc?.line || 1,
              column: node.loc?.column || 1,
              sourceCode,
              taintTrace: targetTaint.variableChain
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
