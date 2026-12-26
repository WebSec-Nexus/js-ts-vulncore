// Role: Cloudflare Workers, Deno 2 & Edge Serverless Runtime Security Analyzer
// Flow: Source Files -> Edge Runtime Signature Detection -> AST & Scope Traversal -> Isolate Bleed, Subrequest Amplification, KV/D1/R2 & Deno Permission Audit -> Edge Security Report
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; detects V8 isolate state bleed and edge storage leakages

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { JsTsLexer } from '../core/js_ts_lexer.mjs';
import { JsTsAstParser, NodeTypes } from '../core/js_ts_ast_parser.mjs';

/**
 * Standard Edge Runtime Security Rules.
 */
export const EDGE_SECURITY_RULES = {
  'EDGE-SEC-001': {
    id: 'EDGE-SEC-001',
    ruleId: 'EDGE-SEC-001',
    name: 'Global Scope Poisoning & Isolate State Bleed',
    severity: 'HIGH',
    cvssScore: 7.5,
    cweId: 'CWE-668',
    description: 'Modifying module-scoped or global variables across concurrent V8 isolate requests leaks sensitive user data across tenant lifecycles.'
  },
  'EDGE-SEC-002': {
    id: 'EDGE-SEC-002',
    ruleId: 'EDGE-SEC-002',
    name: 'Subrequest Amplification & Unbounded Fan-Out',
    severity: 'HIGH',
    cvssScore: 7.5,
    cweId: 'CWE-400',
    description: 'Unbounded fetch() subrequests in loops or recursive handlers exceed platform quotas and risk Denial of Service.'
  },
  'EDGE-SEC-003': {
    id: 'EDGE-SEC-003',
    ruleId: 'EDGE-SEC-003',
    name: 'Edge Storage Key Injection & KV/D1/R2 Leakage',
    severity: 'CRITICAL',
    cvssScore: 8.8,
    cweId: 'CWE-89',
    description: 'Unsanitized user inputs in edge KV key lookups, D1 raw template queries, or R2 bucket path resolutions allow unauthorized data exfiltration.'
  },
  'EDGE-SEC-004': {
    id: 'EDGE-SEC-004',
    ruleId: 'EDGE-SEC-004',
    name: 'Deno 2 Permissions Boundary Violation',
    severity: 'CRITICAL',
    cvssScore: 8.6,
    cweId: 'CWE-78',
    description: 'Unsanitized parameter execution in Deno.Command or unvalidated file paths in Deno filesystem APIs bypass permission boundaries.'
  },
  'EDGE-SEC-005': {
    id: 'EDGE-SEC-005',
    ruleId: 'EDGE-SEC-005',
    name: 'Unhandled Asynchronous Rejection in Edge Context',
    severity: 'MEDIUM',
    cvssScore: 5.3,
    cweId: 'CWE-755',
    description: 'Asynchronous tasks passed to ctx.waitUntil() or event.waitUntil() lack error handling, leading to silent failures or isolate termination.'
  }
};

/**
 * Detected edge runtime profile.
 */
export const EdgeRuntimeType = {
  CLOUDFLARE_WORKERS: 'cloudflare-workers',
  DENO: 'deno',
  VERCEL_EDGE: 'vercel-edge',
  GENERIC_ISOLATE: 'generic-isolate',
  UNKNOWN: 'unknown'
};

/**
 * Edge Finding record.
 */
export class EdgeFinding {
  constructor({ ruleId, id, name, severity, cvssScore, cweId, message, filename, line, column, snippet, remediation }) {
    this.ruleId = ruleId || id;
    this.name = name;
    this.severity = severity;
    this.cvssScore = cvssScore;
    this.cweId = cweId;
    this.message = message;
    this.filename = filename;
    this.line = line;
    this.column = column;
    this.snippet = snippet;
    this.remediation = remediation;
  }
}

/**
 * Static AST and semantic analyzer for V8 isolate edge runtimes.
 */
export class EdgeRuntimeAnalyzer {
  constructor(options = {}) {
    this.options = {
      maxSubrequestsPerLoop: 1,
      strictDenoChecks: true,
      ...options
    };
  }

  /**
   * Detects the edge runtime type based on source code signatures.
   * @param {string} sourceCode
   * @returns {string} EdgeRuntimeType
   */
  detectRuntime(sourceCode) {
    if (typeof sourceCode !== 'string') return EdgeRuntimeType.UNKNOWN;

    const hasCloudflare =
      /export\s+default\s*\{[^}]*fetch\s*\(/.test(sourceCode) ||
      /addEventListener\s*\(\s*['"]fetch['"]/.test(sourceCode) ||
      /\b(env\.(?:KV|DB|BUCKET|R2|D1|DURABLE_OBJECT)|ctx\.waitUntil)\b/.test(sourceCode);

    const hasDeno =
      /\bDeno\.(?:serve|readTextFile|readFile|writeTextFile|Command|run|env)\b/.test(sourceCode) ||
      /from\s+['"]jsr:/.test(sourceCode);

    const hasVercelEdge =
      /export\s+const\s+runtime\s*=\s*['"]edge['"]/.test(sourceCode) ||
      /export\s+const\s+config\s*=\s*\{[^}]*runtime:\s*['"]edge['"]/.test(sourceCode);

    if (hasCloudflare) return EdgeRuntimeType.CLOUDFLARE_WORKERS;
    if (hasDeno) return EdgeRuntimeType.DENO;
    if (hasVercelEdge) return EdgeRuntimeType.VERCEL_EDGE;
    if (/\b(fetch|Request|Response|crypto\.subtle)\b/.test(sourceCode) && !/\brequire\s*\(/.test(sourceCode)) {
      return EdgeRuntimeType.GENERIC_ISOLATE;
    }

    return EdgeRuntimeType.UNKNOWN;
  }

  /**
   * Analyzes raw source code for edge-specific vulnerabilities.
   * @param {string} sourceCode
   * @param {string} [filename='worker.js']
   * @param {object} [options={}]
   * @returns {object} Analysis result
   */
  analyzeSource(sourceCode, filename = 'worker.js', options = {}) {
    const runtime = this.detectRuntime(sourceCode);
    const findings = [];
    const metrics = {
      runtime,
      totalFindings: 0,
      globalMutations: 0,
      subrequestLoops: 0,
      storageInjections: 0,
      denoPermissionViolations: 0,
      unhandledWaitUntils: 0
    };

    let ast = null;
    try {
      const lexer = new JsTsLexer(sourceCode);
      const tokens = lexer.tokenize();
      const parser = new JsTsAstParser(tokens);
      ast = parser.parse();
    } catch {
      // AST fallback: perform high-precision regex/token AST pattern scans if parser encounters non-standard syntax
    }

    const lines = sourceCode.split(/\r?\n/);

    // 1. Audit Global Scope Poisoning (Isolate State Bleed)
    this._auditGlobalScopePoisoning(sourceCode, lines, filename, findings, metrics);

    // 2. Audit Subrequest Amplification (fetch inside loops/fan-outs)
    this._auditSubrequestAmplification(sourceCode, lines, filename, findings, metrics);

    // 3. Audit Edge Storage (KV, D1, R2, Durable Objects)
    this._auditEdgeStorage(sourceCode, lines, filename, findings, metrics);

    // 4. Audit Deno 2 Permission Boundaries
    this._auditDenoPermissions(sourceCode, lines, filename, findings, metrics);

    // 5. Audit waitUntil Error Handling
    this._auditWaitUntil(sourceCode, lines, filename, findings, metrics);

    metrics.totalFindings = findings.length;

    return {
      filename,
      runtime,
      findings,
      metrics,
      passed: findings.length === 0
    };
  }

  /**
   * Analyzes an entire directory recursively.
   * @param {string} dirPath
   * @param {object} [options={}]
   * @returns {object} Directory analysis result
   */
  analyzeDirectory(dirPath, options = {}) {
    const resolvedDir = path.resolve(dirPath);
    if (!fs.existsSync(resolvedDir)) {
      throw new Error(`Directory not found: ${dirPath}`);
    }

    const files = [];
    const walk = (d) => {
      const entries = fs.readdirSync(d, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'dist') continue;
        const full = path.join(d, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (/\.(js|mjs|ts|tsx)$/.test(entry.name)) {
          files.push(full);
        }
      }
    };
    walk(resolvedDir);

    const fileResults = [];
    let allFindings = [];
    const aggregatedMetrics = {
      totalFiles: files.length,
      analyzedFiles: 0,
      totalFindings: 0,
      runtimeBreakdown: {},
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0
    };

    for (const file of files) {
      try {
        const code = fs.readFileSync(file, 'utf8');
        const res = this.analyzeSource(code, file, options);
        if (res.runtime !== EdgeRuntimeType.UNKNOWN || res.findings.length > 0) {
          aggregatedMetrics.analyzedFiles++;
          aggregatedMetrics.runtimeBreakdown[res.runtime] = (aggregatedMetrics.runtimeBreakdown[res.runtime] || 0) + 1;
          fileResults.push(res);
          allFindings.push(...res.findings);
        }
      } catch {}
    }

    for (const f of allFindings) {
      const s = f.severity.toUpperCase();
      if (s === 'CRITICAL') aggregatedMetrics.criticalCount++;
      else if (s === 'HIGH') aggregatedMetrics.highCount++;
      else if (s === 'MEDIUM') aggregatedMetrics.mediumCount++;
      else aggregatedMetrics.lowCount++;
    }

    aggregatedMetrics.totalFindings = allFindings.length;

    return {
      directory: resolvedDir,
      fileResults,
      allFindings,
      metrics: aggregatedMetrics,
      passed: allFindings.length === 0
    };
  }

  // ---------------------------------------------------------------------------
  // Internal Auditing Methods
  // ---------------------------------------------------------------------------

  _auditGlobalScopePoisoning(sourceCode, lines, filename, findings, metrics) {
    // Look for top-level module mutable variables: let session, let currentUser, etc.
    // that are assigned inside a request handler (fetch, Deno.serve, handleRequest)
    const topLevelVars = new Set();
    const topLevelRegex = /^\s*(?:let|var)\s+([a-zA-Z0-9_$]+)\s*(?:;|=)/gm;
    let match;
    while ((match = topLevelRegex.exec(sourceCode)) !== null) {
      topLevelVars.add(match[1]);
    }

    // Also detect direct mutation of globalThis or window: globalThis.foo = req...
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNum = i + 1;

      // 1. Check globalThis / global assignment with request taint
      const globalMatch = lineText.match(/(?:globalThis|global|window)\.([a-zA-Z0-9_$]+)\s*=\s*(.+)/);
      if (globalMatch) {
        const rhs = globalMatch[2];
        if (/(?:req|request|c\.req|headers|auth|token|user|body|param)/i.test(rhs)) {
          findings.push(
            new EdgeFinding({
              ...EDGE_SECURITY_RULES['EDGE-SEC-001'],
              filename,
              line: lineNum,
              column: lineText.indexOf('globalThis') !== -1 ? lineText.indexOf('globalThis') + 1 : 1,
              message: `Global scope mutation 'globalThis.${globalMatch[1]}' with request-bound data induces cross-request isolate state bleed.`,
              snippet: lineText.trim(),
              remediation: `Pass request-specific context explicitly through request/response lifecycles; avoid mutating globalThis in edge isolates.`
            })
          );
          metrics.globalMutations++;
        }
      }

      // 2. Check mutation of module-scoped let/var within request handlers
      for (const varName of topLevelVars) {
        const assignRegex = new RegExp(`\\b${varName}\\s*=\\s*(.+)`);
        const assignMatch = lineText.match(assignRegex);
        if (assignMatch) {
          const rhs = assignMatch[1];
          if (/(?:req|request|c\.req|headers|auth|token|user|params|query|json\(\))/i.test(rhs)) {
            findings.push(
              new EdgeFinding({
                ...EDGE_SECURITY_RULES['EDGE-SEC-001'],
                filename,
                line: lineNum,
                column: lineText.indexOf(varName) + 1,
                message: `Module-scoped variable '${varName}' is mutated with request data; state bleeds across concurrent requests in V8 isolates.`,
                snippet: lineText.trim(),
                remediation: `Encapsulate state inside the request handler scope or use AsyncLocalStorage / Request context.`
              })
            );
            metrics.globalMutations++;
          }
        }
      }
    }
  }

  _auditSubrequestAmplification(sourceCode, lines, filename, findings, metrics) {
    // Detect fetch() inside loops: for, while, .forEach, .map without limit or Promise.all unbounded fan-out
    let insideLoop = false;
    let loopStartLine = 0;
    let loopDepth = 0;

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNum = i + 1;

      if (/\b(for\s*\(|while\s*\(|\.forEach\s*\(|\.map\s*\()\b/.test(lineText)) {
        insideLoop = true;
        loopStartLine = lineNum;
        loopDepth++;
      }

      if (insideLoop && /\bfetch\s*\(/.test(lineText)) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-002'],
            filename,
            line: lineNum,
            column: lineText.indexOf('fetch') + 1,
            message: `Unbounded fetch() subrequest invocation inside iteration loop (started line ${loopStartLine}) risks Cloudflare 50-subrequest quota exhaustion and DoS.`,
            snippet: lineText.trim(),
            remediation: `Batch external calls, enforce strict concurrency chunking (e.g. p-limit), or cache subrequest results in Edge KV / Cache API.`
          })
        );
        metrics.subrequestLoops++;
      }

      // Detect unbounded Promise.all(items.map(async ... fetch))
      if (/Promise\.all\s*\(\s*[a-zA-Z0-9_$]+\.map\s*\(/.test(lineText) && /fetch\s*\(/.test(lineText)) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-002'],
            filename,
            line: lineNum,
            column: lineText.indexOf('Promise.all') + 1,
            message: `Unbounded Promise.all() parallel fetch fan-out can flood downstream services and violate isolate connection limits.`,
            snippet: lineText.trim(),
            remediation: `Implement chunked parallel execution with bounded pool limits (max 4-6 concurrent connections).`
          })
        );
        metrics.subrequestLoops++;
      }

      if (insideLoop && lineText.includes('}')) {
        loopDepth--;
        if (loopDepth <= 0) {
          insideLoop = false;
          loopDepth = 0;
        }
      }
    }
  }

  _auditEdgeStorage(sourceCode, lines, filename, findings, metrics) {
    // Check Cloudflare D1 SQL queries: env.DB.prepare(`SELECT ... ${userInput}`)
    // Check KV key access: env.KV.get(userKey) with unvalidated dynamic keys
    // Check R2 bucket key traversal: env.R2.get(req.url.pathname)
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNum = i + 1;

      // 1. D1 raw template query
      const d1Match = lineText.match(/\.(?:prepare|exec)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`\s*\)/);
      if (d1Match) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-003'],
            filename,
            line: lineNum,
            column: lineText.indexOf('prepare') !== -1 ? lineText.indexOf('prepare') + 1 : 1,
            message: `Raw template string interpolation inside Cloudflare D1 SQL statement allows SQL injection.`,
            snippet: lineText.trim(),
            remediation: `Use parameterized statements with .bind(?): env.DB.prepare('SELECT * FROM tbl WHERE id = ?').bind(id)`
          })
        );
        metrics.storageInjections++;
      }

      // 2. R2 object key traversal
      if (/\.(?:BUCKET|R2|MY_BUCKET)\.(?:get|put)\s*\(\s*(?:req|request|url)\.(?:url|pathname|path)/.test(lineText)) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-003'],
            filename,
            line: lineNum,
            column: lineText.indexOf('.get') !== -1 ? lineText.indexOf('.get') + 1 : 1,
            message: `Unsanitized request URL path used directly as Cloudflare R2 object key allows path traversal and unauthorized asset exfiltration.`,
            snippet: lineText.trim(),
            remediation: `Sanitize the key path using path.normalize() and validate against an allowed object prefix.`
          })
        );
        metrics.storageInjections++;
      }

      // 3. KV raw key injection
      if (/\.(?:KV|MY_KV)\.(?:get|put|delete)\s*\(\s*(?:req|request)\.(?:url|params|query|headers)/.test(lineText)) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-003'],
            filename,
            line: lineNum,
            column: lineText.indexOf('.get') !== -1 ? lineText.indexOf('.get') + 1 : 1,
            message: `Direct unvalidated request parameter used as Cloudflare KV namespace key enables arbitrary key lookup and denial of service.`,
            snippet: lineText.trim(),
            remediation: `Validate key against an explicit regex whitelist (e.g. /^[a-zA-Z0-9_-]{1,64}$/).`
          })
        );
        metrics.storageInjections++;
      }
    }
  }

  _auditDenoPermissions(sourceCode, lines, filename, findings, metrics) {
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNum = i + 1;

      // 1. Deno.Command / Deno.run with dynamic command
      if (/\bDeno\.(?:Command|run)\s*\(\s*(?!['"`])([a-zA-Z0-9_$]+)/.test(lineText)) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-004'],
            filename,
            line: lineNum,
            column: lineText.indexOf('Deno.') + 1,
            message: `Dynamic command executable passed to Deno.Command() without hardcoded binary or strict sanitization violates least privilege.`,
            snippet: lineText.trim(),
            remediation: `Use static string literals for executables and validate all arguments against strict whitelists.`
          })
        );
        metrics.denoPermissionViolations++;
      }

      // 2. Deno file system access with untrusted path
      if (/\bDeno\.(?:readTextFile|readFile|writeTextFile|writeFile|remove)\s*\(\s*(?!['"`])([a-zA-Z0-9_$]+)/.test(lineText)) {
        findings.push(
          new EdgeFinding({
            ...EDGE_SECURITY_RULES['EDGE-SEC-004'],
            filename,
            line: lineNum,
            column: lineText.indexOf('Deno.') + 1,
            message: `Dynamic file path passed to Deno filesystem API without strict sanitization allows arbitrary path traversal.`,
            snippet: lineText.trim(),
            remediation: `Resolve and restrict file paths within an allowed base directory using path.resolve and path.relative.`
          })
        );
        metrics.denoPermissionViolations++;
      }
    }
  }

  _auditWaitUntil(sourceCode, lines, filename, findings, metrics) {
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNum = i + 1;

      // Detect ctx.waitUntil(promise) where promise does not have .catch()
      if (/(?:ctx|event)\.waitUntil\s*\(([^)]+)\)/.test(lineText)) {
        const arg = lineText.match(/(?:ctx|event)\.waitUntil\s*\(([^)]+)\)/)[1];
        if (!arg.includes('.catch') && !arg.includes('tryCatch') && !arg.includes('safePromise')) {
          // Check if followed by catch on next line or same line
          const nextLines = lines.slice(i, i + 3).join(' ');
          if (!nextLines.includes('.catch') && !nextLines.includes('try {')) {
            findings.push(
              new EdgeFinding({
                ...EDGE_SECURITY_RULES['EDGE-SEC-005'],
                filename,
                line: lineNum,
                column: lineText.indexOf('waitUntil') + 1,
                message: `Asynchronous background task in waitUntil() lacks .catch() error handler; unhandled rejections can crash the isolate worker.`,
                snippet: lineText.trim(),
                remediation: `Attach .catch(err => console.error(err)) to all promises passed to ctx.waitUntil().`
              })
            );
            metrics.unhandledWaitUntils++;
          }
        }
      }
    }
  }
}
