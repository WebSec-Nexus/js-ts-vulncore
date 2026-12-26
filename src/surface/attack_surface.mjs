// Role: Attack Surface Analyzer & Quantitative Vulnerability Exposure Index (ASI) Engine
// Flow: Source Files -> Discover Entry Points (Express/Next.js/Fastify/Hono/WS/CLI) -> Parameter & Auth Analysis -> Sink Reachability -> Cyclomatic Complexity -> Quantitative ASI & Differential Reporting
// Invariant: Zero external runtime dependencies; pure ESM; deterministic ASI calculation; full differential comparison

import fs from 'node:fs';
import path from 'node:path';
import { JsTsLexer } from '../core/js_ts_lexer.mjs';
import { JsTsAstParser, NodeTypes } from '../core/js_ts_ast_parser.mjs';

const AUTH_IDENTIFIERS_REGEX = /(auth|authenticate|requireauth|jwt|passport|sessionguard|verifytoken|isloggedin|checkauth|guard|protect|withauth|session|currentuser|getserversession)/i;

const DANGEROUS_SINK_SPECS = [
  { name: 'SQL/NoSQL Query', regex: /^(query|execute|raw|find|findOne|aggregate|\$where)$/i, category: 'SQL_NOSQL_INJECTION' },
  { name: 'Command Execution', regex: /^(exec|execSync|spawn|spawnSync|execFile)$/i, category: 'COMMAND_INJECTION' },
  { name: 'Code Eval', regex: /^(eval|Function|runInContext|runInNewContext)$/i, category: 'CODE_EXECUTION' },
  { name: 'Prototype Mutation', regex: /^(assign|merge|extend)$/i, category: 'PROTOTYPE_POLLUTION' },
  { name: 'SSRF HTTP Client', regex: /^(fetch|axios|request|get|post|got)$/i, category: 'SSRF' },
  { name: 'File Traversal / FS', regex: /^(readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink)$/i, category: 'PATH_TRAVERSAL' },
  { name: 'DOM XSS / Markup', regex: /^(innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML)$/i, category: 'DOM_XSS' },
  { name: 'Open Redirect', regex: /^(redirect)$/i, category: 'OPEN_REDIRECT' }
];

/**
 * Encapsulates differential attack surface comparison metrics and multi-format reporting.
 */
export class DifferentialAttackSurfaceReport {
  constructor(data = {}) {
    this.baselineMetrics = data.baselineMetrics || null;
    this.currentMetrics = data.currentMetrics || null;
    this.deltaAsi = data.deltaAsi !== undefined ? data.deltaAsi : 0;
    this.percentageChange = data.percentageChange !== undefined ? data.percentageChange : 0;
    this.exposureStatus = data.exposureStatus || 'NEUTRAL'; // 'EXPANDED' | 'REDUCED' | 'NEUTRAL'
    this.addedEntryPoints = Array.isArray(data.addedEntryPoints) ? data.addedEntryPoints : [];
    this.removedEntryPoints = Array.isArray(data.removedEntryPoints) ? data.removedEntryPoints : [];
    this.modifiedEndpoints = Array.isArray(data.modifiedEndpoints) ? data.modifiedEndpoints : [];
    this.timestamp = data.timestamp || new Date().toISOString();
  }

  toJson(indent = 2) {
    return JSON.stringify(
      {
        timestamp: this.timestamp,
        exposureStatus: this.exposureStatus,
        deltaAsi: this.deltaAsi,
        percentageChange: this.percentageChange,
        currentSummary: this.currentMetrics ? {
          asi: this.currentMetrics.asi,
          totalEntryPoints: this.currentMetrics.totalEntryPoints,
          publicPoints: this.currentMetrics.publicPoints,
          authPoints: this.currentMetrics.authPoints,
          unauthenticatedRatio: this.currentMetrics.unauthenticatedRatio,
          totalReachableSinks: this.currentMetrics.totalReachableSinks,
          totalParamsCount: this.currentMetrics.totalParamsCount,
          avgComplexity: this.currentMetrics.avgComplexity
        } : null,
        baselineSummary: this.baselineMetrics ? {
          asi: this.baselineMetrics.asi,
          totalEntryPoints: this.baselineMetrics.totalEntryPoints,
          publicPoints: this.baselineMetrics.publicPoints,
          authPoints: this.baselineMetrics.authPoints,
          unauthenticatedRatio: this.baselineMetrics.unauthenticatedRatio,
          totalReachableSinks: this.baselineMetrics.totalReachableSinks,
          totalParamsCount: this.baselineMetrics.totalParamsCount,
          avgComplexity: this.baselineMetrics.avgComplexity
        } : null,
        addedEntryPoints: this.addedEntryPoints,
        removedEntryPoints: this.removedEntryPoints,
        modifiedEndpoints: this.modifiedEndpoints
      },
      null,
      indent
    );
  }

  toText() {
    const icon = this.exposureStatus === 'EXPANDED'
      ? '🚨'
      : (this.exposureStatus === 'REDUCED' ? '🛡️' : '⚖️');

    const lines = [
      `\n${icon} [Attack Surface Differential Report]`,
      `======================================================`,
      `Exposure Status   : ${this.exposureStatus}`,
      `Delta ASI Score   : ${this.deltaAsi >= 0 ? '+' : ''}${this.deltaAsi} (${this.percentageChange >= 0 ? '+' : ''}${this.percentageChange}%)`,
      `Current ASI       : ${this.currentMetrics ? this.currentMetrics.asi : 'N/A'}`,
      `Baseline ASI      : ${this.baselineMetrics ? this.baselineMetrics.asi : 'N/A'}`,
      `------------------------------------------------------`,
      `Added Endpoints   : ${this.addedEntryPoints.length}`,
      `Removed Endpoints : ${this.removedEntryPoints.length}`,
      `Modified Endpoints: ${this.modifiedEndpoints.length}`,
      `======================================================`
    ];

    if (this.addedEntryPoints.length > 0) {
      lines.push('\n[+] Added Entry Points:');
      for (const ep of this.addedEntryPoints) {
        lines.push(`  • [${ep.framework}] ${ep.method} ${ep.path || ep.name} (${ep.authenticated ? 'AUTH' : 'PUBLIC'}) [Sinks: ${ep.reachableSinks.length}]`);
      }
    }

    if (this.removedEntryPoints.length > 0) {
      lines.push('\n[-] Removed Entry Points:');
      for (const ep of this.removedEntryPoints) {
        lines.push(`  • [${ep.framework}] ${ep.method} ${ep.path || ep.name}`);
      }
    }

    if (this.modifiedEndpoints.length > 0) {
      lines.push('\n[~] Modified Entry Points:');
      for (const mod of this.modifiedEndpoints) {
        lines.push(`  • ${mod.name}: Delta Complexity=${mod.deltaComplexity}, Delta Sinks=${mod.deltaSinks}`);
      }
    }

    return lines.join('\n');
  }

  toMarkdown() {
    const icon = this.exposureStatus === 'EXPANDED' ? '🚨' : (this.exposureStatus === 'REDUCED' ? '🛡️' : '⚖️');
    return `
# ${icon} Differential Attack Surface Analytics Report

**Exposure Status:** \`${this.exposureStatus}\` | **Delta ASI:** \`${this.deltaAsi >= 0 ? '+' : ''}${this.deltaAsi}\` (\`${this.percentageChange >= 0 ? '+' : ''}${this.percentageChange}%\`)
**Generated At:** \`${this.timestamp}\`

---

## 📊 Quantitative Attack Surface Index (ASI) Comparison

| Metric | Baseline | Current | Delta |
| :--- | :---: | :---: | :---: |
| **Composite ASI** | **${this.baselineMetrics ? this.baselineMetrics.asi : '0.00'}** | **${this.currentMetrics ? this.currentMetrics.asi : '0.00'}** | **${this.deltaAsi >= 0 ? '+' : ''}${this.deltaAsi}** |
| Total Entry Points | ${this.baselineMetrics?.totalEntryPoints ?? 0} | ${this.currentMetrics?.totalEntryPoints ?? 0} | ${(this.currentMetrics?.totalEntryPoints ?? 0) - (this.baselineMetrics?.totalEntryPoints ?? 0)} |
| Public (Unauth) Perimeter | ${this.baselineMetrics?.publicPoints ?? 0} | ${this.currentMetrics?.publicPoints ?? 0} | ${(this.currentMetrics?.publicPoints ?? 0) - (this.baselineMetrics?.publicPoints ?? 0)} |
| Authenticated Points | ${this.baselineMetrics?.authPoints ?? 0} | ${this.currentMetrics?.authPoints ?? 0} | ${(this.currentMetrics?.authPoints ?? 0) - (this.baselineMetrics?.authPoints ?? 0)} |
| Unauthenticated Perimeter Ratio | ${this.baselineMetrics ? (this.baselineMetrics.unauthenticatedRatio * 100).toFixed(1) + '%' : '0%'} | ${this.currentMetrics ? (this.currentMetrics.unauthenticatedRatio * 100).toFixed(1) + '%' : '0%'} | - |
| Reachable Dangerous Sinks | ${this.baselineMetrics?.totalReachableSinks ?? 0} | ${this.currentMetrics?.totalReachableSinks ?? 0} | ${(this.currentMetrics?.totalReachableSinks ?? 0) - (this.baselineMetrics?.totalReachableSinks ?? 0)} |
| Attack Parameter Surface | ${this.baselineMetrics?.totalParamsCount ?? 0} | ${this.currentMetrics?.totalParamsCount ?? 0} | ${(this.currentMetrics?.totalParamsCount ?? 0) - (this.baselineMetrics?.totalParamsCount ?? 0)} |
| Average Handler Complexity | ${this.baselineMetrics?.avgComplexity ?? 0} | ${this.currentMetrics?.avgComplexity ?? 0} | ${(this.currentMetrics ? (this.currentMetrics.avgComplexity - (this.baselineMetrics?.avgComplexity ?? 0)).toFixed(2) : 0)} |

---

## 🔍 Differential Endpoint Changes

### ➕ Newly Introduced Entry Points (${this.addedEntryPoints.length})
${
  this.addedEntryPoints.length === 0
    ? '_No new entry points introduced._'
    : this.addedEntryPoints
        .map(
          (ep) =>
            `- **[${ep.framework}]** \`${ep.method} ${ep.path || ep.name}\` (${ep.authenticated ? '🔒 AUTH' : '🌐 PUBLIC'}) | Params: ${ep.parameters.length} | Reachable Sinks: ${ep.reachableSinks.length} | Complexity: ${ep.complexity}`
        )
        .join('\n')
}

### ➖ Retired Entry Points (${this.removedEntryPoints.length})
${
  this.removedEntryPoints.length === 0
    ? '_No entry points removed._'
    : this.removedEntryPoints
        .map((ep) => `- **[${ep.framework}]** \`${ep.method} ${ep.path || ep.name}\``)
        .join('\n')
}

### 🔄 Modified Endpoints (${this.modifiedEndpoints.length})
${
  this.modifiedEndpoints.length === 0
    ? '_No endpoints modified._'
    : this.modifiedEndpoints
        .map(
          (mod) =>
            `- \`${mod.name}\` - Delta Complexity: ${mod.deltaComplexity}, Delta Sinks: ${mod.deltaSinks}, Auth Changed: ${mod.authChanged ? 'YES' : 'NO'}`
        )
        .join('\n')
}
`.trim();
  }
}

/**
 * Enterprise Attack Surface Analyzer.
 * Discovers perimeter entry points, maps attack surfaces, calculates cyclomatic complexity,
 * and tracks the composite Attack Surface Index (ASI).
 */
export class AttackSurfaceAnalyzer {
  constructor(options = {}) {
    this.options = options;
  }

  /**
   * Analyzes an isolated source code string for entry points and computes metrics.
   *
   * @param {string} source - Source code
   * @param {string} [filePath] - File path or virtual name
   * @returns {Object} Analysis metrics for this source file
   */
  analyzeSource(source, filePath = 'inline.js') {
    if (typeof source !== 'string') {
      source = String(source || '');
    }
    let ast = null;
    try {
      const lexer = new JsTsLexer(source, filePath);
      const tokens = lexer.tokenize();
      const parser = new JsTsAstParser(tokens, filePath);
      ast = parser.parse();
    } catch {
      // Fallback: minimal dummy program AST if parse fails
      ast = { type: NodeTypes.PROGRAM, body: [] };
    }

    const entryPoints = [];
    const hasUseServerDirective = /^\s*["']use server["']/m.test(source);

    this._discoverEntryPoints(ast, source, filePath, hasUseServerDirective, entryPoints);

    // Compute metrics
    return this._calculateMetrics(entryPoints, [filePath]);
  }

  /**
   * Recursively scans and analyzes a directory of JS/TS files for attack surface metrics.
   *
   * @param {string} dirPath - Target directory path
   * @param {Object} [options]
   * @returns {Object} Comprehensive attack surface metrics across codebase
   */
  analyzeDirectory(dirPath, options = {}) {
    const fullDir = path.resolve(dirPath);
    const validExts = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts']);
    const ignoreDirs = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.next', '.cache', 'coverage']);

    const codeFiles = [];
    const walk = (cur) => {
      if (!fs.existsSync(cur)) return;
      const entries = fs.readdirSync(cur, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          if (!ignoreDirs.has(entry.name)) walk(full);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (validExts.has(ext)) codeFiles.push(full);
        }
      }
    };

    if (fs.existsSync(fullDir)) {
      if (fs.statSync(fullDir).isDirectory()) {
        walk(fullDir);
      } else {
        codeFiles.push(fullDir);
      }
    }

    const allEntryPoints = [];

    for (const file of codeFiles) {
      try {
        const content = fs.readFileSync(file, 'utf8');
        const fileMetrics = this.analyzeSource(content, file);
        allEntryPoints.push(...fileMetrics.entryPoints);
      } catch {
        // Skip unreadable files
      }
    }

    return this._calculateMetrics(allEntryPoints, codeFiles, fullDir);
  }

  /**
   * Compares baseline attack surface metrics with current metrics, producing differential analysis.
   *
   * @param {Object} baselineMetrics
   * @param {Object} currentMetrics
   * @returns {DifferentialAttackSurfaceReport}
   */
  compareAttackSurfaces(baselineMetrics, currentMetrics) {
    const baselineEps = baselineMetrics?.entryPoints || [];
    const currentEps = currentMetrics?.entryPoints || [];

    const baselineMap = new Map();
    for (const ep of baselineEps) {
      const key = `${ep.framework}::${ep.method}::${ep.path || ep.name}`;
      baselineMap.set(key, ep);
    }

    const currentMap = new Map();
    for (const ep of currentEps) {
      const key = `${ep.framework}::${ep.method}::${ep.path || ep.name}`;
      currentMap.set(key, ep);
    }

    const addedEntryPoints = [];
    const modifiedEndpoints = [];

    for (const [key, curEp] of currentMap.entries()) {
      if (!baselineMap.has(key)) {
        addedEntryPoints.push(curEp);
      } else {
        const baseEp = baselineMap.get(key);
        const deltaComplexity = curEp.complexity - baseEp.complexity;
        const deltaSinks = curEp.reachableSinks.length - baseEp.reachableSinks.length;
        const authChanged = curEp.authenticated !== baseEp.authenticated;

        if (deltaComplexity !== 0 || deltaSinks !== 0 || authChanged) {
          modifiedEndpoints.push({
            name: `${curEp.method} ${curEp.path || curEp.name}`,
            deltaComplexity,
            deltaSinks,
            authChanged,
            currentComplexity: curEp.complexity,
            baselineComplexity: baseEp.complexity
          });
        }
      }
    }

    const removedEntryPoints = [];
    for (const [key, baseEp] of baselineMap.entries()) {
      if (!currentMap.has(key)) {
        removedEntryPoints.push(baseEp);
      }
    }

    const baseAsi = baselineMetrics?.asi !== undefined ? baselineMetrics.asi : 0;
    const curAsi = currentMetrics?.asi !== undefined ? currentMetrics.asi : 0;
    const deltaAsi = Number((curAsi - baseAsi).toFixed(2));

    let percentageChange = 0;
    if (baseAsi > 0) {
      percentageChange = Number((((curAsi - baseAsi) / baseAsi) * 100).toFixed(2));
    } else if (curAsi > 0) {
      percentageChange = 100.0;
    }

    let exposureStatus = 'NEUTRAL';
    if (deltaAsi > 0.05) exposureStatus = 'EXPANDED';
    else if (deltaAsi < -0.05) exposureStatus = 'REDUCED';

    return new DifferentialAttackSurfaceReport({
      baselineMetrics,
      currentMetrics,
      deltaAsi,
      percentageChange,
      exposureStatus,
      addedEntryPoints,
      removedEntryPoints,
      modifiedEndpoints
    });
  }

  /**
   * Internal recursive discovery of entry points across AST.
   * @private
   */
  _discoverEntryPoints(ast, source, filePath, hasUseServerDirective, entryPoints) {
    const HTTP_METHODS = new Set(['get', 'post', 'put', 'delete', 'patch', 'head', 'options', 'all', 'use', 'route']);
    const SERVER_ROUTER_OBJECTS = /^(app|router|server|fastify|hono|api|route|endpoints|webApp|instance|bot)$/i;

    const visit = (node, parent = null) => {
      if (!node || typeof node !== 'object') return;

      // 1. Next.js App Router Route Handlers: export async function GET(req)...
      if (node.type === NodeTypes.EXPORT_NAMED_DECLARATION) {
        if (node.declaration) {
          this._checkNamedExportEntry(node.declaration, filePath, hasUseServerDirective, entryPoints);
        }
      } else if (node.type === NodeTypes.FUNCTION_DECLARATION && (node.isExported || node.exported)) {
        this._checkNamedExportEntry(node, filePath, hasUseServerDirective, entryPoints);
      } else if (node.type === NodeTypes.VARIABLE_DECLARATION && (node.isExported || node.exported)) {
        this._checkNamedExportEntry(node, filePath, hasUseServerDirective, entryPoints);
      }

      // 2. Next.js Server Actions via top-level or inline "use server"
      if (hasUseServerDirective && (node.type === NodeTypes.FUNCTION_DECLARATION || node.type === NodeTypes.FUNCTION_EXPRESSION || node.type === NodeTypes.ARROW_FUNCTION_EXPRESSION)) {
        const fnName = node.id?.name || (parent?.id?.name) || 'anonymousServerAction';
        this._registerEntryPoint(entryPoints, {
          framework: 'Next.js 15 Server Action',
          method: 'ACTION',
          path: fnName,
          filePath,
          line: node.loc?.line || 1,
          handlerNode: node,
          authenticated: this._checkAuthInFunction(node)
        });
      }

      // 3. HTTP Server Routes (Express, Koa, Connect, Fastify, Hono) & WebSockets & CLI / IPC
      if (node.type === NodeTypes.CALL_EXPRESSION) {
        const callee = node.callee;

        // Pattern A: app.get('/path', [middleware...], handler)
        if (callee && callee.type === NodeTypes.MEMBER_EXPRESSION) {
          const propName = callee.property?.name?.toLowerCase();
          const objName = this._getExpressionName(callee.object);

          if (propName && HTTP_METHODS.has(propName) && SERVER_ROUTER_OBJECTS.test(objName)) {
            let routePath = '/';
            let handlerNode = null;
            let hasAuth = false;

            for (let i = 0; i < (node.arguments || []).length; i++) {
              const arg = node.arguments[i];
              if (i === 0 && (arg.type === NodeTypes.LITERAL || arg.type === NodeTypes.TEMPLATE_LITERAL)) {
                routePath = this._extractStringValue(arg) || '/';
              } else if (this._isAuthNode(arg)) {
                hasAuth = true;
              } else if (this._isFunctionNode(arg)) {
                handlerNode = arg;
              }
            }

            if (handlerNode || routePath !== '/') {
              let framework = 'Express/Connect';
              if (objName.includes('fastify') || objName.includes('server')) framework = 'Fastify';
              else if (objName.includes('hono')) framework = 'Hono';
              else if (objName.includes('router')) framework = 'Router';

              this._registerEntryPoint(entryPoints, {
                framework,
                method: propName.toUpperCase(),
                path: routePath,
                filePath,
                line: node.loc?.line || 1,
                handlerNode: handlerNode || node,
                authenticated: hasAuth || (handlerNode ? this._checkAuthInFunction(handlerNode) : false)
              });
            }
          }

          // Pattern B: WebSockets: ws.on('message', handler)
          if (propName === 'on' || propName === 'addlistener') {
            const firstArg = node.arguments?.[0];
            const eventName = firstArg ? this._extractStringValue(firstArg) : '';

            if (objName.match(/^(ws|wss|socket|io|client)$/i) || eventName.match(/^(message|connection|data|event)$/i)) {
              const handler = node.arguments?.[1];
              this._registerEntryPoint(entryPoints, {
                framework: 'WebSocket / Socket.IO',
                method: `WS_${(eventName || 'MESSAGE').toUpperCase()}`,
                path: eventName || 'message',
                filePath,
                line: node.loc?.line || 1,
                handlerNode: handler || node,
                authenticated: this._checkAuthInFunction(handler)
              });
            }

            // Pattern C: IPC / Process: process.on('message', ...)
            if (objName === 'process' && eventName === 'message') {
              const handler = node.arguments?.[1];
              this._registerEntryPoint(entryPoints, {
                framework: 'Node.js IPC',
                method: 'IPC_MESSAGE',
                path: 'process.on(message)',
                filePath,
                line: node.loc?.line || 1,
                handlerNode: handler || node,
                authenticated: false
              });
            }
          }
        }
      }

      // 4. CLI Entry Points: process.argv / process.stdin
      if (node.type === NodeTypes.MEMBER_EXPRESSION) {
        if (node.object?.name === 'process' && node.property?.name === 'argv') {
          this._registerEntryPoint(entryPoints, {
            framework: 'CLI / Process Args',
            method: 'CLI_INPUT',
            path: 'process.argv',
            filePath,
            line: node.loc?.line || 1,
            handlerNode: node,
            authenticated: false
          });
        }
      }

      // Recurse children
      for (const key of Object.keys(node)) {
        if (key === 'loc') continue;
        const child = node[key];
        if (Array.isArray(child)) {
          for (const item of child) visit(item, node);
        } else if (child && typeof child === 'object') {
          visit(child, node);
        }
      }
    };

    visit(ast);
  }

  /**
   * Analyzes named export declarations for Next.js route handlers or public APIs.
   * @private
   */
  _checkNamedExportEntry(decl, filePath, hasUseServerDirective, entryPoints) {
    const NEXTJS_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']);

    if (decl.type === NodeTypes.FUNCTION_DECLARATION) {
      const name = decl.id?.name;
      if (name && NEXTJS_METHODS.has(name.toUpperCase())) {
        this._registerEntryPoint(entryPoints, {
          framework: 'Next.js 15 App Route',
          method: name.toUpperCase(),
          path: `/${path.basename(filePath, path.extname(filePath))}`,
          filePath,
          line: decl.loc?.line || 1,
          handlerNode: decl,
          authenticated: this._checkAuthInFunction(decl)
        });
      } else if (name) {
        this._registerEntryPoint(entryPoints, {
          framework: 'Public Export',
          method: 'EXPORT',
          path: name,
          filePath,
          line: decl.loc?.line || 1,
          handlerNode: decl,
          authenticated: this._checkAuthInFunction(decl)
        });
      }
    } else if (decl.type === NodeTypes.VARIABLE_DECLARATION) {
      for (const d of decl.declarations || []) {
        const name = d.id?.name;
        if (name && NEXTJS_METHODS.has(name.toUpperCase())) {
          this._registerEntryPoint(entryPoints, {
            framework: 'Next.js 15 App Route',
            method: name.toUpperCase(),
            path: `/${path.basename(filePath, path.extname(filePath))}`,
            filePath,
            line: d.loc?.line || 1,
            handlerNode: d.init || d,
            authenticated: this._checkAuthInFunction(d.init)
          });
        }
      }
    }
  }

  /**
   * Registers discovered entry point after inspecting parameters, reachable sinks, and cyclomatic complexity.
   * @private
   */
  _registerEntryPoint(entryPoints, raw) {
    // Avoid exact duplicate entries at the same line
    const exists = entryPoints.some(
      (ep) => ep.filePath === raw.filePath && ep.line === raw.line && ep.method === raw.method
    );
    if (exists) return;

    const parameters = this._extractParameters(raw.handlerNode);
    const reachableSinks = this._extractReachableSinks(raw.handlerNode);
    const complexity = this._calculateCyclomaticComplexity(raw.handlerNode);

    entryPoints.push({
      framework: raw.framework,
      method: raw.method,
      path: raw.path,
      name: `${raw.framework} ${raw.method} ${raw.path}`,
      filePath: raw.filePath,
      line: raw.line,
      authenticated: Boolean(raw.authenticated),
      parameters,
      reachableSinks,
      complexity
    });
  }

  /**
   * Inspects AST subtree for inputs (query, body, params, headers, cookies).
   * @private
   */
  _extractParameters(node) {
    const params = [];
    if (!node) return params;

    const visit = (n) => {
      if (!n || typeof n !== 'object') return;

      if (n.type === NodeTypes.MEMBER_EXPRESSION) {
        const objName = this._getExpressionName(n.object);
        const propName = n.property?.name || '';

        if (objName.match(/^(req|request|ctx)$/i)) {
          if (propName.match(/^(query|searchparams)$/i)) {
            params.push({ type: 'QUERY_PARAM', name: propName });
          } else if (propName.match(/^(body|payload)$/i)) {
            params.push({ type: 'BODY_PARAM', name: propName });
          } else if (propName.match(/^(headers|header)$/i)) {
            params.push({ type: 'HEADER_PARAM', name: propName });
          } else if (propName.match(/^(cookies|cookie)$/i)) {
            params.push({ type: 'COOKIE_PARAM', name: propName });
          } else if (propName.match(/^(params)$/i)) {
            params.push({ type: 'PATH_PARAM', name: propName });
          }
        } else if (objName === 'process' && propName === 'argv') {
          params.push({ type: 'CLI_ARG', name: 'process.argv' });
        } else if (objName === 'process' && propName === 'env') {
          params.push({ type: 'ENV_VAR', name: 'process.env' });
        }
      }

      // Check Next.js req.json(), req.formData()
      if (n.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this._getExpressionName(n.callee);
        if (calleeStr.match(/json|formdata|text/i)) {
          params.push({ type: 'BODY_STREAM', name: calleeStr });
        }
      }

      for (const key of Object.keys(n)) {
        if (key === 'loc') continue;
        const child = n[key];
        if (Array.isArray(child)) {
          for (const item of child) visit(item);
        } else if (child && typeof child === 'object') {
          visit(child);
        }
      }
    };

    visit(node);
    return params;
  }

  /**
   * Maps reachable dangerous security sinks within handler AST.
   * @private
   */
  _extractReachableSinks(node) {
    const sinks = [];
    if (!node) return sinks;

    const visit = (n) => {
      if (!n || typeof n !== 'object') return;

      let callName = '';
      if (n.type === NodeTypes.CALL_EXPRESSION) {
        callName = this._getExpressionName(n.callee);
      } else if (n.type === NodeTypes.MEMBER_EXPRESSION) {
        callName = n.property?.name || '';
      }

      if (callName) {
        for (const spec of DANGEROUS_SINK_SPECS) {
          if (spec.regex.test(callName)) {
            sinks.push({
              name: callName,
              category: spec.category,
              description: spec.name,
              line: n.loc?.line || 1
            });
            break;
          }
        }
      }

      for (const key of Object.keys(n)) {
        if (key === 'loc') continue;
        const child = n[key];
        if (Array.isArray(child)) {
          for (const item of child) visit(item);
        } else if (child && typeof child === 'object') {
          visit(child);
        }
      }
    };

    visit(node);
    return sinks;
  }

  /**
   * Calculates cyclomatic complexity of handler code:
   * Base = 1, +1 for if, loops, catch, ternary, logical binary ops.
   * @private
   */
  _calculateCyclomaticComplexity(node) {
    if (!node) return 1;
    let complexity = 1;

    const visit = (n) => {
      if (!n || typeof n !== 'object') return;

      if (n.type === NodeTypes.IF_STATEMENT) complexity++;
      else if (n.type === NodeTypes.SWITCH_STATEMENT) {
        // Each non-default switch case adds 1
        for (const c of n.cases || []) {
          if (c.test) complexity++;
        }
      } else if (
        n.type === 'ForStatement' ||
        n.type === 'ForInStatement' ||
        n.type === 'ForOfStatement' ||
        n.type === 'WhileStatement' ||
        n.type === 'DoWhileStatement'
      ) {
        complexity++;
      } else if (n.type === NodeTypes.CALL_EXPRESSION && (n.callee?.name === 'for' || n.callee?.name === 'while' || n.callee?.name === 'catch')) {
        complexity++;
      } else if (n.type === NodeTypes.TRY_CATCH_STATEMENT && n.handler) {
        complexity++;
      } else if (n.type === NodeTypes.CONDITIONAL_EXPRESSION) {
        complexity++;
      } else if (n.type === NodeTypes.BINARY_EXPRESSION) {
        if (n.operator === '&&' || n.operator === '||' || n.operator === '??') {
          complexity++;
        }
      }

      for (const key of Object.keys(n)) {
        if (key === 'loc') continue;
        const child = n[key];
        if (Array.isArray(child)) {
          for (const item of child) visit(item);
        } else if (child && typeof child === 'object') {
          visit(child);
        }
      }
    };

    visit(node);
    return complexity;
  }

  /**
   * Checks if an AST node inside route or handler performs authentication verification.
   * @private
   */
  _checkAuthInFunction(node) {
    if (!node) return false;
    let authFound = false;

    const visit = (n) => {
      if (!n || authFound || typeof n !== 'object') return;

      if (n.type === NodeTypes.IDENTIFIER && AUTH_IDENTIFIERS_REGEX.test(n.name)) {
        authFound = true;
        return;
      }

      if (n.type === NodeTypes.CALL_EXPRESSION) {
        const calleeStr = this._getExpressionName(n.callee);
        if (AUTH_IDENTIFIERS_REGEX.test(calleeStr)) {
          authFound = true;
          return;
        }
      }

      if (n.type === NodeTypes.MEMBER_EXPRESSION) {
        const propName = n.property?.name || '';
        if (AUTH_IDENTIFIERS_REGEX.test(propName)) {
          authFound = true;
          return;
        }
      }

      for (const key of Object.keys(n)) {
        if (key === 'loc') continue;
        const child = n[key];
        if (Array.isArray(child)) {
          for (const item of child) visit(item);
        } else if (child && typeof child === 'object') {
          visit(child);
        }
      }
    };

    visit(node);
    return authFound;
  }

  /**
   * Helper verifying if argument matches known auth middleware.
   * @private
   */
  _isAuthNode(node) {
    if (!node) return false;
    if (node.type === NodeTypes.IDENTIFIER) {
      return AUTH_IDENTIFIERS_REGEX.test(node.name);
    }
    if (node.type === NodeTypes.CALL_EXPRESSION) {
      return AUTH_IDENTIFIERS_REGEX.test(this._getExpressionName(node.callee));
    }
    return false;
  }

  _isFunctionNode(node) {
    if (!node) return false;
    return (
      node.type === NodeTypes.FUNCTION_DECLARATION ||
      node.type === NodeTypes.FUNCTION_EXPRESSION ||
      node.type === NodeTypes.ARROW_FUNCTION_EXPRESSION
    );
  }

  _extractStringValue(node) {
    if (!node) return '';
    if (node.type === NodeTypes.LITERAL && typeof node.value === 'string') {
      return node.value;
    }
    if (node.type === NodeTypes.TEMPLATE_LITERAL) {
      return (node.quasis || []).map((q) => q.value?.raw || '').join('');
    }
    return '';
  }

  _getExpressionName(node) {
    if (!node) return '';
    if (node.type === NodeTypes.IDENTIFIER) return node.name;
    if (node.type === NodeTypes.MEMBER_EXPRESSION) {
      const obj = this._getExpressionName(node.object);
      const prop = node.property?.name || '';
      return obj ? `${obj}.${prop}` : prop;
    }
    return '';
  }

  /**
   * Aggregates entry points and calculates composite Attack Surface Index (ASI).
   * @private
   */
  _calculateMetrics(entryPoints, scannedFiles = [], rootDir = '') {
    const totalEntryPoints = entryPoints.length;
    const authPoints = entryPoints.filter((ep) => ep.authenticated).length;
    const publicPoints = totalEntryPoints - authPoints;

    const unauthenticatedRatio = totalEntryPoints > 0
      ? Number((publicPoints / totalEntryPoints).toFixed(4))
      : 0;

    const totalReachableSinks = entryPoints.reduce((acc, ep) => acc + ep.reachableSinks.length, 0);
    const totalParamsCount = entryPoints.reduce((acc, ep) => acc + ep.parameters.length, 0);

    const totalComplexity = entryPoints.reduce((acc, ep) => acc + ep.complexity, 0);
    const avgComplexity = totalEntryPoints > 0
      ? Number((totalComplexity / totalEntryPoints).toFixed(2))
      : 0;

    // Formula: ASI = (publicPoints * 3.0) + (authPoints * 1.0) + (reachableSinks * 2.5) + (paramsCount * 0.8) + (avgComplexity * 0.4)
    const compositeAsi = (publicPoints * 3.0) +
      (authPoints * 1.0) +
      (totalReachableSinks * 2.5) +
      (totalParamsCount * 0.8) +
      (avgComplexity * 0.4);

    const asi = Number(compositeAsi.toFixed(2));

    return {
      rootDir,
      scannedFilesCount: scannedFiles.length,
      scannedFiles,
      totalEntryPoints,
      publicPoints,
      authPoints,
      unauthenticatedRatio,
      totalReachableSinks,
      totalParamsCount,
      avgComplexity,
      asi,
      entryPoints
    };
  }
}
