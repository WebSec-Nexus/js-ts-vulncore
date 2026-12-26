// Role: Whole-Program Inter-File Call Graph & Monorepo Taint Propagation Engine
// Flow: Monorepo Discovery -> Symbol Resolution -> Cross-Module Call Graph -> Inter-File Taint Propagation -> Cross-File Findings
// Invariant: Pure ESM; handles barrel re-exports, Turborepo/Nx workspaces, circular deps; zero external runtime dependencies

import fs from 'node:fs';
import path from 'node:path';
import { JsTsLexer } from './js_ts_lexer.mjs';
import { JsTsAstParser, NodeTypes } from './js_ts_ast_parser.mjs';
import { JsTsTaintEngine, TaintInfo } from './taint_engine.mjs';

/**
 * Resolves module specifiers across relative files, barrel re-exports,
 * and Turborepo / Nx / pnpm monorepo package boundaries.
 */
export class WorkspaceResolver {
  constructor(projectRoot = process.cwd()) {
    this.projectRoot = path.resolve(projectRoot);
    this.packageMap = new Map(); // packageName -> { dir, main, exports }
    this.fileExtensionOrder = ['.ts', '.tsx', '.mjs', '.js', '.jsx', '.json'];
    this.isMonorepo = false;
    this.init();
  }

  init() {
    this.detectMonorepo();
  }

  detectMonorepo() {
    const pkgJsonPath = path.join(this.projectRoot, 'package.json');
    const pnpmWorkspacePath = path.join(this.projectRoot, 'pnpm-workspace.yaml');
    const turboPath = path.join(this.projectRoot, 'turbo.json');
    const nxPath = path.join(this.projectRoot, 'nx.json');

    let workspaceGlobs = [];

    if (fs.existsSync(pkgJsonPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
        if (Array.isArray(pkg.workspaces)) {
          workspaceGlobs = pkg.workspaces;
          this.isMonorepo = true;
        } else if (pkg.workspaces && Array.isArray(pkg.workspaces.packages)) {
          workspaceGlobs = pkg.workspaces.packages;
          this.isMonorepo = true;
        }
      } catch {}
    }

    if (fs.existsSync(pnpmWorkspacePath)) {
      this.isMonorepo = true;
      try {
        const content = fs.readFileSync(pnpmWorkspacePath, 'utf8');
        const lines = content.split(/\r?\n/);
        for (const line of lines) {
          const match = line.match(/^\s*-\s*['"]?([^'"]+)['"]?/);
          if (match) workspaceGlobs.push(match[1]);
        }
      } catch {}
    }

    if (fs.existsSync(turboPath) || fs.existsSync(nxPath)) {
      this.isMonorepo = true;
      if (workspaceGlobs.length === 0) {
        workspaceGlobs = ['packages/*', 'apps/*', 'libs/*'];
      }
    }

    for (const globPattern of workspaceGlobs) {
      this.scanWorkspacePattern(globPattern);
    }
  }

  scanWorkspacePattern(pattern) {
    const cleanPattern = pattern.replace(/\/\*$/, '');
    const baseDir = path.resolve(this.projectRoot, cleanPattern);
    if (!fs.existsSync(baseDir)) return;

    try {
      const entries = fs.readdirSync(baseDir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isDirectory()) {
          const pkgDir = path.join(baseDir, entry.name);
          const pkgJson = path.join(pkgDir, 'package.json');
          if (fs.existsSync(pkgJson)) {
            try {
              const meta = JSON.parse(fs.readFileSync(pkgJson, 'utf8'));
              if (meta.name) {
                this.packageMap.set(meta.name, {
                  dir: pkgDir,
                  name: meta.name,
                  main: meta.main || 'index.js',
                  module: meta.module || null,
                  exports: meta.exports || null
                });
              }
            } catch {}
          }
        }
      }
    } catch {}
  }

  resolveFileCandidate(candidatePath, knownFiles = null) {
    const normalized = path.resolve(candidatePath);

    if (knownFiles) {
      if (knownFiles.has(normalized)) return normalized;
      for (const ext of this.fileExtensionOrder) {
        if (knownFiles.has(normalized + ext)) return normalized + ext;
        const indexCandidate = path.join(normalized, `index${ext}`);
        if (knownFiles.has(indexCandidate)) return indexCandidate;
      }
    }

    if (fs.existsSync(normalized)) {
      const stat = fs.statSync(normalized);
      if (stat.isFile()) return normalized;
      if (stat.isDirectory()) {
        for (const ext of this.fileExtensionOrder) {
          const indexCandidate = path.join(normalized, `index${ext}`);
          if (fs.existsSync(indexCandidate) && fs.statSync(indexCandidate).isFile()) {
            return indexCandidate;
          }
        }
      }
    }

    for (const ext of this.fileExtensionOrder) {
      const withExt = normalized + ext;
      if (fs.existsSync(withExt) && fs.statSync(withExt).isFile()) {
        return withExt;
      }
    }

    return null;
  }

  resolveSpecifier(fromFile, specifier, knownFiles = null) {
    if (!specifier || typeof specifier !== 'string') return null;

    // 1. Relative imports: ./foo, ../utils/bar
    if (specifier.startsWith('.')) {
      const fromDir = path.dirname(path.resolve(fromFile));
      const targetPath = path.resolve(fromDir, specifier);
      return this.resolveFileCandidate(targetPath, knownFiles);
    }

    // 2. Monorepo package resolution: @nexus/shared, @scope/pkg/sub
    for (const [pkgName, pkgMeta] of this.packageMap.entries()) {
      if (specifier === pkgName) {
        const entry = pkgMeta.module || pkgMeta.main || 'index.js';
        return this.resolveFileCandidate(path.resolve(pkgMeta.dir, entry), knownFiles);
      }
      if (specifier.startsWith(pkgName + '/')) {
        const subPath = specifier.slice(pkgName.length + 1);
        const candidate = path.resolve(pkgMeta.dir, subPath);
        return this.resolveFileCandidate(candidate, knownFiles);
      }
    }

    return null;
  }
}

/**
 * Symbol metadata and export/import descriptor for a single file.
 */
export class ModuleSymbolTable {
  constructor(filePath, ast, sourceCode) {
    this.filePath = path.resolve(filePath);
    this.ast = ast;
    this.sourceCode = sourceCode;

    // Imported symbols: localName -> { sourceSpecifier, importedName, loc, isTypeOnly }
    this.imports = new Map();

    // Exported symbols: exportedName -> { localName, isDefault, isReExport, reExportSource, isWildcard, loc, node }
    this.exports = new Map();

    // Declared functions: funcName -> { params: [], loc, node, isExported }
    this.functions = new Map();

    // Call expressions: [{ callee, calleeName, args, loc }]
    this.calls = [];

    // Taint information for local variables and parameters
    this.localTaints = new Map(); // varName -> TaintInfo

    this.extractSymbols();
  }

  extractSymbols() {
    if (!this.ast || !Array.isArray(this.ast.body)) return;

    for (const stmt of this.ast.body) {
      this.extractFromStatement(stmt);
    }
  }

  extractFromStatement(stmt) {
    if (!stmt) return;

    // Import declarations
    if (stmt.type === NodeTypes.IMPORT_DECLARATION) {
      const specifier = stmt.source || '';
      for (const spec of stmt.specifiers || []) {
        if (spec.type === 'ImportDefaultSpecifier') {
          this.imports.set(spec.local, {
            sourceSpecifier: specifier,
            importedName: 'default',
            loc: stmt.loc
          });
        } else if (spec.type === 'ImportNamespaceSpecifier') {
          this.imports.set(spec.local, {
            sourceSpecifier: specifier,
            importedName: '*',
            loc: stmt.loc
          });
        } else {
          this.imports.set(spec.local, {
            sourceSpecifier: specifier,
            importedName: spec.imported || spec.local,
            loc: stmt.loc
          });
        }
      }
      return;
    }

    // Export All / Wildcard: export * from './foo'
    if (stmt.type === NodeTypes.EXPORT_ALL_DECLARATION) {
      this.exports.set(stmt.exported || '*', {
        localName: null,
        isDefault: false,
        isReExport: true,
        reExportSource: stmt.source,
        isWildcard: !stmt.exported,
        loc: stmt.loc
      });
      return;
    }

    // Export Named: export { a as b } from './foo' OR export { a }
    if (stmt.type === NodeTypes.EXPORT_NAMED_DECLARATION) {
      for (const spec of stmt.specifiers || []) {
        const local = spec.local || spec.name;
        const exported = spec.exported || spec.name || local;
        this.exports.set(exported, {
          localName: local,
          isDefault: exported === 'default',
          isReExport: Boolean(stmt.source),
          reExportSource: stmt.source || null,
          isWildcard: false,
          loc: stmt.loc
        });
      }
      return;
    }

    // Exported function / variable / class declarations
    const isExported = Boolean(stmt.isExported || stmt.exported);
    const isDefault = Boolean(stmt.isDefault || stmt.default);

    if (stmt.type === NodeTypes.FUNCTION_DECLARATION && stmt.id) {
      const name = stmt.id.name;
      const params = (stmt.params || []).map((p) => (p.name || (p.id && p.id.name) || 'arg'));
      this.functions.set(name, {
        params,
        loc: stmt.loc,
        node: stmt,
        isExported
      });
      if (isExported) {
        this.exports.set(isDefault ? 'default' : name, {
          localName: name,
          isDefault,
          isReExport: false,
          reExportSource: null,
          loc: stmt.loc
        });
      }
    } else if (stmt.type === NodeTypes.VARIABLE_DECLARATION) {
      for (const decl of stmt.declarations || []) {
        if (decl.id && decl.id.name) {
          const varName = decl.id.name;
          if (decl.init && (decl.init.type === NodeTypes.ARROW_FUNCTION_EXPRESSION || decl.init.type === NodeTypes.FUNCTION_DECLARATION)) {
            const params = (decl.init.params || []).map((p) => (p.name || (p.id && p.id.name) || 'arg'));
            this.functions.set(varName, {
              params,
              loc: decl.loc || stmt.loc,
              node: decl.init,
              isExported
            });
          }
          if (isExported) {
            this.exports.set(isDefault ? 'default' : varName, {
              localName: varName,
              isDefault,
              isReExport: false,
              reExportSource: null,
              loc: stmt.loc
            });
          }
        }
      }
    }

    // Traverse statements for call expressions
    this.collectCalls(stmt);
  }

  collectCalls(node) {
    if (!node || typeof node !== 'object') return;

    if (node.type === NodeTypes.CALL_EXPRESSION) {
      let calleeName = null;
      if (node.callee) {
        if (node.callee.type === NodeTypes.IDENTIFIER) {
          calleeName = node.callee.name;
        } else if (node.callee.type === NodeTypes.MEMBER_EXPRESSION && node.callee.property) {
          calleeName = node.callee.property.name;
        }
      }
      this.calls.push({
        node,
        calleeName,
        args: node.arguments || [],
        loc: node.loc
      });
    }

    for (const key of Object.keys(node)) {
      if (key === 'loc') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (const item of child) this.collectCalls(item);
      } else if (child && typeof child === 'object') {
        this.collectCalls(child);
      }
    }
  }
}

/**
 * Whole-Program Inter-File Call Graph and Taint Flow Engine.
 */
export class InterFileTaintGraph {
  constructor(options = {}) {
    this.options = options;
    this.projectRoot = path.resolve(options.projectRoot || process.cwd());
    this.resolver = new WorkspaceResolver(this.projectRoot);
    this.modules = new Map(); // normalizedFilePath -> ModuleSymbolTable
    this.interFileTaintEdges = []; // [{ fromFile, fromSymbol, toFile, toSymbol, trace }]
    this.taintedExportSymbols = new Map(); // `${filePath}#${exportName}` -> TaintInfo
  }

  addFile(filePath, sourceCode) {
    const fullPath = path.resolve(filePath);
    const lexer = new JsTsLexer(sourceCode, fullPath);
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens, fullPath);
    const ast = parser.parse();

    const table = new ModuleSymbolTable(fullPath, ast, sourceCode);
    this.modules.set(fullPath, table);
    return table;
  }

  buildGraph() {
    // 1. Run local taint engine on each module to find intra-file taint sources
    for (const [filePath, table] of this.modules.entries()) {
      const localEngine = new JsTsTaintEngine(table.ast, filePath);
      const taintedVars = localEngine.run();
      table.localTaints = taintedVars;

      // Identify which exported symbols are directly tainted from local sources
      for (const [expName, expMeta] of table.exports.entries()) {
        const localName = expMeta.localName;
        if (localName && taintedVars.has(localName)) {
          const taintInfo = taintedVars.get(localName);
          const key = `${filePath}#${expName}`;
          this.taintedExportSymbols.set(
            key,
            new TaintInfo(
              taintInfo.source,
              taintInfo.sourceLine,
              [`${path.relative(this.projectRoot, filePath)}:${expMeta.loc?.line || 1} -> export ${expName}`]
            )
          );
        }
      }
    }

    // 2. Fixed-point inter-file taint propagation across module boundaries
    let changed = true;
    let iterations = 0;
    const maxIterations = 15;

    while (changed && iterations < maxIterations) {
      changed = false;
      iterations++;

      for (const [importingFile, table] of this.modules.entries()) {
        for (const [localName, impMeta] of table.imports.entries()) {
          const resolvedTarget = this.resolveImportTarget(importingFile, impMeta.sourceSpecifier, impMeta.importedName);
          if (!resolvedTarget) continue;

          const targetKey = `${resolvedTarget.targetFile}#${resolvedTarget.targetExport}`;
          if (this.taintedExportSymbols.has(targetKey)) {
            const upstreamTaint = this.taintedExportSymbols.get(targetKey);
            const currentTaint = table.localTaints.get(localName);

            if (!currentTaint) {
              const relImporting = path.relative(this.projectRoot, importingFile);
              const extendedChain = [
                ...upstreamTaint.variableChain,
                `${relImporting}:${impMeta.loc?.line || 1} -> import { ${impMeta.importedName} as ${localName} }`
              ];
              const newTaint = new TaintInfo(
                upstreamTaint.source,
                upstreamTaint.sourceLine,
                extendedChain,
                upstreamTaint.sanitizers
              );

              table.localTaints.set(localName, newTaint);
              changed = true;

              // If this imported symbol is re-exported, mark downstream export
              for (const [expName, expMeta] of table.exports.entries()) {
                if (expMeta.localName === localName) {
                  const downKey = `${importingFile}#${expName}`;
                  if (!this.taintedExportSymbols.has(downKey)) {
                    this.taintedExportSymbols.set(
                      downKey,
                      new TaintInfo(
                        newTaint.source,
                        newTaint.sourceLine,
                        [...extendedChain, `${relImporting}:${expMeta.loc?.line || 1} -> re-export ${expName}`]
                      )
                    );
                    changed = true;
                  }
                }
              }
            }
          }
        }

        // 3. Propagate taints across function calls between modules
        for (const call of table.calls) {
          if (!call.calleeName) continue;
          const impMeta = table.imports.get(call.calleeName);
          if (!impMeta) continue;

          const target = this.resolveImportTarget(importingFile, impMeta.sourceSpecifier, impMeta.importedName);
          if (!target) continue;

          const targetTable = this.modules.get(target.targetFile);
          if (!targetTable) continue;

          const targetFunc = targetTable.functions.get(target.targetExport);
          if (!targetFunc || !Array.isArray(targetFunc.params)) continue;

          // If an argument in the call is tainted locally, propagate to target function parameter
          for (let argIdx = 0; argIdx < call.args.length; argIdx++) {
            const arg = call.args[argIdx];
            if (arg && arg.type === NodeTypes.IDENTIFIER) {
              const argTaint = table.localTaints.get(arg.name);
              if (argTaint) {
                const paramName = targetFunc.params[argIdx];
                if (paramName && !targetTable.localTaints.has(paramName)) {
                  const relCaller = path.relative(this.projectRoot, importingFile);
                  const relCallee = path.relative(this.projectRoot, target.targetFile);
                  const newChain = [
                    ...argTaint.variableChain,
                    `${relCaller}:${call.loc?.line || 1} -> call ${call.calleeName}(${arg.name})`,
                    `${relCallee}:${targetFunc.loc?.line || 1} -> param ${paramName}`
                  ];
                  targetTable.localTaints.set(
                    paramName,
                    new TaintInfo(argTaint.source, argTaint.sourceLine, newChain, argTaint.sanitizers)
                  );
                  changed = true;
                }
              }
            }
          }
        }
      }
    }
  }

  resolveImportTarget(fromFile, sourceSpecifier, importedName, visited = new Set()) {
    const knownFiles = new Set(this.modules.keys());
    const resolvedPath = this.resolver.resolveSpecifier(fromFile, sourceSpecifier, knownFiles);
    if (!resolvedPath || !this.modules.has(resolvedPath)) return null;

    const targetTable = this.modules.get(resolvedPath);
    if (!targetTable) return null;

    const cycleKey = `${resolvedPath}#${importedName}`;
    if (visited.has(cycleKey)) return null;
    visited.add(cycleKey);

    // Direct export
    if (targetTable.exports.has(importedName)) {
      const expMeta = targetTable.exports.get(importedName);
      if (expMeta.isReExport && expMeta.reExportSource) {
        // Barrel re-export: export { x } from './sub'
        return this.resolveImportTarget(resolvedPath, expMeta.reExportSource, expMeta.localName || importedName, visited);
      }
      return { targetFile: resolvedPath, targetExport: expMeta.localName || importedName };
    }

    // Check wildcard re-exports: export * from './sub'
    for (const [expName, expMeta] of targetTable.exports.entries()) {
      if (expMeta.isWildcard && expMeta.reExportSource) {
        const sub = this.resolveImportTarget(resolvedPath, expMeta.reExportSource, importedName, visited);
        if (sub) return sub;
      }
    }

    return null;
  }

  /**
   * Scans all loaded modules with a JsTsScanner instance, injecting cross-file taint flows.
   * @param {import('../index.mjs').JsTsScanner} scanner
   * @returns {Array<object>}
   */
  scanWholeProject(scanner) {
    this.buildGraph();
    const allFindings = [];

    for (const [filePath, table] of this.modules.entries()) {
      // Re-run scanner rules on the file with enriched cross-file taints
      const localFindings = scanner.scanCode(table.sourceCode, filePath);

      for (const finding of localFindings) {
        // Check if any finding has a symbol that has cross-file taint lineage
        const enrichedTrace = [];
        for (const [varName, taint] of table.localTaints.entries()) {
          if (taint.variableChain.length > 1) {
            if (finding.message.includes(varName) || finding.snippet.includes(varName)) {
              enrichedTrace.push(...taint.variableChain);
            }
          }
        }

        if (enrichedTrace.length > 0) {
          finding.taintTrace = Array.from(new Set([...(finding.taintTrace || []), ...enrichedTrace]));
        }

        allFindings.push(finding);
      }
    }

    return allFindings;
  }
}
