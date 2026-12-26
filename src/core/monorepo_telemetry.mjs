// Role: Monorepo Cross-Package Dependency Graph Telemetry & Visualization Engine
// Flow: Monorepo Resolution -> Dependency & Taint Graph Mapping -> Mermaid / SVG Topologies -> Turborepo/Nx Differential Scanning
// Invariant: Zero external runtime dependencies; pure ESM; 100% XML well-formed SVG output

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { WorkspaceResolver } from './interfile_taint.mjs';

function escapeXml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sanitizeId(str) {
  return String(str || '').replace(/[^a-zA-Z0-9_]/g, '_');
}

/**
 * Exports monorepo package and module dependency graphs to Mermaid and SVG format.
 */
export class DependencyGraphExporter {
  /**
   * Generates a Mermaid graph TD representation of packages, module imports, and cross-file taint flows.
   * @param {import('./interfile_taint.mjs').InterFileTaintGraph} interFileGraph
   * @param {object} [options]
   * @param {boolean} [options.includeTaintFlows=true]
   * @param {string} [options.direction='TD']
   * @returns {string}
   */
  static toMermaid(interFileGraph, options = {}) {
    const direction = options.direction || 'TD';
    const includeTaintFlows = options.includeTaintFlows !== false;
    const projectRoot = interFileGraph.projectRoot || process.cwd();

    const lines = [`graph ${direction}`];
    const resolver = interFileGraph.resolver;
    const packageMap = resolver?.packageMap || new Map();

    // 1. Group files by package (or top-level directory)
    const packageBuckets = new Map(); // pkgName -> [filePath]
    const rootBucket = [];

    for (const filePath of interFileGraph.modules.keys()) {
      let matchedPkg = null;
      for (const [pkgName, pkgMeta] of packageMap.entries()) {
        const rel = path.relative(pkgMeta.dir, filePath);
        if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
          matchedPkg = pkgName;
          break;
        }
      }
      if (matchedPkg) {
        if (!packageBuckets.has(matchedPkg)) packageBuckets.set(matchedPkg, []);
        packageBuckets.get(matchedPkg).push(filePath);
      } else {
        rootBucket.push(filePath);
      }
    }

    // 2. Output Subgraphs
    for (const [pkgName, files] of packageBuckets.entries()) {
      const subId = sanitizeId(`pkg_${pkgName}`);
      lines.push(`  subgraph ${subId} ["📦 ${pkgName}"]`);
      for (const f of files) {
        const nodeId = sanitizeId(path.relative(projectRoot, f));
        const label = path.basename(f);
        lines.push(`    ${nodeId}["${label}"]`);
      }
      lines.push('  end');
    }

    if (rootBucket.length > 0) {
      lines.push('  subgraph root_pkg ["📁 Root Workspace"]');
      for (const f of rootBucket) {
        const nodeId = sanitizeId(path.relative(projectRoot, f));
        const label = path.relative(projectRoot, f).replace(/\\/g, '/');
        lines.push(`    ${nodeId}["${label}"]`);
      }
      lines.push('  end');
    }

    // 3. Output Import Edges
    const existingEdges = new Set();
    for (const [importingFile, table] of interFileGraph.modules.entries()) {
      const sourceId = sanitizeId(path.relative(projectRoot, importingFile));
      for (const imp of table.imports.values()) {
        const target = interFileGraph.resolveImportTarget(importingFile, imp.sourceSpecifier, imp.importedName);
        if (target && target.targetFile) {
          const targetId = sanitizeId(path.relative(projectRoot, target.targetFile));
          const edgeKey = `${sourceId}->${targetId}`;
          if (!existingEdges.has(edgeKey)) {
            existingEdges.add(edgeKey);
            lines.push(`  ${sourceId} --> ${targetId}`);
          }
        }
      }
    }

    // 4. Output Cross-File Taint Edges
    if (includeTaintFlows) {
      const taintEdges = new Set();
      const taintedNodeIds = new Set();

      // (A) Check direct tainted export symbols
      for (const [exportKey, taintInfo] of interFileGraph.taintedExportSymbols.entries()) {
        const [sourceFile, expName] = exportKey.split('#');
        const sourceId = sanitizeId(path.relative(projectRoot, sourceFile));
        taintedNodeIds.add(sourceId);

        for (const [importingFile, table] of interFileGraph.modules.entries()) {
          for (const [localName, imp] of table.imports.entries()) {
            const target = interFileGraph.resolveImportTarget(importingFile, imp.sourceSpecifier, imp.importedName);
            if (target && target.targetFile === sourceFile && target.targetExport === expName) {
              const targetId = sanitizeId(path.relative(projectRoot, importingFile));
              taintedNodeIds.add(targetId);
              const tKey = `${sourceId}..>${targetId}:${expName}`;
              if (!taintEdges.has(tKey)) {
                taintEdges.add(tKey);
                const taintLabel = `taint: ${taintInfo.source || 'untrusted'}`;
                lines.push(`  ${sourceId} -.->|"${taintLabel}"| ${targetId}`);
              }
            }
          }
        }
      }

      // (B) Check call-based inter-module taint propagation
      for (const [importingFile, table] of interFileGraph.modules.entries()) {
        for (const [varName, taint] of table.localTaints.entries()) {
          if (taint.variableChain && taint.variableChain.length > 1) {
            const targetId = sanitizeId(path.relative(projectRoot, importingFile));
            taintedNodeIds.add(targetId);

            // Find which module was the source in the chain
            for (const step of taint.variableChain) {
              for (const [otherFile] of interFileGraph.modules.entries()) {
                if (otherFile !== importingFile) {
                  const relOther = path.relative(projectRoot, otherFile).replace(/\\/g, '/');
                  if (step.includes(relOther) || step.includes(path.basename(otherFile))) {
                    const sourceId = sanitizeId(path.relative(projectRoot, otherFile));
                    taintedNodeIds.add(sourceId);
                    const tKey = `${sourceId}..>${targetId}:${varName}`;
                    if (!taintEdges.has(tKey)) {
                      taintEdges.add(tKey);
                      const taintLabel = `taint: ${taint.source || 'untrusted'} (${varName})`;
                      lines.push(`  ${sourceId} -.->|"${taintLabel}"| ${targetId}`);
                    }
                  }
                }
              }
            }
          }
        }
      }

      if (taintedNodeIds.size > 0) {
        lines.push('');
        lines.push('  %% Cross-Module Taint Propagation Flows');
        lines.push('  classDef taintedNode fill:#ffe4e6,stroke:#e11d48,stroke-width:2px;');
        for (const nodeId of taintedNodeIds) {
          lines.push(`  class ${nodeId} taintedNode;`);
        }
      }
    }

    return lines.join('\n');
  }

  /**
   * Generates a beautiful, standalone SVG 1.1 visualization of the monorepo topology.
   * Pure vector XML with zero external dependencies and 100% XML well-formedness.
   * @param {import('./interfile_taint.mjs').InterFileTaintGraph} interFileGraph
   * @param {object} [options]
   * @param {number} [options.width=1200]
   * @param {number} [options.height=800]
   * @param {string} [options.title='Monorepo Dependency & Taint Topology']
   * @returns {string}
   */
  static toSvg(interFileGraph, options = {}) {
    const width = Math.max(400, Math.min(10000, Math.floor(Number(options.width) || 1200)));
    const height = Math.max(300, Math.min(10000, Math.floor(Number(options.height) || 800)));
    const title = options.title || 'js-ts-vulncore Monorepo Dependency & Taint Topology';
    const projectRoot = interFileGraph.projectRoot || process.cwd();

    const modules = Array.from(interFileGraph.modules.keys());
    const totalModules = modules.length;

    // Layout calculation: organize nodes into an orderly grid
    const cols = Math.max(1, Math.min(4, Math.ceil(Math.sqrt(totalModules || 1))));
    const nodeWidth = 220;
    const nodeHeight = 70;
    const marginX = 80;
    const marginY = 120;
    const spacingX = Math.max(30, Math.floor((width - 2 * marginX - cols * nodeWidth) / Math.max(1, cols - 1)));
    const spacingY = 90;

    const nodeCoords = new Map(); // filePath -> { x, y, cx, cy }

    modules.forEach((modPath, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const x = marginX + col * (nodeWidth + spacingX);
      const y = marginY + row * (nodeHeight + spacingY);
      nodeCoords.set(modPath, {
        x,
        y,
        cx: x + nodeWidth / 2,
        cy: y + nodeHeight / 2
      });
    });

    const svgParts = [];
    svgParts.push(`<?xml version="1.0" encoding="UTF-8"?>`);
    svgParts.push(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" font-family="system-ui, -apple-system, sans-serif">`
    );

    // Definitions for gradients & markers
    svgParts.push(`  <defs>`);
    svgParts.push(`    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">`);
    svgParts.push(`      <stop offset="0%" stop-color="#0f172a" />`);
    svgParts.push(`      <stop offset="100%" stop-color="#1e293b" />`);
    svgParts.push(`    </linearGradient>`);
    svgParts.push(`    <linearGradient id="nodeGrad" x1="0%" y1="0%" x2="100%" y2="100%">`);
    svgParts.push(`      <stop offset="0%" stop-color="#1e293b" />`);
    svgParts.push(`      <stop offset="100%" stop-color="#334155" />`);
    svgParts.push(`    </linearGradient>`);
    svgParts.push(`    <linearGradient id="taintNodeGrad" x1="0%" y1="0%" x2="100%" y2="100%">`);
    svgParts.push(`      <stop offset="0%" stop-color="#881337" />`);
    svgParts.push(`      <stop offset="100%" stop-color="#be123c" />`);
    svgParts.push(`    </linearGradient>`);
    svgParts.push(`    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">`);
    svgParts.push(`      <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />`);
    svgParts.push(`    </marker>`);
    svgParts.push(`    <marker id="arrowTaint" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">`);
    svgParts.push(`      <path d="M 0 0 L 10 5 L 0 10 z" fill="#f43f5e" />`);
    svgParts.push(`    </marker>`);
    svgParts.push(`  </defs>`);

    // Background Canvas
    svgParts.push(`  <rect width="100%" height="100%" fill="url(#bgGrad)" />`);

    // Title & Legend Header
    svgParts.push(`  <text x="30" y="45" font-size="20" font-weight="700" fill="#f8fafc">${escapeXml(title)}</text>`);
    svgParts.push(`  <text x="30" y="70" font-size="12" fill="#94a3b8">Modules: ${totalModules} | Monorepo Topology &amp; Cross-Package Taint Telemetry</text>`);

    // Legend
    svgParts.push(`  <g transform="translate(${width - 340}, 30)">`);
    svgParts.push(`    <rect width="14" height="14" rx="3" fill="url(#nodeGrad)" stroke="#475569" stroke-width="1.5" />`);
    svgParts.push(`    <text x="22" y="11" font-size="11" fill="#cbd5e1">Module / Package</text>`);
    svgParts.push(`    <rect x="150" width="14" height="14" rx="3" fill="url(#taintNodeGrad)" stroke="#f43f5e" stroke-width="1.5" />`);
    svgParts.push(`    <text x="172" y="11" font-size="11" fill="#fca5a5">Tainted Propagation</text>`);
    svgParts.push(`  </g>`);

    // Draw Normal Dependency Edges
    for (const [importingFile, table] of interFileGraph.modules.entries()) {
      const srcCoord = nodeCoords.get(importingFile);
      if (!srcCoord) continue;

      for (const imp of table.imports.values()) {
        const target = interFileGraph.resolveImportTarget(importingFile, imp.sourceSpecifier, imp.importedName);
        if (target && target.targetFile) {
          const tgtCoord = nodeCoords.get(target.targetFile);
          if (tgtCoord && target.targetFile !== importingFile) {
            svgParts.push(
              `  <path d="M ${srcCoord.cx} ${srcCoord.cy} Q ${(srcCoord.cx + tgtCoord.cx) / 2} ${(srcCoord.cy + tgtCoord.cy) / 2 - 20} ${tgtCoord.cx} ${tgtCoord.cy}" stroke="#475569" stroke-width="1.5" fill="none" marker-end="url(#arrow)" />`
            );
          }
        }
      }
    }

    // Draw Taint Propagation Edges
    for (const [exportKey] of interFileGraph.taintedExportSymbols.entries()) {
      const [sourceFile, expName] = exportKey.split('#');
      const srcCoord = nodeCoords.get(sourceFile);
      if (!srcCoord) continue;

      for (const [importingFile, table] of interFileGraph.modules.entries()) {
        for (const imp of table.imports.values()) {
          const target = interFileGraph.resolveImportTarget(importingFile, imp.sourceSpecifier, imp.importedName);
          if (target && target.targetFile === sourceFile && target.targetExport === expName) {
            const tgtCoord = nodeCoords.get(importingFile);
            if (tgtCoord && importingFile !== sourceFile) {
              svgParts.push(
                `  <path d="M ${srcCoord.cx} ${srcCoord.cy} L ${tgtCoord.cx} ${tgtCoord.cy}" stroke="#f43f5e" stroke-width="2.5" stroke-dasharray="6,4" fill="none" marker-end="url(#arrowTaint)" />`
              );
            }
          }
        }
      }
    }

    // Draw Nodes
    for (const [modPath, coord] of nodeCoords.entries()) {
      const isTainted =
        Array.from(interFileGraph.taintedExportSymbols.keys()).some((k) => k.startsWith(modPath + '#')) ||
        Boolean(interFileGraph.modules.get(modPath)?.localTaints?.size);
      const fillUrl = isTainted ? 'url(#taintNodeGrad)' : 'url(#nodeGrad)';
      const strokeColor = isTainted ? '#f43f5e' : '#475569';
      const relPath = path.relative(projectRoot, modPath).replace(/\\/g, '/');
      const baseName = path.basename(modPath);

      svgParts.push(`  <g transform="translate(${coord.x}, ${coord.y})">`);
      svgParts.push(
        `    <rect width="${nodeWidth}" height="${nodeHeight}" rx="8" fill="${fillUrl}" stroke="${strokeColor}" stroke-width="${isTainted ? 2 : 1}" />`
      );
      svgParts.push(
        `    <text x="12" y="28" font-size="13" font-weight="600" fill="#f8fafc">${escapeXml(baseName)}</text>`
      );
      svgParts.push(
        `    <text x="12" y="48" font-size="10" fill="#94a3b8">${escapeXml(relPath.length > 28 ? '...' + relPath.slice(-25) : relPath)}</text>`
      );
      if (isTainted) {
        svgParts.push(`    <circle cx="${nodeWidth - 16}" cy="16" r="6" fill="#f43f5e" />`);
      }
      svgParts.push(`  </g>`);
    }

    svgParts.push(`</svg>`);
    return svgParts.join('\n');
  }
}

/**
 * Turborepo & Nx Workspace Differential Scanner
 * Computes SHA-256 package content digests to skip scanning unchanged packages.
 */
export class MonorepoDifferentialScanner {
  constructor(options = {}) {
    this.projectRoot = path.resolve(options.projectRoot || process.cwd());
    this.resolver = options.resolver || new WorkspaceResolver(this.projectRoot);
  }

  /**
   * Computes SHA-256 digests for all files in each workspace package.
   * @returns {Map<string, { hash: string, fileCount: number, dir: string, files: string[] }>}
   */
  computePackageHashes() {
    const result = new Map();
    const validExts = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts', '.json']);
    const ignoreDirs = new Set(['node_modules', '.git', 'dist', 'build', '.turbo', '.nx']);

    for (const [pkgName, pkgMeta] of this.resolver.packageMap.entries()) {
      const hasher = crypto.createHash('sha256');
      const pkgFiles = [];

      const walk = (curDir) => {
        if (!fs.existsSync(curDir)) return;
        const entries = fs.readdirSync(curDir, { withFileTypes: true });
        // Sort entries deterministically
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const entry of entries) {
          const full = path.join(curDir, entry.name);
          if (entry.isDirectory()) {
            if (!ignoreDirs.has(entry.name)) walk(full);
          } else if (entry.isFile()) {
            const ext = path.extname(entry.name).toLowerCase();
            if (validExts.has(ext)) {
              pkgFiles.push(full);
              const rel = path.relative(pkgMeta.dir, full).replace(/\\/g, '/');
              hasher.update(rel);
              try {
                const buf = fs.readFileSync(full);
                hasher.update(buf);
              } catch {}
            }
          }
        }
      };

      walk(pkgMeta.dir);
      const digest = hasher.digest('hex');
      result.set(pkgName, {
        hash: digest,
        fileCount: pkgFiles.length,
        dir: pkgMeta.dir,
        files: pkgFiles
      });
    }

    return result;
  }

  /**
   * Parses Turborepo `turbo.json` configuration if present.
   * @returns {object|null}
   */
  parseTurboConfig() {
    const turboPath = path.join(this.projectRoot, 'turbo.json');
    if (!fs.existsSync(turboPath)) return null;
    try {
      return JSON.parse(fs.readFileSync(turboPath, 'utf8'));
    } catch {
      return null;
    }
  }

  /**
   * Parses Nx `nx.json` configuration if present.
   * @returns {object|null}
   */
  parseNxConfig() {
    const nxPath = path.join(this.projectRoot, 'nx.json');
    if (!fs.existsSync(nxPath)) return null;
    try {
      return JSON.parse(fs.readFileSync(nxPath, 'utf8'));
    } catch {
      return null;
    }
  }

  /**
   * Evaluates changed packages and their transitive dependents against a previous snapshot.
   * @param {Map<string, string>|Record<string, string>} previousHashes
   * @returns {{ changed: string[], cached: string[], impacted: string[], currentHashes: Map<string, object> }}
   */
  getDifferentialPackages(previousHashes = {}) {
    const prevMap = previousHashes instanceof Map
      ? previousHashes
      : new Map(Object.entries(previousHashes || {}));

    const currentHashes = this.computePackageHashes();
    const changed = [];
    const cached = [];

    for (const [pkgName, meta] of currentHashes.entries()) {
      const prevHash = prevMap.get(pkgName);
      if (!prevHash || prevHash !== meta.hash) {
        changed.push(pkgName);
      } else {
        cached.push(pkgName);
      }
    }

    // Build package-level dependency graph to find downstream impacted packages
    const downstreamMap = new Map(); // pkgName -> Set of packages that depend on it
    for (const [pkgName] of this.resolver.packageMap.entries()) {
      downstreamMap.set(pkgName, new Set());
    }

    for (const [consumerName, consumerMeta] of this.resolver.packageMap.entries()) {
      const pkgJsonPath = path.join(consumerMeta.dir, 'package.json');
      if (fs.existsSync(pkgJsonPath)) {
        try {
          const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
          const allDeps = {
            ...(pkgJson.dependencies || {}),
            ...(pkgJson.devDependencies || {}),
            ...(pkgJson.peerDependencies || {})
          };
          for (const dep of Object.keys(allDeps)) {
            if (downstreamMap.has(dep)) {
              downstreamMap.get(dep).add(consumerName);
            }
          }
        } catch {}
      }
    }

    // Transitive closure for impacted packages
    const impactedSet = new Set(changed);
    const queue = [...changed];
    while (queue.length > 0) {
      const cur = queue.shift();
      const dependents = downstreamMap.get(cur);
      if (dependents) {
        for (const dep of dependents) {
          if (!impactedSet.has(dep)) {
            impactedSet.add(dep);
            queue.push(dep);
          }
        }
      }
    }

    return {
      changed,
      cached,
      impacted: Array.from(impactedSet),
      currentHashes
    };
  }
}
