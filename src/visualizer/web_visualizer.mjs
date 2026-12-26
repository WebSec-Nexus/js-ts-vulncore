// Role: Embedded Zero-Dependency Web Visualizer & Taint Flow Explorer Server
// Flow: HTTP Server Dispatcher -> Dashboard SPA & REST API -> Taint Graph & Safe Patch Integration -> Zero-Zombie Teardown
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; zero CDN/font leaks

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { getDashboardHtml } from './dashboard_html.mjs';
import { WebSocketTelemetryServer } from '../cluster/websocket_telemetry.mjs';
import { DiffGenerator } from '../remediation/diff_generator.mjs';
import { SafePatchSynthesizer } from '../remediation/patch_verifier.mjs';
import { JsonReporter } from '../reporter/json_reporter.mjs';
import { InterFileTaintGraph } from '../core/interfile_taint.mjs';
import { JsTsScanner } from '../index.mjs';

/**
 * Embedded interactive web visualizer server.
 */
export class WebVisualizerServer {
  constructor(options = {}) {
    this.options = options;
    this.targetDir = options.targetDir ? path.resolve(options.targetDir) : process.cwd();
    this.scanner = options.scanner || new JsTsScanner(options);
    this.findings = options.findings ? [...options.findings] : [];
    this.diffGenerator = new DiffGenerator();
    this.patchSynthesizer = new SafePatchSynthesizer();
    this.jsonReporter = new JsonReporter();

    this.server = null;
    this.telemetry = null;
    this.port = options.port || 0;
    this.host = options.host || '127.0.0.1';
    this.activeSockets = new Set();
    this.isClosed = false;
  }

  /**
   * Sets or updates findings for display in the visualizer.
   * @param {Array} findings
   */
  setFindings(findings) {
    this.findings = Array.isArray(findings) ? [...findings] : [];
    if (this.telemetry) {
      this.telemetry.broadcast('findings:updated', { count: this.findings.length });
    }
  }

  /**
   * Scans target directory if findings were not pre-provided.
   */
  ensureScanned() {
    if (this.findings.length === 0 && fs.existsSync(this.targetDir)) {
      try {
        const res = this.scanner.scanDirectory(this.targetDir);
        this.findings = res.sastFindings || [];
      } catch (err) {
        console.warn(`[Visualizer] Scan directory warning: ${err.message}`);
      }
    }
  }

  /**
   * Starts the embedded HTTP server and initializes telemetry.
   * @param {object} [listenOptions]
   * @returns {Promise<{ port: number, host: string, url: string, close: Function }>}
   */
  async start(listenOptions = {}) {
    this.ensureScanned();
    const port = listenOptions.port !== undefined ? listenOptions.port : this.port;
    const host = listenOptions.host || this.host;

    return new Promise((resolve, reject) => {
      this.server = http.createServer((req, res) => {
        this._handleRequest(req, res);
      });

      this.server.on('connection', (socket) => {
        this.activeSockets.add(socket);
        socket.on('close', () => this.activeSockets.delete(socket));
      });

      // Attach WebSocket & SSE telemetry server
      this.telemetry = new WebSocketTelemetryServer({
        server: this.server,
        path: '/ws',
        ssePath: '/events'
      });

      this.server.listen(port, host, () => {
        const addr = this.server.address();
        this.port = typeof addr === 'object' && addr ? addr.port : port;
        this.host = host;
        const url = `http://${this.host}:${this.port}`;

        resolve({
          server: this.server,
          port: this.port,
          host: this.host,
          url,
          close: () => this.stop()
        });
      });

      this.server.on('error', reject);
    });
  }

  /**
   * Central request router for dashboard HTML and REST API endpoints.
   * @private
   */
  _handleRequest(req, res) {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    // CORS headers for local tooling flexibility
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      if (pathname === '/' || pathname === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(getDashboardHtml({
          targetDir: this.targetDir,
          findings: this.findings
        }));
        return;
      }

      if (pathname === '/api/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          status: 'ready',
          targetDir: this.targetDir,
          totalFindings: this.findings.length,
          port: this.port
        }));
        return;
      }

      if (pathname === '/api/findings') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(this.findings));
        return;
      }

      if (pathname === '/api/graph') {
        // Build in-memory topology nodes and edges
        const graph = this._buildGraphTopology();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(graph));
        return;
      }

      if (pathname === '/api/patch') {
        const ruleId = url.searchParams.get('ruleId');
        const file = url.searchParams.get('file');

        const patchInfo = this._synthesizePatch(ruleId, file);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(patchInfo));
        return;
      }

      if (pathname === '/api/patch/download') {
        const ruleId = url.searchParams.get('ruleId');
        const file = url.searchParams.get('file');

        const patchInfo = this._synthesizePatch(ruleId, file);
        res.writeHead(200, {
          'Content-Type': 'text/x-diff; charset=utf-8',
          'Content-Disposition': 'attachment; filename="js-ts-vulncore-fix.patch"'
        });
        res.end(patchInfo.diff || '# No patch diff generated');
        return;
      }

      if (pathname === '/api/export/sarif') {
        const sarifString = JsonReporter.generateSarif({
          sastFindings: this.findings,
          scaFindings: []
        });
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="js-ts-vulncore.sarif"'
        });
        res.end(sarifString);
        return;
      }

      if (pathname === '/api/export/patch') {
        const combinedDiff = this._synthesizeCombinedPatch();
        res.writeHead(200, {
          'Content-Type': 'text/x-diff; charset=utf-8',
          'Content-Disposition': 'attachment; filename="js-ts-vulncore-all-fixes.patch"'
        });
        res.end(combinedDiff);
        return;
      }

      // 404 Fallback
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
      }
      res.end(JSON.stringify({ error: err.message }));
    }
  }

  _buildGraphTopology() {
    const nodes = [];
    const edges = [];
    const nodeMap = new Map();

    for (const f of this.findings) {
      const fileNodeId = `file:${f.filename}`;
      if (!nodeMap.has(fileNodeId)) {
        nodeMap.set(fileNodeId, { id: fileNodeId, label: path.basename(f.filename), type: 'file' });
        nodes.push(nodeMap.get(fileNodeId));
      }

      const sinkNodeId = `sink:${f.ruleId}:${f.filename}:${f.lineNumber}`;
      if (!nodeMap.has(sinkNodeId)) {
        nodeMap.set(sinkNodeId, {
          id: sinkNodeId,
          label: `${f.ruleId} (${f.severity})`,
          type: 'sink',
          severity: f.severity
        });
        nodes.push(nodeMap.get(sinkNodeId));
      }

      edges.push({
        from: fileNodeId,
        to: sinkNodeId,
        type: 'taint_flow',
        severity: f.severity
      });
    }

    return { nodes, edges };
  }

  _synthesizePatch(ruleId, file) {
    if (!file || !fs.existsSync(file)) {
      return {
        diff: '# File not found or not specified',
        receipt: null,
        verified: false
      };
    }

    try {
      const resolvedFile = path.resolve(file);
      const sourceCode = fs.readFileSync(resolvedFile, 'utf8');
      const targetFindings = this.findings.filter(f =>
        path.resolve(f.filename) === resolvedFile && (!ruleId || f.ruleId === ruleId)
      );

      const rawFinding = targetFindings[0] || { ruleId: ruleId || 'JS-SEC-001', filename: resolvedFile, line: 1 };
      const targetFinding = {
        ...rawFinding,
        line: rawFinding.line || rawFinding.lineNumber || 1
      };
      const diffStr = this.diffGenerator.generateUnifiedDiff(resolvedFile, sourceCode, [targetFinding]);

      if (!diffStr) {
        return { diff: '# No automatic remediation patch rule for this finding', receipt: null, verified: false };
      }

      const receipt = this.patchSynthesizer.verifyPatch({
        filePath: resolvedFile,
        originalSource: sourceCode,
        patchDiff: diffStr,
        scanner: this.scanner
      });
      return {
        diff: diffStr,
        receipt,
        verified: receipt.status === 'VERIFIED_SAFE'
      };
    } catch (err) {
      return {
        diff: `# Patch synthesis error: ${err.message}`,
        receipt: null,
        verified: false
      };
    }
  }

  _synthesizeCombinedPatch() {
    const patches = [];
    const processedFiles = new Set();

    for (const f of this.findings) {
      const resolved = path.resolve(f.filename);
      if (processedFiles.has(resolved)) continue;
      processedFiles.add(resolved);

      const patch = this._synthesizePatch(null, resolved);
      if (patch && patch.diff && !patch.diff.startsWith('#')) {
        patches.push(patch.diff);
      }
    }

    return patches.length > 0 ? patches.join('\n\n') : '# No verified safe patches available';
  }

  /**
   * Cleanly closes the visualizer server, active client sockets, and telemetry bus.
   */
  async stop() {
    this.isClosed = true;

    for (const socket of this.activeSockets) {
      try {
        socket.destroy();
      } catch {}
    }
    this.activeSockets.clear();

    if (this.telemetry) {
      await this.telemetry.close();
      this.telemetry = null;
    }

    if (this.server) {
      return new Promise((resolve) => {
        this.server.close(() => {
          this.server = null;
          resolve();
        });
      });
    }
  }
}
