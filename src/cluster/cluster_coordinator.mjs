// Role: Distributed Multi-Node Cluster Scan Coordinator with Dynamic Fault-Tolerance
// Flow: Shard Partitioning -> Multi-Node Work Scheduling -> Heartbeat Monitoring & Failover -> Live Telemetry Streaming -> Result Aggregation
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; Zero-Zombie worker lifecycle guarantee

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { WorkerPoolScanner } from '../core/worker_pool.mjs';
import { WebSocketTelemetryServer } from './websocket_telemetry.mjs';
import { RuleManager } from '../rules/rule_manager.mjs';
import { Finding } from '../rules/base_rule.mjs';

/**
 * @typedef {Object} FileShard
 * @property {string} shardId - Unique identifier (e.g., shard-001)
 * @property {string[]} files - List of file paths in this shard
 * @property {number} totalBytes - Approximate combined byte size
 * @property {'PENDING'|'DISPATCHED'|'COMPLETED'|'FAILED'} status
 * @property {string|null} assignedNodeId - ID of worker node currently executing this shard
 * @property {number} retryCount - Number of times this shard has been reassigned
 * @property {Array} findings - Findings discovered in this shard
 * @property {number} durationMs - Execution time in milliseconds
 */

/**
 * Represents a registered compute node in the cluster.
 */
export class ClusterWorkerNode {
  constructor(options = {}) {
    this.nodeId = options.nodeId || `node-${crypto.randomBytes(4).toString('hex')}`;
    this.name = options.name || this.nodeId;
    this.address = options.address || 'local';
    this.status = 'IDLE'; // 'IDLE' | 'BUSY' | 'UNRESPONSIVE' | 'DEAD'
    this.assignedShardId = null;
    this.lastHeartbeat = Date.now();
    this.filesScanned = 0;
    this.findingsCount = 0;
    this.concurrency = options.concurrency || 2;
    this.handler = options.handler || null; // Optional custom executor
    this.pool = null;
    this.metadata = options.metadata || {};
  }

  recordHeartbeat(metrics = {}) {
    this.lastHeartbeat = Date.now();
    if (this.status === 'UNRESPONSIVE') {
      this.status = this.assignedShardId ? 'BUSY' : 'IDLE';
    }
    if (metrics.filesScanned) this.filesScanned += metrics.filesScanned;
    if (metrics.findingsCount) this.findingsCount += metrics.findingsCount;
    if (metrics.cpuUsage) this.metadata.cpuUsage = metrics.cpuUsage;
    if (metrics.memoryUsage) this.metadata.memoryUsage = metrics.memoryUsage;
  }

  markBusy(shardId) {
    this.status = 'BUSY';
    this.assignedShardId = shardId;
  }

  markIdle() {
    this.status = 'IDLE';
    this.assignedShardId = null;
  }

  markUnresponsive() {
    this.status = 'UNRESPONSIVE';
  }

  markDead() {
    this.status = 'DEAD';
    this.assignedShardId = null;
  }

  async terminate() {
    this.markDead();
    if (this.pool && typeof this.pool.terminate === 'function') {
      await this.pool.terminate();
      this.pool = null;
    }
  }
}

/**
 * Distributed cluster orchestrator coordinating sharded SAST scans across compute nodes.
 */
export class ClusterScanCoordinator extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = options;
    this.nodes = new Map(); // nodeId -> ClusterWorkerNode
    this.shards = new Map(); // shardId -> FileShard
    this.pendingShards = []; // Shards awaiting dispatch
    this.completedShards = []; // Shards finished
    this.findings = [];

    this.defaultShardSize = Math.max(1, options.shardSize || 20); // Files per shard
    this.heartbeatIntervalMs = options.heartbeatIntervalMs || 1000;
    this.heartbeatTimeoutMs = options.heartbeatTimeoutMs || 3000;
    this.failoverThresholdMs = options.failoverThresholdMs || 4500;
    this.maxShardRetries = options.maxShardRetries || 3;

    this.telemetry = options.telemetry || null;
    this.ownsTelemetry = false;
    this.heartbeatTimer = null;
    this.isScanning = false;
    this.isTerminated = false;
  }

  /**
   * Initializes real-time WebSocket / SSE telemetry bus if enabled.
   * @param {object} [wsOptions]
   * @returns {Promise<WebSocketTelemetryServer>}
   */
  async initTelemetry(wsOptions = {}) {
    if (!this.telemetry) {
      this.telemetry = new WebSocketTelemetryServer(wsOptions);
      this.ownsTelemetry = true;
      await this.telemetry.listen();
    }
    return this.telemetry;
  }

  /**
   * Registers a worker node into the cluster.
   * @param {ClusterWorkerNode|object} nodeOptions
   * @returns {ClusterWorkerNode}
   */
  registerNode(nodeOptions) {
    const node = nodeOptions instanceof ClusterWorkerNode
      ? nodeOptions
      : new ClusterWorkerNode(nodeOptions);

    this.nodes.set(node.nodeId, node);
    this._broadcast('node:registered', {
      nodeId: node.nodeId,
      name: node.name,
      address: node.address,
      concurrency: node.concurrency
    });
    this.emit('node:registered', node);
    return node;
  }

  /**
   * Unregisters a worker node from the cluster.
   * @param {string} nodeId
   */
  async unregisterNode(nodeId) {
    const node = this.nodes.get(nodeId);
    if (!node) return;

    await node.terminate();
    this.nodes.delete(nodeId);
    this._broadcast('node:unregistered', { nodeId });
    this.emit('node:unregistered', nodeId);
  }

  /**
   * Partitions an array of file paths into balanced FileShards.
   * @param {string[]} files
   * @param {number} [shardSize]
   * @returns {FileShard[]}
   */
  createShards(files, shardSize = this.defaultShardSize) {
    const shards = [];
    const size = Math.max(1, shardSize);

    for (let i = 0; i < files.length; i += size) {
      const slice = files.slice(i, i + size);
      const shardId = `shard-${String(shards.length + 1).padStart(3, '0')}`;

      let totalBytes = 0;
      for (const f of slice) {
        try {
          if (fs.existsSync(f)) {
            totalBytes += fs.statSync(f).size;
          }
        } catch {}
      }

      const shard = {
        shardId,
        files: slice,
        totalBytes,
        status: 'PENDING',
        assignedNodeId: null,
        retryCount: 0,
        findings: [],
        durationMs: 0
      };

      shards.push(shard);
      this.shards.set(shardId, shard);
    }

    return shards;
  }

  /**
   * Starts heartbeat monitoring interval for fault-tolerance.
   */
  _startHeartbeatMonitor() {
    if (this.heartbeatTimer) return;

    this.heartbeatTimer = setInterval(() => {
      this._checkHeartbeats();
    }, this.heartbeatIntervalMs);

    if (this.heartbeatTimer.unref) {
      this.heartbeatTimer.unref();
    }
  }

  /**
   * Audits worker node heartbeats and executes failover task reassignment.
   */
  _checkHeartbeats() {
    const now = Date.now();

    for (const node of this.nodes.values()) {
      if (node.status === 'DEAD') continue;

      const timeSinceHeartbeat = now - node.lastHeartbeat;

      // 1. Detect unresponsive nodes
      if (timeSinceHeartbeat > this.heartbeatTimeoutMs && node.status !== 'UNRESPONSIVE') {
        node.markUnresponsive();
        this._broadcast('node:unresponsive', {
          nodeId: node.nodeId,
          timeSinceHeartbeat,
          assignedShardId: node.assignedShardId
        });
        this.emit('node:unresponsive', node);
      }

      // 2. Trigger failover & task reassignment if node is dead/unresponsive beyond failoverThresholdMs
      if (timeSinceHeartbeat > this.failoverThresholdMs && node.assignedShardId) {
        const deadShardId = node.assignedShardId;
        const deadShard = this.shards.get(deadShardId);

        node.markDead();
        this._broadcast('node:failed', {
          nodeId: node.nodeId,
          shardId: deadShardId,
          reason: 'heartbeat_timeout'
        });
        this.emit('node:failed', { node, shardId: deadShardId });

        if (deadShard && deadShard.status === 'DISPATCHED') {
          deadShard.retryCount++;
          if (deadShard.retryCount > this.maxShardRetries) {
            deadShard.status = 'FAILED';
            this._broadcast('shard:failed', {
              shardId: deadShard.shardId,
              retryCount: deadShard.retryCount
            });
          } else {
            deadShard.status = 'PENDING';
            deadShard.assignedNodeId = null;
            // Put back at head of pending queue for immediate failover execution
            this.pendingShards.unshift(deadShard);
            this._broadcast('shard:reassigned', {
              shardId: deadShard.shardId,
              fromNodeId: node.nodeId,
              retryCount: deadShard.retryCount
            });
            this.emit('shard:reassigned', { shard: deadShard, fromNodeId: node.nodeId });

            // Trigger immediate dispatch loop
            this._dispatchNextShards();
          }
        }
      }
    }
  }

  /**
   * Broadcasts telemetry event to WebSocket/SSE server if present.
   */
  _broadcast(event, data) {
    if (this.telemetry && typeof this.telemetry.broadcast === 'function') {
      this.telemetry.broadcast(event, data);
    }
  }

  /**
   * Schedules next available shards to idle nodes.
   */
  _dispatchNextShards() {
    if (!this.isScanning || this.isTerminated) return;

    for (const node of this.nodes.values()) {
      if (node.status === 'IDLE' && this.pendingShards.length > 0) {
        const shard = this.pendingShards.shift();
        this._dispatchShardToNode(shard, node);
      }
    }
  }

  /**
   * Dispatches a shard to a specific node and monitors execution.
   */
  async _dispatchShardToNode(shard, node) {
    shard.status = 'DISPATCHED';
    shard.assignedNodeId = node.nodeId;
    node.markBusy(shard.shardId);

    const startTime = Date.now();
    this._broadcast('shard:dispatched', {
      shardId: shard.shardId,
      nodeId: node.nodeId,
      fileCount: shard.files.length,
      totalBytes: shard.totalBytes
    });
    this.emit('shard:dispatched', { shard, node });

    try {
      let shardFindings = [];

      if (typeof node.handler === 'function') {
        // Custom handler
        shardFindings = await node.handler(shard, (fileProgress) => {
          this._broadcast('file:scanned', {
            shardId: shard.shardId,
            nodeId: node.nodeId,
            ...fileProgress
          });
        });
      } else {
        // Default local pool handler
        if (!node.pool) {
          node.pool = new WorkerPoolScanner({
            concurrency: node.concurrency,
            cache: this.options.cache,
            enableCache: this.options.enableCache !== false,
            rulesDsl: this.options.rulesDsl
          });
        }

        const scanRes = await node.pool.scanFiles(shard.files);
        shardFindings = scanRes.allFindings || scanRes.findings || scanRes.sastFindings || [];
      }

      // Check if shard was reassigned due to heartbeat timeout while executing
      if (shard.assignedNodeId !== node.nodeId) {
        // Result discarded; already reassigned
        return;
      }

      shard.status = 'COMPLETED';
      shard.findings = shardFindings;
      shard.durationMs = Date.now() - startTime;
      this.completedShards.push(shard);

      node.markIdle();
      node.recordHeartbeat({
        filesScanned: shard.files.length,
        findingsCount: shardFindings.length
      });

      this._broadcast('shard:completed', {
        shardId: shard.shardId,
        nodeId: node.nodeId,
        findingsCount: shardFindings.length,
        durationMs: shard.durationMs
      });
      this.emit('shard:completed', { shard, node });

      // Trigger next dispatch
      this._dispatchNextShards();
    } catch (err) {
      if (shard.assignedNodeId !== node.nodeId) return;

      shard.retryCount++;
      node.markIdle();

      if (shard.retryCount <= this.maxShardRetries) {
        shard.status = 'PENDING';
        shard.assignedNodeId = null;
        this.pendingShards.push(shard);
        this._broadcast('shard:retried', {
          shardId: shard.shardId,
          error: err.message,
          retryCount: shard.retryCount
        });
      } else {
        shard.status = 'FAILED';
        this._broadcast('shard:failed', {
          shardId: shard.shardId,
          error: err.message
        });
      }

      this._dispatchNextShards();
    }
  }

  /**
   * Executes distributed scan across registered or auto-spawned cluster nodes.
   * @param {string[]|string} target - Directory path or array of file paths
   * @param {object} [scanOptions]
   * @returns {Promise<{ findings: Finding[], summary: object }>}
   */
  async scan(target, scanOptions = {}) {
    const startTime = Date.now();
    this.isScanning = true;
    this.findings = [];
    this.shards.clear();
    this.pendingShards = [];
    this.completedShards = [];

    // Collect target files
    let files = [];
    if (Array.isArray(target)) {
      files = target;
    } else if (typeof target === 'string') {
      files = this._collectFiles(path.resolve(target));
    }

    if (files.length === 0) {
      return {
        findings: [],
        summary: {
          totalFiles: 0,
          totalShards: 0,
          totalFindings: 0,
          durationMs: 0
        }
      };
    }

    // Auto-provision local default nodes if none registered
    if (this.nodes.size === 0) {
      const defaultNodes = Math.max(1, scanOptions.nodeCount || 2);
      for (let i = 0; i < defaultNodes; i++) {
        this.registerNode({
          nodeId: `node-local-${i + 1}`,
          concurrency: Math.max(1, Math.floor((scanOptions.concurrency || 4) / defaultNodes))
        });
      }
    }

    // Create shards
    const shardSize = scanOptions.shardSize || this.defaultShardSize;
    const shards = this.createShards(files, shardSize);
    this.pendingShards = [...shards];

    this._startHeartbeatMonitor();

    this._broadcast('scan:started', {
      target: typeof target === 'string' ? target : 'file_list',
      totalFiles: files.length,
      totalShards: shards.length,
      nodeCount: this.nodes.size,
      shardSize
    });
    this.emit('scan:started', { totalFiles: files.length, totalShards: shards.length });

    // Initial dispatch loop
    this._dispatchNextShards();

    // Await all shards completion or failure
    await new Promise((resolve) => {
      const checkCompletion = () => {
        const total = this.shards.size;
        const finished = this.completedShards.length + Array.from(this.shards.values()).filter(s => s.status === 'FAILED').length;

        if (finished >= total) {
          this.removeListener('shard:completed', checkCompletion);
          this.removeListener('shard:failed', checkCompletion);
          resolve();
        }
      };

      this.on('shard:completed', checkCompletion);
      this.on('shard:failed', checkCompletion);
      checkCompletion();
    });

    const durationMs = Date.now() - startTime;
    this.isScanning = false;

    // Deduplicate findings across shards
    const seenFingerprints = new Set();
    const aggregatedFindings = [];

    for (const shard of this.completedShards) {
      for (const finding of shard.findings) {
        const fp = `${finding.ruleId}:${finding.filename}:${finding.lineNumber}:${finding.column || 0}`;
        if (!seenFingerprints.has(fp)) {
          seenFingerprints.add(fp);
          aggregatedFindings.push(finding);
        }
      }
    }

    this.findings = aggregatedFindings;

    const summary = {
      totalFiles: files.length,
      totalShards: shards.length,
      completedShards: this.completedShards.length,
      failedShards: Array.from(this.shards.values()).filter(s => s.status === 'FAILED').length,
      totalFindings: aggregatedFindings.length,
      nodesUtilized: this.nodes.size,
      durationMs
    };

    this._broadcast('scan:completed', { summary });
    this.emit('scan:completed', { findings: this.findings, summary });

    return {
      findings: this.findings,
      summary
    };
  }

  _collectFiles(dir) {
    const files = [];
    if (!fs.existsSync(dir)) return files;

    const stats = fs.statSync(dir);
    if (stats.isFile()) {
      if (/\.(js|mjs|cjs|ts|tsx|jsx)$/i.test(dir)) files.push(dir);
      return files;
    }

    const stack = [dir];
    while (stack.length > 0) {
      const cur = stack.pop();
      try {
        const entries = fs.readdirSync(cur, { withFileTypes: true });
        for (const entry of entries) {
          if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'target') continue;
          const full = path.join(cur, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.isFile() && /\.(js|mjs|cjs|ts|tsx|jsx)$/i.test(entry.name)) {
            files.push(full);
          }
        }
      } catch {}
    }
    return files;
  }

  /**
   * Cleanly terminates the cluster coordinator, worker nodes, and telemetry server.
   */
  async shutdown() {
    this.isTerminated = true;
    this.isScanning = false;

    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }

    // Terminate all nodes
    for (const node of this.nodes.values()) {
      await node.terminate();
    }
    this.nodes.clear();

    // Close owned telemetry server
    if (this.telemetry && this.ownsTelemetry) {
      await this.telemetry.close();
      this.telemetry = null;
    }
  }
}
