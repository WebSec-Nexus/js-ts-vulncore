// Role: High-Performance Worker Thread Parallel Multi-File SAST Scanner Pool
// Flow: File Queue / Batching -> Thread-Safe AstCache Pre-Check -> Worker Thread Farm -> Finding Aggregation
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; Zero-Zombie worker lifecycle guarantee

import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { performance } from 'node:perf_hooks';
import { AstCache } from './ast_cache.mjs';
import { RuleManager } from '../rules/rule_manager.mjs';
import { DslRuleLoader } from '../rules/dsl_loader.mjs';
import { DslRule } from '../rules/dsl_rule.mjs';
import { Finding } from '../rules/base_rule.mjs';
import { ScaEngine } from '../sca/sca_engine.mjs';

/**
 * Calculates optimal worker concurrency clamped strictly between 1 and 64.
 * Uses os.availableParallelism() if available, with os.cpus() fallback.
 * @param {number} [requestedConcurrency]
 * @returns {number}
 */
export function getOptimalConcurrency(requestedConcurrency) {
  if (requestedConcurrency !== undefined && requestedConcurrency !== null) {
    const val = Number(requestedConcurrency);
    if (!Number.isNaN(val) && Number.isFinite(val)) {
      return Math.max(1, Math.min(64, Math.floor(val)));
    }
  }

  let detected = 4;
  try {
    if (typeof os.availableParallelism === 'function') {
      detected = os.availableParallelism();
    } else if (Array.isArray(os.cpus()) && os.cpus().length > 0) {
      detected = os.cpus().length;
    }
  } catch {
    detected = 4;
  }

  return Math.max(1, Math.min(64, Math.floor(Number(detected) || 4)));
}

/**
 * High-throughput parallel scanner pool backed by worker_threads.
 */
export class WorkerPoolScanner {
  constructor(options = {}) {
    this.options = options;
    this.concurrency = getOptimalConcurrency(options.concurrency);
    this.batchSize = Math.max(1, Math.floor(options.batchSize || 4));
    this.taskTimeoutMs = typeof options.taskTimeoutMs === 'number' ? options.taskTimeoutMs : 0;

    const defaultWorkerScript = fileURLToPath(new URL('./scan_worker.mjs', import.meta.url));
    this.workerScript = options.workerScript || defaultWorkerScript;

    this.ruleManager = new RuleManager();
    if (options.rulesDsl) {
      this.loadDslRules(options.rulesDsl);
    }

    if (options.cache instanceof AstCache) {
      this.astCache = options.cache;
    } else if (options.enableCache || options.cache) {
      this.astCache = new AstCache(options.cacheOptions || {});
    } else {
      this.astCache = null;
    }

    this.workers = [];
    this.queue = [];
    this.pendingTasks = new Map();
    this.taskIdSeq = 0;
    this.isTerminated = false;

    this.readyPromise = this._initPool();
  }

  /**
   * Loads custom DSL rules into the main thread RuleManager.
   * @param {string|string[]|DslRule|DslRule[]} rulesDsl
   */
  loadDslRules(rulesDsl) {
    const loader = new DslRuleLoader();
    const targets = Array.isArray(rulesDsl) ? rulesDsl : [rulesDsl];

    for (const target of targets) {
      if (typeof target === 'string') {
        const resolved = path.resolve(target);
        if (fs.existsSync(resolved)) {
          const stats = fs.statSync(resolved);
          const rules = stats.isDirectory()
            ? loader.loadFromDirectory(resolved)
            : loader.loadFromFile(resolved);
          loader.registerRules(this.ruleManager, rules);
        }
      } else if (target instanceof DslRule) {
        this.ruleManager.register(target);
      } else if (typeof target === 'object' && target !== null) {
        this.ruleManager.register(new DslRule(target));
      }
    }
  }

  /**
   * Awaits completion of worker pool spawning and initialization.
   * @returns {Promise<WorkerPoolScanner>}
   */
  async waitUntilReady() {
    await this.readyPromise;
    return this;
  }

  /**
   * Initializes all worker instances in the pool.
   * @private
   */
  async _initPool() {
    const initPromises = [];
    for (let i = 0; i < this.concurrency; i++) {
      const workerDesc = this._spawnWorker(i);
      this.workers.push(workerDesc);
      initPromises.push(this._sendWorkerInit(workerDesc));
    }
    await Promise.all(initPromises);
  }

  /**
   * Spawns a single worker thread and attaches lifecycle hooks.
   * @private
   * @param {number} workerId
   * @returns {Object}
   */
  _spawnWorker(workerId) {
    if (this.isTerminated) return null;

    const worker = new Worker(this.workerScript, {
      workerData: { workerId }
    });

    const workerDesc = {
      id: workerId,
      worker,
      busy: false,
      currentTask: null,
      healthy: true
    };

    worker.on('message', (msg) => {
      this._handleWorkerMessage(workerDesc, msg);
    });

    worker.on('error', (err) => {
      this._handleWorkerError(workerDesc, err);
    });

    worker.on('exit', (code) => {
      this._handleWorkerExit(workerDesc, code);
    });

    return workerDesc;
  }

  /**
   * Sends the init command to a newly spawned worker.
   * @private
   * @param {Object} workerDesc
   * @returns {Promise<void>}
   */
  _sendWorkerInit(workerDesc) {
    if (!workerDesc || !workerDesc.worker) return Promise.resolve();
    const initId = `init_${workerDesc.id}_${Date.now()}`;

    return new Promise((resolve) => {
      const timeout = setTimeout(() => {
        this.pendingTasks.delete(initId);
        resolve();
      }, 5000);
      if (timeout.unref) timeout.unref();

      this.pendingTasks.set(initId, {
        resolve: () => {
          clearTimeout(timeout);
          resolve();
        },
        reject: () => {
          clearTimeout(timeout);
          resolve();
        }
      });

      workerDesc.worker.postMessage({
        id: initId,
        type: 'init',
        options: {
          rulesDsl: this.options.rulesDsl,
          minSeverity: this.options.minSeverity
        }
      });
    });
  }

  /**
   * Handles messages returned from worker threads.
   * @private
   */
  _handleWorkerMessage(workerDesc, msg) {
    if (!msg || !msg.id) return;
    const pending = this.pendingTasks.get(msg.id);
    if (!pending) return;

    if (pending.timeoutId) clearTimeout(pending.timeoutId);
    this.pendingTasks.delete(msg.id);

    workerDesc.busy = false;
    workerDesc.currentTask = null;

    pending.resolve(msg);
    this._drainQueue();
  }

  /**
   * Handles worker errors with strict error isolation.
   * @private
   */
  _handleWorkerError(workerDesc, err) {
    if (workerDesc.currentTask) {
      const taskId = workerDesc.currentTask.id;
      const pending = this.pendingTasks.get(taskId);
      if (pending) {
        if (pending.timeoutId) clearTimeout(pending.timeoutId);
        this.pendingTasks.delete(taskId);

        // Error isolation: resolve with error information without pool crash
        pending.resolve({
          id: taskId,
          type: 'error',
          filePath: workerDesc.currentTask.filePath || '<unknown>',
          findings: [],
          error: err?.message || String(err),
          success: false
        });
      }
      workerDesc.busy = false;
      workerDesc.currentTask = null;
    }

    workerDesc.healthy = false;

    if (!this.isTerminated) {
      try {
        workerDesc.worker.removeAllListeners();
        workerDesc.worker.terminate();
      } catch {}

      const newWorkerDesc = this._spawnWorker(workerDesc.id);
      const idx = this.workers.findIndex(w => w.id === workerDesc.id);
      if (idx !== -1 && newWorkerDesc) {
        this.workers[idx] = newWorkerDesc;
      }
      if (newWorkerDesc) {
        this._sendWorkerInit(newWorkerDesc).then(() => {
          this._drainQueue();
        }).catch(() => {});
      }
    }
  }

  /**
   * Handles unexpected worker exit.
   * @private
   */
  _handleWorkerExit(workerDesc, code) {
    if (this.isTerminated) return;
    if (code !== 0 && workerDesc.healthy) {
      this._handleWorkerError(workerDesc, new Error(`Worker exited with exit code ${code}`));
    }
  }

  /**
   * Handles per-task timeout.
   * @private
   */
  _handleTaskTimeout(workerDesc, task) {
    const pending = this.pendingTasks.get(task.id);
    if (!pending) return;
    this.pendingTasks.delete(task.id);

    pending.resolve({
      id: task.id,
      type: 'timeout',
      filePath: task.filePath || '<unknown>',
      findings: [],
      error: `Task timed out after ${this.taskTimeoutMs}ms`,
      success: false
    });

    this._handleWorkerError(workerDesc, new Error(`Worker task timed out after ${this.taskTimeoutMs}ms`));
  }

  /**
   * Drains the task queue across all idle and healthy workers.
   * @private
   */
  _drainQueue() {
    if (this.isTerminated) return;
    while (this.queue.length > 0) {
      const idleWorker = this.workers.find(w => !w.busy && w.healthy);
      if (!idleWorker) break;
      const nextTask = this.queue.shift();
      this._executeTask(idleWorker, nextTask);
    }
  }

  /**
   * Dispatches a task to a designated worker or pushes to queue.
   * @private
   */
  _dispatchTask(taskPayload) {
    if (this.isTerminated) {
      return Promise.reject(new Error('WorkerPoolScanner has been terminated'));
    }

    const taskId = `task_${++this.taskIdSeq}_${Date.now()}`;
    return new Promise((resolve, reject) => {
      const task = {
        id: taskId,
        ...taskPayload,
        resolve,
        reject
      };

      const idleWorker = this.workers.find(w => !w.busy && w.healthy);
      if (idleWorker) {
        this._executeTask(idleWorker, task);
      } else {
        this.queue.push(task);
      }
    });
  }

  /**
   * Executes a task on a specific worker.
   * @private
   */
  _executeTask(workerDesc, task) {
    workerDesc.busy = true;
    workerDesc.currentTask = task;

    let timeoutId = null;
    if (this.taskTimeoutMs > 0) {
      timeoutId = setTimeout(() => {
        this._handleTaskTimeout(workerDesc, task);
      }, this.taskTimeoutMs);
      if (timeoutId.unref) timeoutId.unref();
    }

    this.pendingTasks.set(task.id, {
      resolve: task.resolve,
      reject: task.reject,
      workerDesc,
      task,
      timeoutId
    });

    workerDesc.worker.postMessage({
      id: task.id,
      type: task.type,
      filePath: task.filePath,
      content: task.content,
      batch: task.batch,
      options: task.options
    });
  }

  /**
   * Pings all workers in the pool to verify liveliness.
   * @returns {Promise<Array<Object>>}
   */
  async ping() {
    await this.readyPromise;
    const promises = this.workers.map((w) => {
      const pingId = `ping_${w.id}_${Date.now()}`;
      return new Promise((resolve) => {
        const timeout = setTimeout(() => {
          this.pendingTasks.delete(pingId);
          resolve({ id: pingId, workerId: w.id, success: false, error: 'Ping timeout' });
        }, 5000);
        if (timeout.unref) timeout.unref();

        this.pendingTasks.set(pingId, {
          resolve: (msg) => {
            clearTimeout(timeout);
            resolve({ ...msg, workerId: w.id });
          },
          reject: resolve
        });

        w.worker.postMessage({ id: pingId, type: 'ping' });
      });
    });
    return Promise.all(promises);
  }

  /**
   * Scans a single file or code buffer using worker threads with AstCache pre-check.
   * @param {string} filePath
   * @param {Object} [options]
   * @returns {Promise<Object>}
   */
  async scanFile(filePath, options = {}) {
    await this.readyPromise;
    if (this.isTerminated) throw new Error('WorkerPoolScanner has been terminated');

    const resolved = path.resolve(filePath);
    let content = options.content;
    if (content === undefined || content === null) {
      if (!fs.existsSync(resolved)) {
        throw new Error(`File not found: ${filePath}`);
      }
      content = fs.readFileSync(resolved, 'utf8');
    }

    const minSeverity = options.minSeverity || this.options.minSeverity || 'LOW';

    // Thread-safe AstCache integration: check hash on main thread before dispatching (zero lock contention)
    if (this.astCache) {
      const cached = this.astCache.get(content, resolved);
      if (cached) {
        if (cached.findings) {
          return {
            filePath: resolved,
            findings: cached.findings,
            durationMs: 0,
            fromCache: true,
            success: true
          };
        }
        if (cached.ast) {
          const findings = this.ruleManager.runAll({
            ast: cached.ast,
            sourceCode: content,
            filename: resolved,
            taintEngine: cached.taintEngine,
            minSeverity
          });
          return {
            filePath: resolved,
            findings,
            durationMs: 0,
            fromCache: true,
            success: true
          };
        }
      }
    }

    const res = await this._dispatchTask({
      type: 'scan_file',
      filePath: resolved,
      content,
      options: { minSeverity, ...options }
    });

    const findings = (res.findings || []).map((f) => (f instanceof Finding ? f : new Finding(f)));

    if (this.astCache && res.success !== false) {
      this.astCache.set(content, resolved, {
        findings,
        hash: this.astCache.computeHash(content)
      });
    }

    return {
      filePath: resolved,
      findings,
      durationMs: res.durationMs || 0,
      success: res.success !== false,
      error: res.error,
      fromCache: false
    };
  }

  /**
   * Scans multiple files concurrently across the worker pool with optional batching and AstCache.
   * @param {Array<string|Object>} fileList
   * @param {Object} [options]
   * @returns {Promise<Object>}
   */
  async scanFiles(fileList, options = {}) {
    await this.readyPromise;
    if (this.isTerminated) throw new Error('WorkerPoolScanner has been terminated');

    const startTime = performance.now();
    const batchSize = Math.max(1, Math.floor(options.batchSize || this.batchSize));
    const minSeverity = options.minSeverity || this.options.minSeverity || 'LOW';

    const normalizedItems = (fileList || []).map((item) => {
      if (typeof item === 'string') {
        return { filePath: path.resolve(item), content: null };
      }
      return {
        filePath: path.resolve(item.filePath || item.path),
        content: item.content ?? null,
        options: item.options || {}
      };
    });

    const results = new Array(normalizedItems.length);
    const uncachedTasks = [];

    // Phase 1: Main thread AstCache pre-check (Zero lock contention)
    for (let i = 0; i < normalizedItems.length; i++) {
      const item = normalizedItems[i];
      let content = item.content;

      if (content === null && fs.existsSync(item.filePath)) {
        try {
          content = fs.readFileSync(item.filePath, 'utf8');
          item.content = content;
        } catch {
          // File read error will be caught during dispatch
        }
      }

      if (this.astCache && content !== null) {
        const cached = this.astCache.get(content, item.filePath);
        if (cached) {
          if (cached.findings) {
            results[i] = {
              filePath: item.filePath,
              findings: cached.findings,
              durationMs: 0,
              fromCache: true,
              success: true
            };
            continue;
          }
          if (cached.ast) {
            const findings = this.ruleManager.runAll({
              ast: cached.ast,
              sourceCode: content,
              filename: item.filePath,
              taintEngine: cached.taintEngine,
              minSeverity
            });
            results[i] = {
              filePath: item.filePath,
              findings,
              durationMs: 0,
              fromCache: true,
              success: true
            };
            continue;
          }
        }
      }

      uncachedTasks.push({ index: i, item });
    }

    // Phase 2: Worker Thread Distribution
    if (uncachedTasks.length > 0) {
      if (batchSize > 1 && uncachedTasks.length > 1) {
        const batches = [];
        for (let i = 0; i < uncachedTasks.length; i += batchSize) {
          batches.push(uncachedTasks.slice(i, i + batchSize));
        }

        const batchPromises = batches.map(async (batchSlice) => {
          const batchPayload = batchSlice.map((entry) => ({
            filePath: entry.item.filePath,
            content: entry.item.content,
            options: { minSeverity, ...options, ...entry.item.options }
          }));

          const response = await this._dispatchTask({
            type: 'scan_batch',
            batch: batchPayload,
            options: { minSeverity, ...options }
          });

          const batchResults = response.results || [];
          for (let j = 0; j < batchSlice.length; j++) {
            const entry = batchSlice[j];
            const itemRes = batchResults[j] || {
              filePath: entry.item.filePath,
              findings: [],
              success: false,
              error: response.error || 'Missing batch result'
            };

            const findings = (itemRes.findings || []).map((f) =>
              f instanceof Finding ? f : new Finding(f)
            );

            results[entry.index] = {
              filePath: entry.item.filePath,
              findings,
              durationMs: itemRes.durationMs || 0,
              success: itemRes.success !== false,
              error: itemRes.error,
              fromCache: false
            };

            if (this.astCache && entry.item.content && itemRes.success !== false) {
              this.astCache.set(entry.item.content, entry.item.filePath, {
                findings,
                hash: this.astCache.computeHash(entry.item.content)
              });
            }
          }
        });

        await Promise.all(batchPromises);
      } else {
        const filePromises = uncachedTasks.map(async (entry) => {
          const response = await this._dispatchTask({
            type: 'scan_file',
            filePath: entry.item.filePath,
            content: entry.item.content,
            options: { minSeverity, ...options, ...entry.item.options }
          });

          const findings = (response.findings || []).map((f) =>
            f instanceof Finding ? f : new Finding(f)
          );

          results[entry.index] = {
            filePath: entry.item.filePath,
            findings,
            durationMs: response.durationMs || 0,
            success: response.success !== false,
            error: response.error,
            fromCache: false
          };

          if (this.astCache && entry.item.content && response.success !== false) {
            this.astCache.set(entry.item.content, entry.item.filePath, {
              findings,
              hash: this.astCache.computeHash(entry.item.content)
            });
          }
        });

        await Promise.all(filePromises);
      }
    }

    // Aggregate, deduplicate, and sort all findings
    const allFindings = [];
    for (const r of results) {
      if (r && Array.isArray(r.findings)) {
        allFindings.push(...r.findings);
      }
    }

    const deduplicatedFindings = this.ruleManager.deduplicateAndSort(allFindings);
    const totalDuration = performance.now() - startTime;

    return {
      results,
      sastFindings: deduplicatedFindings,
      allFindings: deduplicatedFindings,
      totalFindings: deduplicatedFindings.length,
      durationMs: totalDuration,
      fileCount: normalizedItems.length,
      passed: deduplicatedFindings.length === 0,
      errors: results.filter((r) => r && !r.success)
    };
  }

  /**
   * Recursively discovers all JavaScript and TypeScript source files in a directory.
   * @param {string} dir
   * @returns {string[]}
   */
  collectCodeFiles(dir) {
    const results = [];
    const validExts = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts']);
    const ignoreDirs = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.next', '.cache', 'coverage']);

    const walk = (cur) => {
      if (!fs.existsSync(cur)) return;
      const stat = fs.statSync(cur);
      if (stat.isFile()) {
        const ext = path.extname(cur).toLowerCase();
        if (validExts.has(ext)) results.push(cur);
        return;
      }
      const entries = fs.readdirSync(cur, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          if (!ignoreDirs.has(entry.name)) walk(full);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (validExts.has(ext)) results.push(full);
        }
      }
    };

    walk(dir);
    return results;
  }

  /**
   * Scans an entire directory using parallel worker threads and optional SCA.
   * @param {string} targetDir
   * @param {Object} [options]
   * @returns {Promise<Object>}
   */
  async scanDirectory(targetDir, options = {}) {
    const startTime = Date.now();
    const resolvedDir = path.resolve(targetDir);
    const codeFiles = this.collectCodeFiles(resolvedDir);

    const scanResult = await this.scanFiles(codeFiles, options);

    let scaFindings = [];
    if (!options.skipSca) {
      const scaEngine = options.scaEngine || new ScaEngine(options.scaOptions || {});
      scaFindings = scaEngine.scanDirectory(resolvedDir);
    }

    const durationMs = Date.now() - startTime;
    return {
      targetPath: resolvedDir,
      durationMs,
      sastFindings: scanResult.sastFindings,
      scaFindings,
      totalFindings: scanResult.sastFindings.length + scaFindings.length,
      passed: scanResult.sastFindings.length + scaFindings.length === 0,
      fileCount: codeFiles.length,
      results: scanResult.results
    };
  }

  /**
   * Cleanly terminates all worker threads and drains remaining queued tasks.
   * Zero-Zombie guarantee: ensures no lingering threads or background processes.
   * @returns {Promise<void>}
   */
  async terminate() {
    if (this.isTerminated) return;
    this.isTerminated = true;

    // 1. Drain and reject all pending queue items
    while (this.queue.length > 0) {
      const queued = this.queue.shift();
      queued.reject(new Error('WorkerPoolScanner terminated'));
    }

    // 2. Reject all in-flight pending tasks
    for (const [taskId, pending] of this.pendingTasks.entries()) {
      if (pending.timeoutId) clearTimeout(pending.timeoutId);
      pending.reject(new Error(`Task ${taskId} aborted: worker pool terminated`));
    }
    this.pendingTasks.clear();

    // 3. Cleanly kill all workers
    const terminationPromises = this.workers.map(async (workerDesc) => {
      try {
        workerDesc.worker.removeAllListeners();
        await workerDesc.worker.terminate();
      } catch {
        // Ignored
      }
    });

    await Promise.all(terminationPromises);
    this.workers = [];
  }

  /**
   * Alias for terminate() for standard disposal conventions.
   * @returns {Promise<void>}
   */
  async dispose() {
    return this.terminate();
  }

  /**
   * Async disposable interface support (await using pool = ...).
   */
  async [Symbol.asyncDispose]() {
    await this.dispose();
  }
}
