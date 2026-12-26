// Role: Dedicated Worker Thread for Parallel SAST File & Batch Scanning
// Flow: Message Received -> Lexing -> AST Parsing -> Taint Analysis -> Rules Run -> Response Returned
// Invariant: Zero external runtime dependencies; pure ESM; robust error isolation per file

import { isMainThread, parentPort } from 'node:worker_threads';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { JsTsLexer } from './js_ts_lexer.mjs';
import { JsTsAstParser } from './js_ts_ast_parser.mjs';
import { JsTsTaintEngine } from './taint_engine.mjs';
import { RuleManager } from '../rules/rule_manager.mjs';
import { DslRuleLoader } from '../rules/dsl_loader.mjs';
import { DslRule } from '../rules/dsl_rule.mjs';

let ruleManager = new RuleManager();
let defaultMinSeverity = 'LOW';

/**
 * Initializes or reconfigures the worker rule manager and settings.
 * @param {Object} options
 */
export function handleInit(options = {}) {
  ruleManager = new RuleManager();
  if (options.rulesDsl) {
    const loader = new DslRuleLoader();
    const targets = Array.isArray(options.rulesDsl) ? options.rulesDsl : [options.rulesDsl];
    for (const target of targets) {
      if (typeof target === 'string') {
        const resolved = path.resolve(target);
        if (fs.existsSync(resolved)) {
          const stats = fs.statSync(resolved);
          const rules = stats.isDirectory()
            ? loader.loadFromDirectory(resolved)
            : loader.loadFromFile(resolved);
          loader.registerRules(ruleManager, rules);
        }
      } else if (target instanceof DslRule) {
        ruleManager.register(target);
      } else if (typeof target === 'object' && target !== null) {
        ruleManager.register(new DslRule(target));
      }
    }
  }

  if (options.minSeverity) {
    defaultMinSeverity = options.minSeverity;
  }

  return { success: true };
}

/**
 * Scans a single source code buffer or file.
 * @param {Object} params
 * @param {string} params.filePath
 * @param {string} [params.content]
 * @param {Object} [params.options]
 * @returns {Object}
 */
export function scanSingleFile({ filePath, content, options = {} }) {
  const t0 = performance.now();
  const targetPath = filePath || options.filename || '<inline>';
  let sourceCode = content;

  if (sourceCode === undefined || sourceCode === null) {
    if (!fs.existsSync(targetPath)) {
      throw new Error(`File not found: ${targetPath}`);
    }
    sourceCode = fs.readFileSync(targetPath, 'utf8');
  }

  const minSeverity = options.minSeverity || defaultMinSeverity;

  const lexer = new JsTsLexer(sourceCode, targetPath);
  const tokens = lexer.tokenize();
  const parser = new JsTsAstParser(tokens, targetPath);
  const ast = parser.parse();

  if (options.strictSyntax && parser.errors && parser.errors.length > 0) {
    throw new SyntaxError(`Syntax error: ${parser.errors[0].message} at line ${parser.errors[0].line}:${parser.errors[0].column}`);
  }

  const taintEngine = new JsTsTaintEngine(ast, targetPath);
  taintEngine.run();

  const findings = ruleManager.runAll({
    ast,
    sourceCode,
    filename: targetPath,
    taintEngine,
    minSeverity
  });

  const durationMs = performance.now() - t0;
  return {
    filePath: targetPath,
    findings,
    durationMs,
    success: true
  };
}

/**
 * Scans a batch of files sequentially within this worker thread.
 * @param {Object} params
 * @param {Array<string|Object>} params.batch
 * @param {Object} [params.options]
 * @returns {Object}
 */
export function scanBatch({ batch, options = {} }) {
  const results = [];
  for (const item of batch) {
    const filePath = typeof item === 'string' ? item : (item.filePath || item.path);
    const content = typeof item === 'object' ? item.content : null;
    const itemOptions = { ...options, ...(typeof item === 'object' ? item.options : {}) };

    try {
      const res = scanSingleFile({ filePath, content, options: itemOptions });
      results.push(res);
    } catch (err) {
      results.push({
        filePath: filePath || '<unknown>',
        findings: [],
        error: err?.message || String(err),
        success: false,
        durationMs: 0
      });
    }
  }

  return { results, success: true };
}

/**
 * Main message dispatcher for worker threads.
 * @param {Object} msg
 * @returns {Promise<Object>}
 */
export async function processWorkerMessage(msg) {
  if (!msg || typeof msg !== 'object') {
    return { type: 'error', error: 'Invalid message envelope', success: false };
  }

  const { id, type } = msg;

  switch (type) {
    case 'init': {
      const res = handleInit(msg.options);
      return { id, type: 'init_ack', ...res };
    }

    case 'ping': {
      return { id, type: 'pong', timestamp: Date.now(), success: true };
    }

    case 'scan_file': {
      const filePath = msg.filePath || (msg.file && (typeof msg.file === 'string' ? msg.file : msg.file.path));
      const content = msg.content ?? (msg.file && typeof msg.file === 'object' ? msg.file.content : undefined);
      try {
        const res = scanSingleFile({ filePath, content, options: msg.options });
        return { id, type: 'scan_file_result', ...res };
      } catch (err) {
        return {
          id,
          type: 'scan_file_result',
          filePath: filePath || '<unknown>',
          findings: [],
          error: err?.message || String(err),
          success: false,
          durationMs: 0
        };
      }
    }

    case 'scan_batch': {
      const res = scanBatch({ batch: msg.batch || [], options: msg.options });
      return { id, type: 'scan_batch_result', ...res };
    }

    case 'terminate': {
      return { id, type: 'terminate_ack', success: true, willExit: true };
    }

    default: {
      return {
        id,
        type: 'error',
        error: `Unknown message type: ${type}`,
        success: false
      };
    }
  }
}

// When executing inside a node:worker_threads context
if (!isMainThread && parentPort) {
  parentPort.on('message', async (msg) => {
    try {
      const reply = await processWorkerMessage(msg);
      parentPort.postMessage(reply);

      if (reply.willExit) {
        setImmediate(() => {
          process.exit(0);
        });
      }
    } catch (outerErr) {
      parentPort.postMessage({
        id: msg?.id,
        type: 'error',
        error: outerErr?.message || String(outerErr),
        success: false
      });
    }
  });
}
