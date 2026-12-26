// Role: Unit Test Suite for Whole-Program Inter-File Call Graph & Monorepo Taint Propagation
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  WorkspaceResolver,
  ModuleSymbolTable,
  InterFileTaintGraph
} from '../src/core/interfile_taint.mjs';
import { JsTsScanner } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe('WorkspaceResolver Module & Monorepo Resolution', () => {
  it('resolves relative file paths and automatic extensions', () => {
    const resolver = new WorkspaceResolver(__dirname);
    const fromFile = path.join(__dirname, 'test_dummy.mjs');

    // Resolves .test.mjs or existing test files
    const res = resolver.resolveSpecifier(fromFile, './extended_sca_catalog.test.mjs');
    assert.ok(res);
    assert.strictEqual(path.basename(res), 'extended_sca_catalog.test.mjs');
  });

  it('detects monorepo package boundaries and package.json exports', () => {
    const tempMonorepo = path.join(__dirname, 'fixtures', 'temp_monorepo');
    const pkgRoot = path.join(tempMonorepo, 'packages', 'shared');
    fs.mkdirSync(pkgRoot, { recursive: true });

    try {
      fs.writeFileSync(
        path.join(tempMonorepo, 'package.json'),
        JSON.stringify({ name: 'monorepo-root', workspaces: ['packages/*'] }, null, 2)
      );
      fs.writeFileSync(
        path.join(pkgRoot, 'package.json'),
        JSON.stringify({ name: '@acme/shared', main: 'index.js' }, null, 2)
      );
      fs.writeFileSync(
        path.join(pkgRoot, 'index.js'),
        'export const sanitize = (x) => String(x).trim();'
      );

      const resolver = new WorkspaceResolver(tempMonorepo);
      assert.strictEqual(resolver.isMonorepo, true);
      assert.ok(resolver.packageMap.has('@acme/shared'));

      const dummyFile = path.join(tempMonorepo, 'apps', 'web', 'app.js');
      const resolved = resolver.resolveSpecifier(dummyFile, '@acme/shared');
      assert.ok(resolved);
      assert.ok(resolved.endsWith('index.js'));
    } finally {
      fs.rmSync(tempMonorepo, { recursive: true, force: true });
    }
  });
});

describe('ModuleSymbolTable Symbol Extraction', () => {
  it('extracts imports, exports, functions, and call expressions', () => {
    const code = `
      import defHandler, { validate as check, log } from './utils.mjs';
      import * as helpers from './helpers.mjs';

      export function processRequest(req) {
        const data = check(req.body);
        return data;
      }

      export const version = '2.0.0';
      export { foo as bar } from './other.mjs';
    `;

    const dummyPath = path.join(__dirname, 'sample.mjs');
    const table = new ModuleSymbolTable(dummyPath, null, code);

    // Re-instantiate through InterFileTaintGraph helper to parse
    const graph = new InterFileTaintGraph({ projectRoot: __dirname });
    const parsedTable = graph.addFile(dummyPath, code);

    assert.ok(parsedTable.imports.has('defHandler'));
    assert.ok(parsedTable.imports.has('check'));
    assert.strictEqual(parsedTable.imports.get('check').importedName, 'validate');
    assert.ok(parsedTable.imports.has('helpers'));

    assert.ok(parsedTable.exports.has('processRequest'));
    assert.ok(parsedTable.exports.has('version'));
    assert.ok(parsedTable.exports.has('bar'));
    assert.strictEqual(parsedTable.exports.get('bar').isReExport, true);

    assert.ok(parsedTable.functions.has('processRequest'));
    assert.strictEqual(parsedTable.functions.get('processRequest').params[0], 'req');
  });
});

describe('InterFileTaintGraph Cross-Module Propagation', () => {
  it('propagates taint across module boundary from exported variable to consumer sink', () => {
    const graph = new InterFileTaintGraph({ projectRoot: __dirname });

    const sourceFile = path.join(__dirname, 'mod_source.mjs');
    const consumerFile = path.join(__dirname, 'mod_consumer.mjs');

    const sourceCode = `
      export const taintedPayload = req.body.userInput;
    `;

    const consumerCode = `
      import { taintedPayload } from './mod_source.mjs';
      eval(taintedPayload);
    `;

    graph.addFile(sourceFile, sourceCode);
    graph.addFile(consumerFile, consumerCode);

    graph.buildGraph();

    const consumerTable = graph.modules.get(consumerFile);
    assert.ok(consumerTable);
    assert.ok(consumerTable.localTaints.has('taintedPayload'));

    const taint = consumerTable.localTaints.get('taintedPayload');
    assert.ok(taint.isTainted);
    assert.ok(taint.variableChain.length >= 2);
    assert.ok(taint.variableChain.some((c) => c.includes('mod_source.mjs')));
  });

  it('propagates taint from caller argument into imported function parameter across modules', () => {
    const graph = new InterFileTaintGraph({ projectRoot: __dirname });

    const serviceFile = path.join(__dirname, 'service.mjs');
    const controllerFile = path.join(__dirname, 'controller.mjs');

    const serviceCode = `
      export function executeRaw(command) {
        eval(command);
      }
    `;

    const controllerCode = `
      import { executeRaw } from './service.mjs';
      const userInput = req.query.cmd;
      executeRaw(userInput);
    `;

    graph.addFile(serviceFile, serviceCode);
    graph.addFile(controllerFile, controllerCode);

    graph.buildGraph();

    const serviceTable = graph.modules.get(serviceFile);
    assert.ok(serviceTable);
    // Parameter 'command' in service.mjs should now be marked tainted
    assert.ok(serviceTable.localTaints.has('command'));

    const cmdTaint = serviceTable.localTaints.get('command');
    assert.ok(cmdTaint.isTainted);
    assert.ok(cmdTaint.variableChain.some((c) => c.includes('controller.mjs')));
    assert.ok(cmdTaint.variableChain.some((c) => c.includes('service.mjs')));
  });

  it('traces barrel re-exports across multi-level module chains', () => {
    const graph = new InterFileTaintGraph({ projectRoot: __dirname });

    const originFile = path.join(__dirname, 'barrel_origin.mjs');
    const barrelFile = path.join(__dirname, 'barrel_index.mjs');
    const clientFile = path.join(__dirname, 'barrel_client.mjs');

    const originCode = `
      export const sensitiveSecret = req.headers['x-api-key'];
    `;

    const barrelCode = `
      export { sensitiveSecret as apiToken } from './barrel_origin.mjs';
    `;

    const clientCode = `
      import { apiToken } from './barrel_index.mjs';
      document.write(apiToken);
    `;

    graph.addFile(originFile, originCode);
    graph.addFile(barrelFile, barrelCode);
    graph.addFile(clientFile, clientCode);

    graph.buildGraph();

    const clientTable = graph.modules.get(clientFile);
    assert.ok(clientTable);
    assert.ok(clientTable.localTaints.has('apiToken'));

    const tokenTaint = clientTable.localTaints.get('apiToken');
    assert.ok(tokenTaint.isTainted);
    assert.ok(tokenTaint.variableChain.some((c) => c.includes('barrel_origin.mjs')));
  });
});
