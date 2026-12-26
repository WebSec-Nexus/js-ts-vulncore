// Role: Test Suite for Language Server Protocol (LSP 3.17) Daemon
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { PassThrough } from 'node:stream';
import { LspServer } from '../src/index.mjs';

function sendRpcMessage(stream, obj) {
  const json = JSON.stringify(obj);
  const buf = Buffer.from(json, 'utf8');
  stream.write(`Content-Length: ${buf.length}\r\n\r\n`);
  stream.write(buf);
}

function createRpcReader(stream) {
  let buffer = Buffer.alloc(0);
  const queue = [];
  let waitingResolve = null;

  stream.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (true) {
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) break;

      const headerText = buffer.slice(0, headerEnd).toString('ascii');
      const m = headerText.match(/Content-Length:\s*(\d+)/i);
      if (!m) {
        buffer = buffer.slice(headerEnd + 4);
        continue;
      }

      const len = parseInt(m[1], 10);
      const start = headerEnd + 4;
      if (buffer.length < start + len) break;

      const body = buffer.slice(start, start + len).toString('utf8');
      buffer = buffer.slice(start + len);
      const parsed = JSON.parse(body);

      if (waitingResolve) {
        const resolve = waitingResolve;
        waitingResolve = null;
        resolve(parsed);
      } else {
        queue.push(parsed);
      }
    }
  });

  return {
    nextMessage() {
      if (queue.length > 0) return Promise.resolve(queue.shift());
      return new Promise((resolve) => {
        waitingResolve = resolve;
      });
    }
  };
}

describe('LspServer LSP 3.17 Daemon Tests', () => {
  it('responds to initialize request with server capabilities and info', async () => {
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(inStream, outStream);
    const reader = createRpcReader(outStream);

    sendRpcMessage(inStream, {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { capabilities: {} }
    });

    const resp = await reader.nextMessage();
    assert.strictEqual(resp.id, 1);
    assert.strictEqual(resp.result.serverInfo.name, 'js-ts-vulncore-lsp');
    assert.strictEqual(resp.result.capabilities.textDocumentSync.change, 1);
    assert.deepStrictEqual(resp.result.capabilities.codeActionProvider.codeActionKinds, ['quickfix']);

    server.stop();
  });

  it('publishes diagnostics on textDocument/didOpen for vulnerable source code', async () => {
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(inStream, outStream);
    const reader = createRpcReader(outStream);

    const docUri = 'file:///workspace/test.js';
    const vulnContent = `
      function renderGreeting() {
        document.getElementById('name').innerHTML = location.search;
      }
    `;

    sendRpcMessage(inStream, {
      jsonrpc: '2.0',
      method: 'textDocument/didOpen',
      params: {
        textDocument: {
          uri: docUri,
          languageId: 'javascript',
          version: 1,
          text: vulnContent
        }
      }
    });

    const notif = await reader.nextMessage();
    assert.strictEqual(notif.method, 'textDocument/publishDiagnostics');
    assert.strictEqual(notif.params.uri, docUri);
    assert.ok(Array.isArray(notif.params.diagnostics));
    assert.ok(notif.params.diagnostics.length > 0);

    const diag = notif.params.diagnostics[0];
    assert.strictEqual(diag.code, 'JS-SEC-002');
    assert.strictEqual(diag.source, 'js-ts-vulncore');
    assert.strictEqual(diag.severity, 1); // Error
    assert.ok(diag.range.start.line >= 0);
    assert.ok(diag.range.start.character >= 0);

    server.stop();
  });

  it('serves quick-fix code actions for detected vulnerabilities with WorkspaceEdit', async () => {
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(inStream, outStream);
    const reader = createRpcReader(outStream);

    const docUri = 'file:///workspace/test_action.js';
    const vulnContent = `document.getElementById('greeting').innerHTML = location.search;`;

    // 1. Open document
    sendRpcMessage(inStream, {
      jsonrpc: '2.0',
      method: 'textDocument/didOpen',
      params: {
        textDocument: {
          uri: docUri,
          languageId: 'javascript',
          version: 1,
          text: vulnContent
        }
      }
    });
    // Consume publishDiagnostics
    await reader.nextMessage();

    // 2. Request code actions
    sendRpcMessage(inStream, {
      jsonrpc: '2.0',
      id: 2,
      method: 'textDocument/codeAction',
      params: {
        textDocument: { uri: docUri },
        range: {
          start: { line: 0, character: 0 },
          end: { line: 0, character: 60 }
        },
        context: { diagnostics: [] }
      }
    });

    const actionResp = await reader.nextMessage();
    assert.strictEqual(actionResp.id, 2);
    assert.ok(Array.isArray(actionResp.result));
    assert.ok(actionResp.result.length > 0);

    const action = actionResp.result[0];
    assert.strictEqual(action.kind, 'quickfix');
    assert.strictEqual(action.isPreferred, true);
    assert.ok(action.title.includes('textContent'));

    const editChanges = action.edit.changes[docUri];
    assert.ok(Array.isArray(editChanges));
    assert.ok(editChanges[0].newText.includes('.textContent ='));

    server.stop();
  });

  it('handles shutdown and returns null', async () => {
    const inStream = new PassThrough();
    const outStream = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(inStream, outStream);
    const reader = createRpcReader(outStream);

    sendRpcMessage(inStream, {
      jsonrpc: '2.0',
      id: 99,
      method: 'shutdown'
    });

    const resp = await reader.nextMessage();
    assert.strictEqual(resp.id, 99);
    assert.strictEqual(resp.result, null);
    assert.strictEqual(server.isShutdown, true);

    server.stop();
  });
});
