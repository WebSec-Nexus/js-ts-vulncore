// Role: Unit and Integration Test Suite for LSP 3.17 Daemon
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { PassThrough } from 'node:stream';
import { LspServer } from '../src/lsp/lsp_server.mjs';

/**
 * Test helper simulating an LSP client communicating over duplex streams.
 */
class LspTestClient {
  constructor(serverOutStream, serverInStream) {
    this.inStream = serverOutStream;
    this.outStream = serverInStream;
    this.received = [];
    this.waiters = [];
    this.buffer = Buffer.alloc(0);

    this.inStream.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.processBuffer();
    });
  }

  processBuffer() {
    while (true) {
      const headerEnd = this.buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) break;

      const headerText = this.buffer.slice(0, headerEnd).toString('ascii');
      const lengthMatch = headerText.match(/Content-Length:\s*(\d+)/i);
      if (!lengthMatch) {
        this.buffer = this.buffer.slice(headerEnd + 4);
        continue;
      }

      const contentLength = parseInt(lengthMatch[1], 10);
      const bodyStart = headerEnd + 4;
      const totalMessageLength = bodyStart + contentLength;

      if (this.buffer.length < totalMessageLength) {
        break; // Await full body
      }

      const bodyBuf = this.buffer.slice(bodyStart, totalMessageLength);
      this.buffer = this.buffer.slice(totalMessageLength);

      const parsed = JSON.parse(bodyBuf.toString('utf8'));
      this.received.push(parsed);

      if (this.waiters.length > 0) {
        const waiter = this.waiters.shift();
        waiter(parsed);
      }
    }
  }

  send(msg) {
    const jsonStr = JSON.stringify(msg);
    const bodyBuf = Buffer.from(jsonStr, 'utf8');
    const headerStr = `Content-Length: ${bodyBuf.length}\r\n\r\n`;
    this.outStream.write(headerStr);
    this.outStream.write(bodyBuf);
  }

  sendRaw(str) {
    this.outStream.write(str);
  }

  async waitForMessage(predicate = () => true, timeoutMs = 2000) {
    const existingIdx = this.received.findIndex(predicate);
    if (existingIdx !== -1) {
      return this.received.splice(existingIdx, 1)[0];
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error('Timeout waiting for LSP message from server'));
      }, timeoutMs);

      const check = (msg) => {
        if (predicate(msg)) {
          clearTimeout(timer);
          const i = this.received.indexOf(msg);
          if (i !== -1) this.received.splice(i, 1);
          resolve(msg);
        } else {
          this.waiters.push(check);
        }
      };
      this.waiters.push(check);
    });
  }
}

describe('LSP Daemon - JSON-RPC 2.0 Message Framing', () => {
  it('correctly parses messages with Content-Length header and frames outgoing payloads', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    // Send initialize
    client.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { processId: 100, rootUri: 'file:///workspace' }
    });

    const response = await client.waitForMessage((m) => m.id === 1);
    assert.strictEqual(response.jsonrpc, '2.0');
    assert.strictEqual(response.id, 1);
    assert.ok(response.result, 'Should have result payload');
    assert.ok(response.result.capabilities, 'Should advertise capabilities');

    server.stop();
  });

  it('handles fragmented streaming chunks across buffer boundaries', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    const messageObj = {
      jsonrpc: '2.0',
      id: 99,
      method: 'initialize',
      params: {}
    };
    const bodyStr = JSON.stringify(messageObj);
    const fullPayload = `Content-Length: ${Buffer.byteLength(bodyStr)}\r\n\r\n${bodyStr}`;

    // Fragment into small 5-byte chunks
    for (let i = 0; i < fullPayload.length; i += 5) {
      client.sendRaw(fullPayload.slice(i, i + 5));
    }

    const response = await client.waitForMessage((m) => m.id === 99);
    assert.strictEqual(response.id, 99);
    assert.strictEqual(response.result.serverInfo.name, 'js-ts-vulncore-lsp');

    server.stop();
  });

  it('handles multiple concatenated messages delivered in a single buffer chunk', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    const msg1 = { jsonrpc: '2.0', id: 101, method: 'initialize', params: {} };
    const msg2 = { jsonrpc: '2.0', id: 102, method: 'shutdown', params: {} };

    const body1 = JSON.stringify(msg1);
    const body2 = JSON.stringify(msg2);
    const batch = `Content-Length: ${Buffer.byteLength(body1)}\r\n\r\n${body1}Content-Length: ${Buffer.byteLength(body2)}\r\n\r\n${body2}`;

    client.sendRaw(batch);

    const res1 = await client.waitForMessage((m) => m.id === 101);
    const res2 = await client.waitForMessage((m) => m.id === 102);

    assert.strictEqual(res1.id, 101);
    assert.strictEqual(res2.id, 102);
    assert.strictEqual(res2.result, null);

    server.stop();
  });
});

describe('LSP Daemon - Lifecycle Management', () => {
  it('implements full initialize -> initialized -> shutdown -> exit protocol lifecycle', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    // 1. Initialize
    client.send({
      jsonrpc: '2.0',
      id: 10,
      method: 'initialize',
      params: {
        rootUri: 'file:///workspace',
        capabilities: {}
      }
    });

    const initRes = await client.waitForMessage((m) => m.id === 10);
    assert.strictEqual(initRes.id, 10);
    assert.strictEqual(initRes.result.capabilities.textDocumentSync.change, 1);
    assert.strictEqual(initRes.result.capabilities.codeActionProvider.codeActionKinds[0], 'quickfix');

    // 2. Initialized notification
    client.send({
      jsonrpc: '2.0',
      method: 'initialized',
      params: {}
    });

    // 3. Shutdown request
    assert.strictEqual(server.isShutdown, false);
    client.send({
      jsonrpc: '2.0',
      id: 11,
      method: 'shutdown',
      params: null
    });

    const shutdownRes = await client.waitForMessage((m) => m.id === 11);
    assert.strictEqual(shutdownRes.id, 11);
    assert.strictEqual(shutdownRes.result, null);
    assert.strictEqual(server.isShutdown, true);

    // 4. Exit notification
    client.send({
      jsonrpc: '2.0',
      method: 'exit',
      params: null
    });

    server.stop();
  });
});

describe('LSP Daemon - Diagnostics & CodeAction QuickFixes', () => {
  it('publishes diagnostics for vulnerable code on textDocument/didOpen', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    const docUri = 'file:///workspace/xss_sample.js';
    const vulnContent = `
function renderGreeting() {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');
  document.getElementById('greeting').innerHTML = 'Hello ' + name;
}
`;

    client.send({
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

    const diagMsg = await client.waitForMessage(
      (m) => m.method === 'textDocument/publishDiagnostics' && m.params.uri === docUri
    );

    assert.ok(diagMsg, 'Should receive publishDiagnostics notification');
    assert.strictEqual(diagMsg.params.uri, docUri);
    assert.ok(diagMsg.params.diagnostics.length > 0, 'Should contain security diagnostics');

    const domXssDiag = diagMsg.params.diagnostics.find((d) => d.code === 'JS-SEC-002');
    assert.ok(domXssDiag, 'Should include JS-SEC-002 DOM XSS diagnostic');
    assert.strictEqual(domXssDiag.severity, 1, 'CRITICAL/HIGH severity should map to LSP severity 1 (Error)');
    assert.strictEqual(domXssDiag.source, 'js-ts-vulncore');
    assert.ok(domXssDiag.range.start.line >= 0);

    server.stop();
  });

  it('provides quickfix code actions for detected vulnerabilities on textDocument/codeAction', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    const docUri = 'file:///workspace/vuln.js';
    const vulnContent = `
function renderGreeting() {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');
  document.getElementById('greeting').innerHTML = 'Hello ' + name;
}
`;

    // Open document first so server stores text
    client.send({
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

    await client.waitForMessage((m) => m.method === 'textDocument/publishDiagnostics');

    // Request code actions
    client.send({
      jsonrpc: '2.0',
      id: 50,
      method: 'textDocument/codeAction',
      params: {
        textDocument: { uri: docUri },
        range: {
          start: { line: 4, character: 0 },
          end: { line: 6, character: 0 }
        },
        context: {
          diagnostics: [{ code: 'JS-SEC-002', source: 'js-ts-vulncore' }]
        }
      }
    });

    const actionRes = await client.waitForMessage((m) => m.id === 50);
    assert.strictEqual(actionRes.id, 50);
    assert.ok(Array.isArray(actionRes.result), 'Result should be an array of CodeActions');
    assert.ok(actionRes.result.length > 0, 'Should provide at least 1 CodeAction');

    const quickfix = actionRes.result[0];
    assert.strictEqual(quickfix.kind, 'quickfix');
    assert.ok(quickfix.title.includes('JS-SEC-002') || quickfix.title.includes('innerHTML'));
    assert.ok(quickfix.edit.changes[docUri], 'Should include text edits for target document');

    const textEdit = quickfix.edit.changes[docUri][0];
    assert.ok(textEdit.newText.includes('.textContent ='), 'TextEdit should replace innerHTML with textContent');

    server.stop();
  });

  it('clears diagnostics when document is closed on textDocument/didClose', async () => {
    const clientToServer = new PassThrough();
    const serverToClient = new PassThrough();
    const server = new LspServer({ testMode: true });
    server.start(clientToServer, serverToClient);
    const client = new LspTestClient(serverToClient, clientToServer);

    const docUri = 'file:///workspace/temp.js';
    client.send({
      jsonrpc: '2.0',
      method: 'textDocument/didOpen',
      params: {
        textDocument: {
          uri: docUri,
          languageId: 'javascript',
          version: 1,
          text: 'eval(userInput);'
        }
      }
    });

    // Await open diagnostics
    await client.waitForMessage((m) => m.method === 'textDocument/publishDiagnostics');
    assert.strictEqual(server.documents.has(docUri), true);

    // Close document
    client.send({
      jsonrpc: '2.0',
      method: 'textDocument/didClose',
      params: {
        textDocument: { uri: docUri }
      }
    });

    const closeDiagMsg = await client.waitForMessage(
      (m) => m.method === 'textDocument/publishDiagnostics' && m.params.uri === docUri
    );

    assert.strictEqual(closeDiagMsg.params.uri, docUri);
    assert.deepStrictEqual(closeDiagMsg.params.diagnostics, [], 'Diagnostics array must be empty on close');
    assert.strictEqual(server.documents.has(docUri), false, 'Document must be removed from server memory');

    server.stop();
  });
});
