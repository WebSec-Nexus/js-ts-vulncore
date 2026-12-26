// Role: Language Server Protocol (LSP 3.17) Daemon for js-ts-vulncore
// Flow: JSON-RPC 2.0 Framing -> LSP Event Dispatcher (didOpen/Change/Save) -> SAST Diagnostics & QuickFix CodeActions
// Invariant: LSP 3.17 specification compliant; zero external runtime dependencies; pure ESM; 0-based coordinates

import { fileURLToPath } from 'node:url';
import { JsTsScanner } from '../index.mjs';
import { DiffGenerator } from '../remediation/diff_generator.mjs';

export class LspServer {
  constructor(options = {}) {
    this.options = options;
    this.testMode = Boolean(options.testMode);
    this.scanner = options.scanner || new JsTsScanner(options);
    this.diffGenerator = options.diffGenerator || new DiffGenerator();
    this.documents = new Map(); // uri -> string
    this.isShutdown = false;
    this.inStream = null;
    this.outStream = null;
    this.buffer = Buffer.alloc(0);
    this._dataListener = null;
  }

  /**
   * Starts the LSP server attached to readable and writable streams (typically stdin/stdout).
   */
  start(inStream = process.stdin, outStream = process.stdout) {
    this.inStream = inStream;
    this.outStream = outStream;

    this._dataListener = (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.processIncomingBuffer();
    };

    this.inStream.on('data', this._dataListener);
  }

  /**
   * Detaches stream listeners and stops the server.
   */
  stop() {
    if (this.inStream && this._dataListener) {
      this.inStream.removeListener('data', this._dataListener);
      this._dataListener = null;
    }
    this.buffer = Buffer.alloc(0);
    this.documents.clear();
  }

  processIncomingBuffer() {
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
        // Need more data from stream
        break;
      }

      const bodyBuf = this.buffer.slice(bodyStart, totalMessageLength);
      this.buffer = this.buffer.slice(totalMessageLength);

      const bodyStr = bodyBuf.toString('utf8');
      try {
        const message = JSON.parse(bodyStr);
        this.handleMessage(message);
      } catch (err) {
        this.sendError(null, -32700, 'JSON parse error');
      }
    }
  }

  handleMessage(msg) {
    if (!msg || typeof msg !== 'object') return;

    // Requests have an 'id', notifications do not
    if (msg.id !== undefined && msg.id !== null) {
      this.handleRequest(msg);
    } else if (msg.method) {
      this.handleNotification(msg);
    }
  }

  handleRequest(req) {
    const { id, method, params } = req;

    switch (method) {
      case 'initialize': {
        this.sendResult(id, {
          capabilities: {
            textDocumentSync: {
              openClose: true,
              change: 1, // Full document sync
              save: { includeText: true }
            },
            codeActionProvider: {
              codeActionKinds: ['quickfix']
            }
          },
          serverInfo: {
            name: 'js-ts-vulncore-lsp',
            version: '1.2.0'
          }
        });
        break;
      }

      case 'textDocument/codeAction': {
        const uri = params?.textDocument?.uri;
        const range = params?.range;
        const actions = this.provideCodeActions(uri, range);
        this.sendResult(id, actions);
        break;
      }

      case 'shutdown': {
        this.isShutdown = true;
        this.sendResult(id, null);
        break;
      }

      default: {
        this.sendError(id, -32601, `Method not found: ${method}`);
        break;
      }
    }
  }

  handleNotification(notif) {
    const { method, params } = notif;

    switch (method) {
      case 'initialized': {
        // Acknowledgment received from client
        break;
      }

      case 'textDocument/didOpen': {
        const doc = params?.textDocument;
        if (doc && doc.uri) {
          this.documents.set(doc.uri, doc.text || '');
          this.validateDocument(doc.uri, doc.text || '');
        }
        break;
      }

      case 'textDocument/didChange': {
        const doc = params?.textDocument;
        const changes = params?.contentChanges || [];
        if (doc && doc.uri && changes.length > 0) {
          const text = changes[changes.length - 1].text;
          this.documents.set(doc.uri, text);
          this.validateDocument(doc.uri, text);
        }
        break;
      }

      case 'textDocument/didSave': {
        const doc = params?.textDocument;
        if (doc && doc.uri) {
          let text = params.text;
          if (text === undefined && this.documents.has(doc.uri)) {
            text = this.documents.get(doc.uri);
          }
          if (text !== undefined) {
            this.validateDocument(doc.uri, text);
          }
        }
        break;
      }

      case 'textDocument/didClose': {
        const doc = params?.textDocument;
        if (doc && doc.uri) {
          this.documents.delete(doc.uri);
          this.sendNotification('textDocument/publishDiagnostics', {
            uri: doc.uri,
            diagnostics: []
          });
        }
        break;
      }

      case 'exit': {
        this.stop();
        if (!this.testMode) {
          process.exit(this.isShutdown ? 0 : 1);
        }
        break;
      }

      default:
        break;
    }
  }

  validateDocument(uri, text) {
    const filename = this.uriToPath(uri);
    let findings = [];

    try {
      findings = this.scanner.scanCode(text, filename);
    } catch {
      findings = [];
    }

    const lines = text.split(/\r?\n/);
    const diagnostics = findings.map((f) => {
      const lineIdx = Math.max(0, (f.line || 1) - 1);
      const lineStr = lines[lineIdx] || '';
      const colIdx = Math.max(0, (f.column || 1) - 1);
      const sev = (f.severity || '').toUpperCase();
      const lspSeverity = sev === 'CRITICAL' || sev === 'HIGH' ? 1 : sev === 'MEDIUM' ? 2 : 3;

      return {
        range: {
          start: { line: lineIdx, character: colIdx },
          end: { line: lineIdx, character: Math.max(colIdx + 1, lineStr.length) }
        },
        severity: lspSeverity,
        code: f.ruleId,
        source: 'js-ts-vulncore',
        message: `[${f.ruleId}] ${f.message}${f.cweId ? ` (${f.cweId})` : ''}`,
        data: {
          finding: {
            ruleId: f.ruleId,
            line: f.line,
            column: f.column,
            severity: f.severity,
            cvssScore: f.cvssScore,
            cweId: f.cweId,
            message: f.message,
            remediation: f.remediation
          }
        }
      };
    });

    this.sendNotification('textDocument/publishDiagnostics', {
      uri,
      diagnostics
    });
  }

  provideCodeActions(uri, range) {
    if (!uri || !this.documents.has(uri)) return [];
    const text = this.documents.get(uri);
    const filename = this.uriToPath(uri);

    let findings = [];
    try {
      findings = this.scanner.scanCode(text, filename);
    } catch {
      return [];
    }

    const lines = text.split(/\r?\n/);
    const actions = [];

    for (const f of findings) {
      const fLine0 = (f.line || 1) - 1;
      if (range && range.start !== undefined && range.end !== undefined) {
        if (fLine0 < range.start.line || fLine0 > range.end.line) {
          continue;
        }
      }

      const fix = this.diffGenerator.getRemediationFixes(text, f);
      if (fix && fix.canAutoFix) {
        const startLine = fix.startLine - 1;
        const endLine = fix.endLine - 1;
        const endChar = (lines[endLine] || '').length;

        actions.push({
          title: `[js-ts-vulncore] ${fix.description || 'Remediate ' + f.ruleId}`,
          kind: 'quickfix',
          isPreferred: true,
          diagnostics: [
            {
              code: f.ruleId,
              source: 'js-ts-vulncore',
              message: f.message
            }
          ],
          edit: {
            changes: {
              [uri]: [
                {
                  range: {
                    start: { line: startLine, character: 0 },
                    end: { line: endLine, character: endChar }
                  },
                  newText: fix.replacementText
                }
              ]
            }
          }
        });
      }
    }

    return actions;
  }

  uriToPath(uri) {
    if (!uri) return 'inline.js';
    if (uri.startsWith('file://')) {
      try {
        return fileURLToPath(uri);
      } catch {
        return uri.replace(/^file:\/\//, '');
      }
    }
    return uri;
  }

  sendResult(id, result) {
    this.sendMessage({
      jsonrpc: '2.0',
      id,
      result
    });
  }

  sendError(id, code, message, data = null) {
    this.sendMessage({
      jsonrpc: '2.0',
      id,
      error: { code, message, ...(data ? { data } : {}) }
    });
  }

  sendNotification(method, params) {
    this.sendMessage({
      jsonrpc: '2.0',
      method,
      params
    });
  }

  sendMessage(payload) {
    const jsonStr = JSON.stringify(payload);
    const bodyBuf = Buffer.from(jsonStr, 'utf8');
    const headerStr = `Content-Length: ${bodyBuf.length}\r\n\r\n`;

    if (this.outStream && !this.outStream.destroyed) {
      this.outStream.write(headerStr);
      this.outStream.write(bodyBuf);
    }
  }
}
