// Role: RFC 6455 Native WebSocket & Server-Sent Events (SSE) Telemetry Event Bus
// Flow: HTTP Server Upgrade Handler -> RFC 6455 Handshake & Framing -> Event Broadcasting -> Zero-Zombie Teardown
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; safe masked decoding & unmasked encoding

import http from 'node:http';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

const WS_MAGIC_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

/**
 * Encodes a text or binary payload into an RFC 6455 unmasked server-to-client frame.
 * @param {string|Buffer} payload
 * @param {number} [opcode=0x1] - 0x1 for text, 0x2 for binary, 0x8 for close, 0x9 for ping, 0xA for pong
 * @returns {Buffer}
 */
export function encodeWebSocketFrame(payload, opcode = 0x1) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const len = buf.length;
  let header;

  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 0xffff) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  return Buffer.concat([header, buf]);
}

/**
 * Parses an incoming RFC 6455 client-to-server frame (which must be masked).
 * Returns array of parsed frames and remaining unconsumed buffer.
 * @param {Buffer} buffer
 * @returns {{ frames: Array<{ opcode: number, payload: Buffer, text?: string }>, rest: Buffer }}
 */
export function parseWebSocketFrames(buffer) {
  const frames = [];
  let offset = 0;

  while (offset + 2 <= buffer.length) {
    const b0 = buffer[offset];
    const b1 = buffer[offset + 1];
    const opcode = b0 & 0x0f;
    const isMasked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let headerLen = 2;

    if (payloadLen === 126) {
      if (offset + 4 > buffer.length) break;
      payloadLen = buffer.readUInt16BE(offset + 2);
      headerLen = 4;
    } else if (payloadLen === 127) {
      if (offset + 10 > buffer.length) break;
      payloadLen = Number(buffer.readBigUInt64BE(offset + 2));
      headerLen = 10;
    }

    const maskLen = isMasked ? 4 : 0;
    const totalFrameLen = headerLen + maskLen + payloadLen;

    if (offset + totalFrameLen > buffer.length) {
      break; // Incomplete frame, wait for more data
    }

    let maskKey = null;
    if (isMasked) {
      maskKey = buffer.subarray(offset + headerLen, offset + headerLen + 4);
    }

    const rawPayload = buffer.subarray(
      offset + headerLen + maskLen,
      offset + headerLen + maskLen + payloadLen
    );

    const payload = Buffer.alloc(payloadLen);
    if (isMasked && maskKey) {
      for (let i = 0; i < payloadLen; i++) {
        payload[i] = rawPayload[i] ^ maskKey[i % 4];
      }
    } else {
      rawPayload.copy(payload);
    }

    let text;
    if (opcode === 0x1) {
      try {
        text = payload.toString('utf8');
      } catch {}
    }

    frames.push({ opcode, payload, text });
    offset += totalFrameLen;
  }

  return {
    frames,
    rest: buffer.subarray(offset)
  };
}

/**
 * Computes Sec-WebSocket-Accept response header value.
 * @param {string} secWebSocketKey
 * @returns {string}
 */
export function computeWebSocketAccept(secWebSocketKey) {
  return crypto
    .createHash('sha1')
    .update((secWebSocketKey || '').trim() + WS_MAGIC_GUID)
    .digest('base64');
}

/**
 * High-performance, zero-dependency WebSocket & SSE Telemetry Event Bus.
 */
export class WebSocketTelemetryServer extends EventEmitter {
  constructor(options = {}) {
    super();
    this.options = options;
    this.server = options.server || null;
    this.ownsServer = !options.server;
    this.port = options.port || 0;
    this.host = options.host || '127.0.0.1';
    this.path = options.path || '/ws';
    this.ssePath = options.ssePath || '/events';

    this.wsClients = new Set();
    this.sseClients = new Set();
    this.eventHistory = [];
    this.maxHistory = options.maxHistory || 200;
    this.isClosed = false;

    if (this.server) {
      this._attach(this.server);
    }
  }

  /**
   * Attaches WebSocket upgrade & SSE handlers to an existing http.Server.
   * @param {http.Server} server
   */
  _attach(server) {
    this.server = server;

    // Handle WebSocket upgrade
    server.on('upgrade', (req, socket, head) => {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      if (url.pathname !== this.path) {
        socket.destroy();
        return;
      }

      const key = req.headers['sec-websocket-key'];
      if (!key) {
        socket.destroy();
        return;
      }

      const accept = computeWebSocketAccept(key);
      const responseHeaders = [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        '\r\n'
      ];

      socket.write(responseHeaders.join('\r\n'));

      const client = {
        socket,
        buffer: Buffer.alloc(0),
        id: crypto.randomUUID(),
        remoteAddress: socket.remoteAddress,
        connectedAt: Date.now()
      };

      this.wsClients.add(client);
      this.emit('client:connect', { id: client.id, type: 'websocket' });

      // If initial head bytes exist, process them
      if (head && head.length > 0) {
        client.buffer = Buffer.concat([client.buffer, head]);
        this._processClientBuffer(client);
      }

      socket.on('data', (chunk) => {
        client.buffer = Buffer.concat([client.buffer, chunk]);
        this._processClientBuffer(client);
      });

      socket.on('error', (err) => {
        this.emit('client:error', { id: client.id, error: err });
        this._removeWsClient(client);
      });

      socket.on('close', () => {
        this._removeWsClient(client);
      });
    });

    // Handle SSE route on normal HTTP request
    server.on('request', (req, res) => {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      if (url.pathname === this.ssePath && req.method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache, no-transform',
          'Connection': 'keep-alive',
          'Access-Control-Allow-Origin': '*'
        });

        const sseClient = {
          id: crypto.randomUUID(),
          res,
          connectedAt: Date.now()
        };

        this.sseClients.add(sseClient);
        this.emit('client:connect', { id: sseClient.id, type: 'sse' });

        // Send handshake event
        res.write(`event: connected\ndata: ${JSON.stringify({ clientId: sseClient.id, time: Date.now() })}\n\n`);

        // Send recent event history to catch up
        for (const item of this.eventHistory) {
          res.write(`event: ${item.event}\ndata: ${JSON.stringify(item.data)}\n\n`);
        }

        req.on('close', () => {
          this.sseClients.delete(sseClient);
          this.emit('client:disconnect', { id: sseClient.id, type: 'sse' });
        });
      }
    });
  }

  _processClientBuffer(client) {
    const { frames, rest } = parseWebSocketFrames(client.buffer);
    client.buffer = rest;

    for (const frame of frames) {
      if (frame.opcode === 0x1) {
        // Text message
        try {
          const parsed = JSON.parse(frame.text);
          this.emit('message', { client: client.id, data: parsed, text: frame.text });
        } catch {
          this.emit('message', { client: client.id, text: frame.text });
        }
      } else if (frame.opcode === 0x8) {
        // Close frame
        const closeFrame = encodeWebSocketFrame(frame.payload, 0x8);
        try {
          client.socket.write(closeFrame);
        } catch {}
        client.socket.end();
        this._removeWsClient(client);
      } else if (frame.opcode === 0x9) {
        // Ping frame -> reply with Pong
        const pong = encodeWebSocketFrame(frame.payload, 0xa);
        try {
          client.socket.write(pong);
        } catch {}
      }
    }
  }

  _removeWsClient(client) {
    if (this.wsClients.has(client)) {
      this.wsClients.delete(client);
      try {
        client.socket.destroy();
      } catch {}
      this.emit('client:disconnect', { id: client.id, type: 'websocket' });
    }
  }

  /**
   * Starts the standalone HTTP server if none was passed.
   * @param {number} [port]
   * @param {string} [host]
   * @returns {Promise<{ port: number, host: string, url: string }>}
   */
  async listen(port = this.port, host = this.host) {
    if (this.server && !this.ownsServer) {
      const addr = this.server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      return { port: actualPort, host, url: `ws://${host}:${actualPort}${this.path}` };
    }

    return new Promise((resolve, reject) => {
      this.server = http.createServer();
      this._attach(this.server);

      this.server.listen(port, host, () => {
        const addr = this.server.address();
        this.port = typeof addr === 'object' && addr ? addr.port : port;
        this.host = host;
        resolve({
          port: this.port,
          host: this.host,
          url: `ws://${this.host}:${this.port}${this.path}`,
          sseUrl: `http://${this.host}:${this.port}${this.ssePath}`
        });
      });

      this.server.on('error', reject);
    });
  }

  /**
   * Broadcasts a telemetry event to all connected WebSocket & SSE clients.
   * @param {string} event - Event name (e.g., 'scan:start', 'file:scanned', 'finding:discovered')
   * @param {object} data - Event payload
   */
  broadcast(event, data = {}) {
    if (this.isClosed) return;

    const record = {
      event,
      data: {
        ...data,
        timestamp: data.timestamp || Date.now()
      }
    };

    this.eventHistory.push(record);
    if (this.eventHistory.length > this.maxHistory) {
      this.eventHistory.shift();
    }

    const jsonPayload = JSON.stringify(record);

    // 1. Broadcast to WebSockets
    if (this.wsClients.size > 0) {
      const frame = encodeWebSocketFrame(jsonPayload, 0x1);
      for (const client of this.wsClients) {
        try {
          client.socket.write(frame);
        } catch {
          this._removeWsClient(client);
        }
      }
    }

    // 2. Broadcast to SSE clients
    if (this.sseClients.size > 0) {
      const sseMsg = `event: ${event}\ndata: ${JSON.stringify(record.data)}\n\n`;
      for (const client of this.sseClients) {
        try {
          client.res.write(sseMsg);
        } catch {
          this.sseClients.delete(client);
        }
      }
    }

    this.emit('broadcast', record);
  }

  /**
   * Returns connection counts and telemetry health.
   */
  getStats() {
    return {
      wsClients: this.wsClients.size,
      sseClients: this.sseClients.size,
      totalClients: this.wsClients.size + this.sseClients.size,
      eventsBuffered: this.eventHistory.length,
      isClosed: this.isClosed
    };
  }

  /**
   * Cleanly closes all client sockets and stops the underlying server if owned.
   */
  async close() {
    this.isClosed = true;

    // Close all WS clients with 1000 Normal Closure
    const closeFrame = encodeWebSocketFrame(Buffer.from([0x03, 0xe8]), 0x8);
    for (const client of this.wsClients) {
      try {
        client.socket.write(closeFrame);
        client.socket.end();
      } catch {}
    }
    this.wsClients.clear();

    // Close all SSE clients
    for (const client of this.sseClients) {
      try {
        client.res.end();
      } catch {}
    }
    this.sseClients.clear();

    if (this.server && this.ownsServer) {
      return new Promise((resolve) => {
        this.server.close(() => resolve());
      });
    }
  }
}
