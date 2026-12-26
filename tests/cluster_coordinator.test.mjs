// Role: Unit & Integration Tests for Distributed Cluster Scan Coordinator & WebSocket Telemetry
// Flow: WebSocket Handshake & Framing -> Shard Partitioning -> Multi-Node Scanning -> Heartbeat Failover Recovery -> Zero-Zombie Shutdown
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; Node test runner

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  WebSocketTelemetryServer,
  encodeWebSocketFrame,
  parseWebSocketFrames,
  computeWebSocketAccept
} from '../src/cluster/websocket_telemetry.mjs';
import {
  ClusterScanCoordinator,
  ClusterWorkerNode
} from '../src/cluster/cluster_coordinator.mjs';
import { JsTsScanner } from '../src/index.mjs';

describe('WebSocketTelemetryServer Lifecycle & RFC 6455 Protocol', () => {
  let wsServer;
  let port;

  before(async () => {
    wsServer = new WebSocketTelemetryServer();
    const info = await wsServer.listen(0, '127.0.0.1');
    port = info.port;
  });

  after(async () => {
    await wsServer.close();
  });

  test('computes RFC 6455 Sec-WebSocket-Accept correctly', () => {
    const key = 'dGhlIHNhbXBsZSBub25jZQ==';
    const accept = computeWebSocketAccept(key);
    assert.equal(accept, 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=');
  });

  test('encodes and parses WebSocket text frames accurately', () => {
    const originalText = JSON.stringify({ hello: 'world', count: 42 });
    const encoded = encodeWebSocketFrame(originalText, 0x1);

    // Simulate masked client frame from unmasked server frame
    const maskKey = Buffer.from([0x12, 0x34, 0x56, 0x78]);
    const payloadBuf = Buffer.from(originalText, 'utf8');
    const maskedPayload = Buffer.alloc(payloadBuf.length);
    for (let i = 0; i < payloadBuf.length; i++) {
      maskedPayload[i] = payloadBuf[i] ^ maskKey[i % 4];
    }

    const clientFrame = Buffer.concat([
      Buffer.from([0x81, 0x80 | payloadBuf.length]),
      maskKey,
      maskedPayload
    ]);

    const { frames, rest } = parseWebSocketFrames(clientFrame);
    assert.equal(frames.length, 1);
    assert.equal(frames[0].opcode, 0x1);
    assert.equal(frames[0].text, originalText);
    assert.equal(rest.length, 0);
  });

  test('handles Server-Sent Events (SSE) connections and broadcasts telemetry', async () => {
    const receivedEvents = [];

    await new Promise((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${port}/events`, (res) => {
        assert.equal(res.statusCode, 200);
        assert.equal(res.headers['content-type'], 'text/event-stream');

        res.on('data', (chunk) => {
          const str = chunk.toString();
          receivedEvents.push(str);
          if (str.includes('test_event')) {
            req.destroy();
            resolve();
          }
        });
      });

      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });

      // Broadcast an event after small delay
      setTimeout(() => {
        wsServer.broadcast('test_event', { status: 'ok', num: 999 });
      }, 50);
    });

    const combined = receivedEvents.join('');
    assert.ok(combined.includes('connected'));
    assert.ok(combined.includes('test_event'));
    assert.ok(combined.includes('"status":"ok"'));
  });

  test('handles raw RFC 6455 WebSocket client handshake and message exchange', async () => {
    const secKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = computeWebSocketAccept(secKey);

    await new Promise((resolve, reject) => {
      const socket = net.createConnection({ port, host: '127.0.0.1' }, () => {
        const handshake = [
          'GET /ws HTTP/1.1',
          'Host: 127.0.0.1',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Key: ${secKey}`,
          'Sec-WebSocket-Version: 13',
          '\r\n'
        ].join('\r\n');

        socket.write(handshake);
      });

      let handshakeDone = false;
      socket.on('data', (chunk) => {
        if (!handshakeDone) {
          const resStr = chunk.toString();
          assert.ok(resStr.includes('101 Switching Protocols'));
          assert.ok(resStr.includes(`Sec-WebSocket-Accept: ${expectedAccept}`));
          handshakeDone = true;

          // Now send a masked Ping frame (0x89)
          const mask = Buffer.from([0x01, 0x02, 0x03, 0x04]);
          const pingPayload = Buffer.from('ping-payload');
          const masked = Buffer.alloc(pingPayload.length);
          for (let i = 0; i < pingPayload.length; i++) masked[i] = pingPayload[i] ^ mask[i % 4];

          const pingFrame = Buffer.concat([
            Buffer.from([0x89, 0x80 | pingPayload.length]),
            mask,
            masked
          ]);
          socket.write(pingFrame);
        } else {
          // If Pong frame received (opcode 0xA = 0x8A = 138)
          if (chunk[0] === 0x8a) {
            socket.removeAllListeners('data');
            socket.end();
            resolve();
          }
        }
      });

      socket.on('error', reject);
    });
  });
});

describe('ClusterScanCoordinator Sharding & Distributed Execution', () => {
  const fixturesDir = path.resolve('tests/fixtures/vulnerable');

  test('creates balanced FileShards with file count and byte totals', () => {
    const coordinator = new ClusterScanCoordinator({ shardSize: 3 });
    const dummyFiles = [
      path.resolve('tests/fixtures/vulnerable/01_prototype_pollution.js'),
      path.resolve('tests/fixtures/vulnerable/02_dom_xss.js'),
      path.resolve('tests/fixtures/vulnerable/03_command_injection.js'),
      path.resolve('tests/fixtures/vulnerable/04_redos.js'),
      path.resolve('tests/fixtures/vulnerable/05_path_traversal.js'),
      path.resolve('tests/fixtures/vulnerable/06_ssrf.js'),
      path.resolve('tests/fixtures/vulnerable/07_nosql_injection.js')
    ];

    const shards = coordinator.createShards(dummyFiles, 3);
    assert.equal(shards.length, 3);
    assert.equal(shards[0].files.length, 3);
    assert.equal(shards[1].files.length, 3);
    assert.equal(shards[2].files.length, 1);
    assert.ok(shards[0].totalBytes > 0);
  });

  test('executes distributed scan across multiple registered worker nodes', async () => {
    const coordinator = new ClusterScanCoordinator({
      shardSize: 4
    });

    // Register 2 worker nodes
    coordinator.registerNode({ nodeId: 'worker-node-1', concurrency: 2 });
    coordinator.registerNode({ nodeId: 'worker-node-2', concurrency: 2 });

    const result = await coordinator.scan(fixturesDir);

    assert.ok(result.summary.totalFiles >= 12);
    assert.ok(result.summary.totalShards >= 3);
    assert.equal(result.summary.failedShards, 0);
    assert.ok(result.findings.length >= 12);

    // Verify findings equivalence with standard single-thread scanner
    const scanner = new JsTsScanner();
    const standardRes = scanner.scanDirectory(fixturesDir);

    assert.equal(result.findings.length, standardRes.sastFindings.length);

    await coordinator.shutdown();
  });

  test('dynamically reassigns shards upon simulated node failure (Heartbeat Fault-Tolerance)', async () => {
    const coordinator = new ClusterScanCoordinator({
      shardSize: 2,
      heartbeatIntervalMs: 100,
      heartbeatTimeoutMs: 250,
      failoverThresholdMs: 400
    });

    let simulatedFailNodeFired = false;
    let reassignedEventFired = false;

    coordinator.on('shard:reassigned', (ev) => {
      reassignedEventFired = true;
    });

    // Node 1: Unreliable node that hangs/fails on first shard
    const failingNode = new ClusterWorkerNode({
      nodeId: 'failing-node',
      handler: async (shard) => {
        if (!simulatedFailNodeFired) {
          simulatedFailNodeFired = true;
          // Stop sending heartbeats and simulate hang/silent crash
          failingNode.lastHeartbeat = Date.now() - 1000; // Artificially age heartbeat
          await new Promise((r) => setTimeout(r, 800));
          return [];
        }
        return [];
      }
    });

    // Node 2: Healthy reliable node
    const healthyNode = new ClusterWorkerNode({
      nodeId: 'healthy-node',
      concurrency: 2
    });

    coordinator.registerNode(failingNode);
    coordinator.registerNode(healthyNode);

    const testFiles = [
      path.resolve('tests/fixtures/vulnerable/01_prototype_pollution.js'),
      path.resolve('tests/fixtures/vulnerable/02_dom_xss.js'),
      path.resolve('tests/fixtures/vulnerable/03_command_injection.js'),
      path.resolve('tests/fixtures/vulnerable/04_redos.js')
    ];

    const result = await coordinator.scan(testFiles, { shardSize: 2 });

    assert.ok(simulatedFailNodeFired, 'Failing node must have triggered');
    assert.ok(reassignedEventFired, 'Shard must have been reassigned upon node failure');
    assert.ok(result.findings.length >= 4, 'All findings must be recovered despite node failure');

    await coordinator.shutdown();
  });
});
