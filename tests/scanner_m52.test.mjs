// Role: Milestone 5.2 SDK Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createScanner,
  QkdStatus,
  TelemetrySecurityLevel,
  TwinStabilityState,
  RollupStatus
} from '../src/index.mjs';

test('JsTsScanner Milestone 5.2 SDK Integration Suite', async (t) => {
  await t.test('Scanner executes QKD telemetry simulation and encryption', () => {
    const scanner = createScanner();
    const telemetryPayload = {
      auditTimestamp: '2026-11-11T12:00:00Z',
      nodeCount: 15,
      zeroDaysNeutralized: 1
    };

    const { receipt, distilledKey } = scanner.simulateQkdTelemetry(telemetryPayload, {
      pulseCount: 256,
      noiseRate: 0.005,
      securityLevel: TelemetrySecurityLevel.AUTHENTICATED_AES_GCM
    });

    assert.ok(receipt);
    assert.equal(receipt.status, QkdStatus.SECURE_KEY_DISTRIBUTED);
    assert.ok(distilledKey instanceof Buffer);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('Scanner synchronizes cyber-physical twin state snapshot', () => {
    const scanner = createScanner();
    const snapshot = {
      heapUsed: 40 * 1024 * 1024,
      heapTotal: 400 * 1024 * 1024,
      syscalls: ['read', 'write', 'openat'],
      astMutations: 0,
      taintedNodes: 2,
      totalNodes: 120
    };

    const { twin, receipt } = scanner.syncCyberPhysicalTwin(snapshot);
    assert.ok(twin);
    assert.ok(receipt);
    assert.ok(receipt.receiptId.startsWith('twin-rec-'));
    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(typeof receipt.lyapunovExponent === 'number');
  });

  await t.test('Scanner executes blind multi-party taint rollup', () => {
    const scanner = createScanner();
    const transitionMatrix = [
      [0, 0],
      [1, 0]
    ];
    const sourceVector = [1, 0];
    const sinkLabels = ['param_source', 'sink_db'];

    const { engine, receipt, reachabilityMap } = scanner.executeBlindTaintRollup({
      transitionMatrix,
      sourceVector,
      sinkLabels
    }, { workerCount: 3, thresholdK: 2 });

    assert.ok(engine);
    assert.ok(receipt);
    assert.equal(receipt.status, RollupStatus.VERIFIED_ROLLUP);
    assert.equal(receipt.verifyIntegrity(), true);
    assert.equal(reachabilityMap['sink_db'], 'REACHABLE_TAINTED');
  });
});
