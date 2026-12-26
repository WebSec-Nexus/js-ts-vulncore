// Role: Unit & Integration Test Suite for Neuromorphic Cyber-Physical Digital Twin
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  TwinStabilityState,
  ContainmentAction,
  SyscallCategory,
  DigitalTwinStateVector,
  CyberPhysicalTwinReceipt,
  CyberPhysicalTwinEngine,
  computeCategoryEntropy,
  computeSha256
} from '../src/twin/cyber_physical_twin.mjs';

test('Neuromorphic Cyber-Physical Digital Twin Suite', async (t) => {
  await t.test('DigitalTwinStateVector vector arithmetic and clamping', () => {
    const v1 = new DigitalTwinStateVector({
      heapStress: 0.5,
      fragmentationIndex: 0.2,
      syscallEntropy: 0.3,
      taintDensity: 0.1,
      mutationRate: 0.05,
      anomalyScore: 0.15
    });

    const arr = v1.toArray();
    assert.equal(arr.length, 6);
    assert.equal(arr[0], 0.5);

    const v2 = v1.clone();
    assert.equal(v1.distanceTo(v2), 0.0);

    const blended = v1.blend(new DigitalTwinStateVector({ heapStress: 1.0 }), 0.5);
    assert.ok(Math.abs(blended.heapStress - 0.75) < 1e-6);
  });

  await t.test('Shannon entropy calculation over syscall sequences', () => {
    const uniformSyscalls = ['read', 'write', 'openat', 'mprotect'];
    const ent1 = computeCategoryEntropy(uniformSyscalls);
    assert.ok(ent1 >= 0.45);

    const degenerateSyscalls = ['read', 'read', 'read', 'read'];
    const ent2 = computeCategoryEntropy(degenerateSyscalls);
    assert.equal(ent2, 0.0);
  });

  await t.test('Engine models stable nominal process execution', () => {
    const engine = new CyberPhysicalTwinEngine({ twinId: 'twin-test-01', targetProcessId: 'node-proc-1' });

    // Ingest nominal healthy telemetry
    for (let i = 0; i < 5; i++) {
      engine.ingestTelemetry({
        heapUsed: 50 * 1024 * 1024,
        heapTotal: 500 * 1024 * 1024,
        syscalls: ['read', 'write', 'openat'],
        astMutations: 0,
        taintedNodes: 1,
        totalNodes: 100
      });
    }

    const state = engine.getStabilityState();
    assert.ok(state === TwinStabilityState.STABLE || state === TwinStabilityState.MARGINAL_DRIFT);
    assert.ok(engine.lyapunovExponent < 0.25);
    assert.ok(!engine.containments.includes(ContainmentAction.ISOLATE_PROCESS));
  });

  await t.test('Engine detects anomalous divergence and triggers automated containment', () => {
    const engine = new CyberPhysicalTwinEngine({ twinId: 'twin-anomaly-01' });

    // Ingest high-risk attack telemetry: heap exhaustion, execve/mprotect syscall bursts, massive AST mutations
    for (let i = 0; i < 8; i++) {
      engine.ingestTelemetry({
        heapUsed: 490 * 1024 * 1024,
        heapTotal: 500 * 1024 * 1024,
        syscalls: ['execve', 'mprotect', 'clone', 'connect'],
        astMutations: 9,
        taintedNodes: 85,
        totalNodes: 100
      });
    }

    const state = engine.getStabilityState();
    assert.ok(state === TwinStabilityState.DIVERGENT || state === TwinStabilityState.CRITICAL_ANOMALY);
    assert.ok(engine.lyapunovExponent > 0.25);
    assert.ok(engine.containments.length > 0);
    assert.ok(engine.containments.includes(ContainmentAction.FREEZE_TAINT_SINK));
  });

  await t.test('Receipt generation and cryptographic seal verification', () => {
    const engine = new CyberPhysicalTwinEngine();
    engine.stepSimulation(0.2);

    const receipt = engine.generateSnapshotReceipt();
    assert.ok(receipt);
    assert.ok(receipt.receiptId.startsWith('twin-rec-'));
    assert.equal(receipt.verifyIntegrity(), true);

    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('Cyber-Physical Digital Twin'));
    assert.ok(summary.includes('Lyapunov Exponent:'));

    // Verify tamper detection
    receipt.epochStep = 99999;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
