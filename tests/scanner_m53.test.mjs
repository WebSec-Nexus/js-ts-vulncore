// Role: Milestone 5.3 SDK Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createScanner,
  AnyonModelType,
  TopologicalCharge,
  HardwareAttestationStatus,
  SideChannelSensorType,
  LiquidityPoolAction
} from '../src/index.mjs';

test('JsTsScanner Milestone 5.3 SDK Integration Suite', async (t) => {
  await t.test('Scanner executes anyon braid taint simulation', () => {
    const scanner = createScanner();
    const trace = {
      source: 'req.query.user_token',
      sink: 'crypto.createCipheriv',
      steps: [
        { op: 'braid', left: 1, desc: 'PayloadDestructuring' },
        { op: 'braid', left: 2, desc: 'KeyDerivationFunction' },
        { op: 'reverse', left: 1, desc: 'LocalMemoryScramble' }
      ]
    };

    const { register, receipt } = scanner.simulateAnyonBraidTaint(trace);
    assert.ok(register);
    assert.ok(receipt);
    assert.equal(receipt.isTainted, true);
    assert.equal(receipt.verifyIntegrity(), true);
    assert.equal(receipt.measuredCharge, TopologicalCharge.NON_ABELIAN_TAU);
  });

  await t.test('Scanner executes host hardware MEMS side-channel attestation', () => {
    const scanner = createScanner();
    const trainingTraces = [
      [100, 102, 101, 100],
      [101, 100, 102, 101],
      [99, 101, 100, 100]
    ];
    const samples = [
      {
        sensorType: SideChannelSensorType.POWER_DIFFERENTIAL,
        trace: [100.1, 100.3, 101.0, 100.2]
      },
      {
        sensorType: SideChannelSensorType.POWER_DIFFERENTIAL,
        trace: [100.2, 100.1, 100.9, 100.0]
      }
    ];

    const { bridge, receipt } = scanner.attestHostHardware(samples, {
      sensorType: SideChannelSensorType.POWER_DIFFERENTIAL,
      trainingTraces,
      targetWorkload: 'ast_analysis_suite'
    });

    assert.ok(bridge);
    assert.ok(receipt);
    assert.equal(receipt.status, HardwareAttestationStatus.HARDWARE_INTEGRITY_VERIFIED);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('Scanner executes liquidity pool swaps', () => {
    const scanner = createScanner();
    const pool = scanner.createLiquidityPool({
      initialBounty: 20000,
      initialPatch: 2000
    });

    const receipt = scanner.executeLiquiditySwap({
      pool,
      action: LiquidityPoolAction.SWAP_BOUNTY_FOR_PATCH,
      bountyIn: 1000,
      minPatchOut: 50,
      actor: 'scanner-agent'
    });

    assert.ok(receipt);
    assert.equal(receipt.action, LiquidityPoolAction.SWAP_BOUNTY_FOR_PATCH);
    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(receipt.amountOut > 80);
  });
});
