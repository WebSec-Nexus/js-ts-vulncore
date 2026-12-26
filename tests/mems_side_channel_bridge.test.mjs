// Role: MEMS Hardware Side-Channel Attestation Bridge Unit & Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SideChannelSensorType,
  HardwareAttestationStatus,
  NIST_TVLA_THRESHOLD,
  MemsTelemetrySample,
  MemsBaselineProfile,
  MemsAttestationReceipt,
  MemsSideChannelBridge
} from '../src/mems/mems_side_channel_bridge.mjs';

test('MemsTelemetrySample Data Structures & Properties', async (t) => {
  await t.test('instantiates sample and computes basic metrics', () => {
    const trace = [10, 20, 30, 40, 50];
    const sample = new MemsTelemetrySample({
      sensorType: SideChannelSensorType.POWER_DIFFERENTIAL,
      trace,
      sampleRateHz: 2000000,
      voltageMillivolts: 1150
    });

    assert.equal(sample.sensorType, SideChannelSensorType.POWER_DIFFERENTIAL);
    assert.equal(sample.mean(), 30);
    assert.equal(sample.variance(), 250);
    assert.equal(sample.energy(), 100 + 400 + 900 + 1600 + 2500);

    const json = sample.toJSON();
    assert.equal(json.sampleLength, 5);
    assert.equal(json.voltageMillivolts, 1150);
  });

  await t.test('throws on invalid sensor type or empty trace', () => {
    assert.throws(() => {
      new MemsTelemetrySample({ sensorType: 'INVALID_SENSOR', trace: [1, 2] });
    });
    assert.throws(() => {
      new MemsTelemetrySample({ sensorType: SideChannelSensorType.ACOUSTIC_FREQUENCY, trace: [] });
    });
  });
});

test('Statistical Welch t-Test & Pearson CPA Analysis', async (t) => {
  await t.test('computes Welch t-test correctly on identical vs different sets', () => {
    const bridge = new MemsSideChannelBridge();
    const setA = [
      [10, 20, 30],
      [11, 21, 31],
      [9, 19, 29]
    ];
    const setB = [
      [10, 20, 30],
      [10.5, 20.5, 30.5],
      [9.5, 19.5, 29.5]
    ];

    const result = bridge.computeWelchTTest(setA, setB);
    assert.ok(result.maxTScore < NIST_TVLA_THRESHOLD); // Should be very small, well below 4.5

    // Significantly shifted set
    const setLeaking = [
      [50, 70, 90],
      [52, 71, 89],
      [49, 69, 91]
    ];
    const leakingResult = bridge.computeWelchTTest(setA, setLeaking);
    assert.ok(leakingResult.maxTScore > NIST_TVLA_THRESHOLD);
  });

  await t.test('computes CPA correlation between trace and model', () => {
    const bridge = new MemsSideChannelBridge();
    // Linear relationship
    const traces = [
      [1, 10],
      [2, 20],
      [3, 30],
      [4, 40],
      [5, 50]
    ];
    const model = [1, 2, 3, 4, 5];

    const cpa = bridge.computeCpa(traces, model);
    assert.ok(cpa.correlation > 0.99);
  });
});

test('MemsSideChannelBridge Baseline Calibration & Hardware Attestation', async (t) => {
  await t.test('calibrates baseline and verifies untampered hardware', () => {
    const bridge = new MemsSideChannelBridge({ hostId: 'ci-runner' });

    // Training traces
    const trainingTraces = [
      [100, 102, 101, 99, 100],
      [101, 100, 102, 101, 99],
      [99, 101, 100, 100, 101],
      [100, 99, 101, 102, 100]
    ];

    const baseline = bridge.calibrateBaseline(SideChannelSensorType.POWER_DIFFERENTIAL, trainingTraces);
    assert.ok(baseline.profileId.startsWith('mems-base-'));
    assert.equal(baseline.meanTrace.length, 5);

    // Ingest nominal samples matching baseline
    for (let i = 0; i < 6; i++) {
      bridge.ingestSample({
        sensorType: SideChannelSensorType.POWER_DIFFERENTIAL,
        trace: [100.1, 100.5, 100.8, 100.2, 100.0]
      });
    }

    const receipt = bridge.attestHardwareIntegrity({
      targetWorkload: 'ast_taint_traversal'
    });

    assert.ok(receipt);
    assert.equal(receipt.status, HardwareAttestationStatus.HARDWARE_INTEGRITY_VERIFIED);
    assert.equal(receipt.tvlaPassed, true);
    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(receipt.tamperAnomalyScore < 1.0);

    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('MEMS HARDWARE SIDE-CHANNEL ATTESTATION RECEIPT'));
    assert.ok(summary.includes('HARDWARE_INTEGRITY_VERIFIED'));
  });

  await t.test('detects tamper anomaly when traces deviate significantly from baseline', () => {
    const bridge = new MemsSideChannelBridge({ hostId: 'edge-node-01' });

    // Calibrate nominal
    bridge.calibrateBaseline(SideChannelSensorType.ACOUSTIC_FREQUENCY, [
      [10, 10, 10, 10],
      [11, 9, 10, 10],
      [9, 11, 10, 10]
    ]);

    // Ingest heavily tampered traces (simulating physical probe or fan failure)
    for (let i = 0; i < 4; i++) {
      bridge.ingestSample({
        sensorType: SideChannelSensorType.ACOUSTIC_FREQUENCY,
        trace: [150, 200, 180, 220]
      });
    }

    const receipt = bridge.attestHardwareIntegrity();
    assert.equal(receipt.status, HardwareAttestationStatus.TAMPER_ANOMALY_DETECTED);
    assert.ok(receipt.tamperAnomalyScore > 1.0);
    assert.equal(receipt.verifyIntegrity(), true);
  });
});
