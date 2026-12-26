// Role: Neuromorphic Reservoir Computing Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ReservoirThreatVerdict,
  AstMutationEventType,
  AstMutationEvent,
  ReservoirMath,
  AstFeatureEncoder,
  ReservoirNetwork,
  NeuromorphicReservoirAnalyzer,
  ReservoirTransientReceipt
} from '../src/reservoir/neuromorphic_reservoir_analyzer.mjs';

test('Neuromorphic Reservoir Computing Suite', async (t) => {
  await t.test('AstMutationEvent and AstFeatureEncoder vector normalization', () => {
    const event = new AstMutationEvent({
      type: AstMutationEventType.PROPERTY_ACCESS,
      astDepth: 15,
      tokenRate: 250,
      taintDelta: 0.8,
      callArity: 3,
      isPrototypeAccess: true,
      entropy: 0.75,
      isSanitizer: false,
      isSink: true
    });

    assert.equal(event.type, AstMutationEventType.PROPERTY_ACCESS);
    assert.equal(event.isPrototypeAccess, true);
    assert.equal(event.isSink, true);

    const vec = AstFeatureEncoder.encode(event);
    assert.equal(vec.length, 8);
    assert.equal(vec[0], 0.5); // 15 / 30
    assert.equal(vec[1], 0.5); // 250 / 500
    assert.equal(vec[2], 0.8);
    assert.equal(vec[4], 1.0); // Prototype pollution indicator
    assert.equal(vec[5], 0.75); // Entropy
    assert.equal(vec[7], 1.0); // Sink indicator
  });

  await t.test('ReservoirMath spectral radius estimation and matrix inversion', () => {
    // 2x2 symmetric matrix with known eigenvalues 3 and 1: [[2, 1], [1, 2]]
    const A = [
      new Float64Array([2.0, 1.0]),
      new Float64Array([1.0, 2.0])
    ];

    const radius = ReservoirMath.estimateSpectralRadius(A, 25);
    assert.ok(Math.abs(radius - 3.0) < 0.1, `Spectral radius ${radius} != 3.0`);

    // Invert 2x2 matrix: A^(-1) = [[2/3, -1/3], [-1/3, 2/3]]
    const inv = ReservoirMath.invertMatrix(A);
    assert.ok(Math.abs(inv[0][0] - 2 / 3) < 1e-4);
    assert.ok(Math.abs(inv[0][1] - (-1 / 3)) < 1e-4);
    assert.ok(Math.abs(inv[1][0] - (-1 / 3)) < 1e-4);
    assert.ok(Math.abs(inv[1][1] - 2 / 3) < 1e-4);

    // Verify A * inv = I
    const id00 = A[0][0] * inv[0][0] + A[0][1] * inv[1][0];
    const id01 = A[0][0] * inv[0][1] + A[0][1] * inv[1][1];
    assert.ok(Math.abs(id00 - 1.0) < 1e-4);
    assert.ok(Math.abs(id01 - 0.0) < 1e-4);
  });

  await t.test('ReservoirNetwork state updates and linear readout training', () => {
    const net = new ReservoirNetwork({
      inputDim: 4,
      reservoirSize: 32,
      spectralRadius: 0.9,
      leakingRate: 0.5,
      seed: 101
    });

    assert.equal(net.state.length, 32);

    // Step reservoir with arbitrary input
    const u = new Float64Array([0.5, 0.2, 0.9, 0.1]);
    const state1 = net.step(u);
    assert.equal(state1.length, 32);
    // Values must be bounded in [-1, 1] due to tanh
    for (let i = 0; i < 32; i++) {
      assert.ok(state1[i] >= -1.0 && state1[i] <= 1.0);
    }

    // Train readout with dummy sequences
    const inputs = [
      new Float64Array([0.1, 0.0, 0.0, 0.0]),
      new Float64Array([0.2, 0.1, 0.0, 0.0]),
      new Float64Array([0.8, 0.9, 0.9, 0.9])
    ];
    const targets = [0.1, 0.2, 0.9];
    const W_out = net.trainReadout(inputs, targets);
    assert.equal(W_out.length, 1 + 4 + 32);

    // Prediction should reflect high input threat
    const predBenign = net.predict(new Float64Array([0.1, 0.0, 0.0, 0.0]));
    const predHigh = net.predict(new Float64Array([0.9, 0.9, 0.9, 0.9]));
    assert.ok(predHigh > predBenign, `High threat ${predHigh} should exceed benign ${predBenign}`);
  });

  await t.test('NeuromorphicReservoirAnalyzer detects benign traces vs malicious taint bursts', () => {
    const analyzer = new NeuromorphicReservoirAnalyzer({
      reservoirSize: 48,
      alertThreshold: 0.6,
      criticalThreshold: 0.8
    });

    // 1. Benign trace: simple variable reads and assignments
    const benignTrace = [
      new AstMutationEvent({ astDepth: 2, tokenRate: 20, taintDelta: 0.0 }),
      new AstMutationEvent({ astDepth: 3, tokenRate: 30, taintDelta: 0.05 }),
      new AstMutationEvent({ astDepth: 4, tokenRate: 25, isSanitizer: true })
    ];
    const resBenign = analyzer.evaluateTrace(benignTrace);
    assert.equal(resBenign.verdict, ReservoirThreatVerdict.BENIGN);
    assert.ok(resBenign.maxThreatScore < 0.6);
    assert.ok(resBenign.receipt.verify());

    // 2. Critical burst trace: rapid prototype pollution followed by unescaped sink injection
    const burstTrace = [
      new AstMutationEvent({ astDepth: 4, tokenRate: 50, taintDelta: 0.2 }),
      new AstMutationEvent({
        type: AstMutationEventType.PROPERTY_ACCESS,
        astDepth: 18,
        tokenRate: 400,
        taintDelta: 0.9,
        isPrototypeAccess: true,
        entropy: 0.85
      }),
      new AstMutationEvent({
        type: AstMutationEventType.SINK_INVOCATION,
        astDepth: 22,
        tokenRate: 550,
        taintDelta: 0.98,
        isSink: true
      })
    ];
    const resBurst = analyzer.evaluateTrace(burstTrace);
    assert.ok(resBurst.maxThreatScore >= 0.6);
    assert.ok(resBurst.anomalousCount >= 1);
    assert.ok(resBurst.receipt.verify());
  });

  await t.test('ReservoirTransientReceipt verification and formatted summary', () => {
    const receipt = new ReservoirTransientReceipt({
      streamId: 'STREAM-TEST-01',
      eventCount: 50,
      reservoirSize: 64,
      spectralRadius: 0.92,
      leakingRate: 0.4,
      meanTransientLatencyNs: 420,
      anomalousEventsCount: 3,
      maxThreatScore: 0.8842,
      verdict: ReservoirThreatVerdict.CRITICAL_BURST,
      lyapunovExponent: -0.152
    });

    assert.ok(receipt.verify(), 'Receipt must be valid');

    const tampered = new ReservoirTransientReceipt({
      ...receipt,
      meanTransientLatencyNs: 99999
    });
    assert.equal(tampered.verify(), false, 'Tampered receipt must be invalid');

    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('Neuromorphic Reservoir Transient Receipt'));
    assert.ok(summary.includes(receipt.verdict.toUpperCase()));
    assert.ok(summary.includes('420 ns/event'));
    assert.ok(summary.includes('VALID'));
  });
});
