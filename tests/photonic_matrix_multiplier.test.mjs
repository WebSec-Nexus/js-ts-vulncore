// Role: All-Optical Photonic Matrix Multiplier Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ComplexNumber,
  MachZehnderInterferometer,
  SpatialLightModulator,
  PhotonicMesh,
  PhotonicMatrixMultiplier,
  PhotonicTaintReceipt,
  PhotonicTaintAccelerator,
  OpticalWavelength,
  PhotonicComponentType
} from '../src/photonic/photonic_matrix_multiplier.mjs';

test('Photonic Matrix Multiplier Suite', async (t) => {
  await t.test('ComplexNumber arithmetic operations and Euler formula', () => {
    const a = new ComplexNumber(3, 4);
    const b = new ComplexNumber(1, -2);

    assert.equal(a.abs(), 5);
    assert.equal(a.absSq(), 25);

    const sum = a.add(b);
    assert.equal(sum.re, 4);
    assert.equal(sum.im, 2);

    const diff = a.sub(b);
    assert.equal(diff.re, 2);
    assert.equal(diff.im, 6);

    const prod = a.mul(b);
    assert.equal(prod.re, 11);
    assert.equal(prod.im, -2);

    const div = a.div(b);
    const back = prod.div(b);
    assert.ok(back.equals(a, 1e-6));

    const euler = ComplexNumber.expI(Math.PI / 2);
    assert.ok(Math.abs(euler.re) < 1e-6);
    assert.ok(Math.abs(euler.im - 1) < 1e-6);
  });

  await t.test('MachZehnderInterferometer unitarity and lossless energy conservation', () => {
    const mzi = new MachZehnderInterferometer({
      theta: Math.PI / 3,
      phi: Math.PI / 4,
      insertionLossDb: 0.0
    });

    const matrix = mzi.computeTransferMatrix();
    assert.equal(matrix.length, 2);
    assert.equal(matrix[0].length, 2);

    const col0Norm = matrix[0][0].absSq() + matrix[1][0].absSq();
    const col1Norm = matrix[0][1].absSq() + matrix[1][1].absSq();
    assert.ok(Math.abs(col0Norm - 1.0) < 1e-5, `Col 0 norm ${col0Norm} != 1`);
    assert.ok(Math.abs(col1Norm - 1.0) < 1e-5, `Col 1 norm ${col1Norm} != 1`);

    // Field propagation
    const eIn1 = new ComplexNumber(1, 0);
    const eIn2 = new ComplexNumber(0, 0);
    const [eOut1, eOut2] = mzi.propagate(eIn1, eIn2);
    const energyIn = eIn1.absSq() + eIn2.absSq();
    const energyOut = eOut1.absSq() + eOut2.absSq();
    assert.ok(Math.abs(energyIn - energyOut) < 1e-5, `Energy not conserved: ${energyIn} vs ${energyOut}`);
  });

  await t.test('SpatialLightModulator encodes taint profiles and applies modulation', () => {
    const slm = new SpatialLightModulator({ channelCount: 4 });
    slm.setPixel(0, 1.0, 0.0, 'ch0');
    slm.setPixel(1, 0.5, Math.PI / 2, 'ch1');

    const inputFields = [
      new ComplexNumber(1, 0),
      new ComplexNumber(2, 0),
      new ComplexNumber(1, 1),
      new ComplexNumber(0, 1)
    ];

    const outFields = slm.modulate(inputFields);
    assert.equal(outFields.length, 4);
    assert.ok(outFields[0].equals(inputFields[0]));
    // Channel 1: 2 * 0.5 * exp(i * pi/2) = 1 * i = (0 + 1i)
    assert.ok(Math.abs(outFields[1].re) < 1e-6);
    assert.ok(Math.abs(outFields[1].im - 1.0) < 1e-6);

    // Test taint profile encoding
    slm.encodeTaintProfile([
      { id: 'source', type: 'source_input' },
      { id: 'sanitizer', type: 'sanitizer_wash', attenuation: 0.9 },
      { id: 'sink', type: 'sink_target' }
    ]);
    const ch0 = slm.getPixel(0);
    const ch1 = slm.getPixel(1);
    assert.ok(ch0.amplitude >= 0.9);
    assert.ok(ch1.amplitude <= 0.2);
  });

  await t.test('PhotonicMesh transfer matrix composition and dimension scaling', () => {
    const mesh = new PhotonicMesh({
      dimension: 4,
      architecture: 'CLEMENTS',
      insertionLossPerMziDb: 0.0
    });
    assert.equal(mesh.dimension, 4);
    assert.equal(mesh.getMziCount(), 6); // 4 * 3 / 2 = 6

    // Field propagation through mesh preserves energy in lossless mode
    const inVec = [
      new ComplexNumber(1, 0),
      new ComplexNumber(0, 0),
      new ComplexNumber(0, 0),
      new ComplexNumber(0, 0)
    ];
    const outVec = mesh.propagate(inVec);
    assert.equal(outVec.length, 4);

    let totalEnergyIn = 0;
    let totalEnergyOut = 0;
    for (let i = 0; i < 4; i++) {
      totalEnergyIn += inVec[i].absSq();
      totalEnergyOut += outVec[i].absSq();
    }
    assert.ok(Math.abs(totalEnergyIn - totalEnergyOut) < 1e-5, `Energy not conserved: ${totalEnergyIn} vs ${totalEnergyOut}`);
  });

  await t.test('PhotonicMatrixMultiplier executes contraction with intensity detection', () => {
    const mesh = new PhotonicMesh({ dimension: 3, insertionLossPerMziDb: 0.0 });
    const slm = new SpatialLightModulator({ channelCount: 3 });
    const multiplier = new PhotonicMatrixMultiplier({
      mesh,
      slm,
      quantumEfficiency: 0.95,
      enableShotNoise: false
    });

    const inputTaint = [1.0, 0.0, 0.0];
    const result = multiplier.multiply(inputTaint, { detectionThreshold: 0.1 });

    assert.ok(result);
    assert.equal(result.measuredIntensities.length, 3);
    assert.ok(result.latencyPs > 0);
    assert.ok(result.snrDb > 0);
  });

  await t.test('PhotonicTaintReceipt integrity verification and tamper detection', () => {
    const receipt = new PhotonicTaintReceipt({
      receiptId: 'ptrcpt-test-1234',
      opticalWavelength: OpticalWavelength.C_BAND_1550NM,
      meshSize: 4,
      mziCount: 6,
      insertionLossDb: 1.2,
      snrDb: 42.5,
      measuredIntensities: [0.85, 0.10, 0.02, 0.01],
      taintReachability: true,
      targetNode: 'execSink',
      executionLatencyPs: 45.2
    });

    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(receipt.receiptId.startsWith('ptrcpt-'));
    assert.ok(receipt.toFormattedSummary().includes('VALID_CRYPTOGRAPHIC_SEAL'));

    // Tamper with receipt
    receipt.taintReachability = false;
    assert.equal(receipt.verifyIntegrity(), false);
    assert.ok(receipt.toFormattedSummary().includes('TAMPERED_INVALID_SEAL'));
  });

  await t.test('PhotonicTaintAccelerator simulates end-to-end AST trace', () => {
    const astTrace = {
      nodes: [
        { id: 'src', name: 'req.body.cmd', type: 'source_input', initialTaint: 1.0 },
        { id: 'passthru', name: 'formatString', type: 'transformer' },
        { id: 'sink', name: 'child_process.exec', type: 'sink_target' }
      ],
      edges: [
        { from: 'src', to: 'passthru', weight: 0.9 },
        { from: 'passthru', to: 'sink', weight: 0.9 }
      ]
    };

    const sim = PhotonicTaintAccelerator.simulateTaintPropagation(astTrace, {
      detectionThreshold: 0.01,
      enableShotNoise: false
    });

    assert.ok(sim.mesh);
    assert.ok(sim.multiplier);
    assert.ok(sim.receipt);
    assert.equal(sim.receipt.verifyIntegrity(), true);
    assert.equal(sim.reachability, true);
    assert.ok(sim.executionLatencyPs > 0);
  });
});
