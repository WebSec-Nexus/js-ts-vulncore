import test from 'node:test';
import assert from 'node:assert/strict';

import {
  NeuronModelType,
  SpikeEncodingType,
  NeuromorphicAnomalyClass,
  SpikeEvent,
  LifNeuron,
  AstSpikeEncoder,
  SynapticWeightMatrix,
  NeuromorphicPredictionReceipt,
  NeuromorphicSnnPredictor
} from '../src/neuromorphic/neuromorphic_predictor.mjs';

test('Neuromorphic SNN Zero-Day Predictor Suite', async (t) => {
  await t.test('LifNeuron integrates input current and fires action potentials at threshold', () => {
    const neuron = new LifNeuron({
      vRest: -70.0,
      vThreshold: -50.0,
      vReset: -75.0,
      tauMembrane: 10.0,
      resistance: 10.0
    });

    assert.equal(neuron.potential, -70.0);
    assert.equal(neuron.spikeCount, 0);

    // Sub-threshold pulse
    const fired1 = neuron.step(1.0, 0);
    assert.equal(fired1, false);
    assert.ok(neuron.potential > -70.0);

    // Strong pulse driving potential past threshold
    let fired2 = false;
    for (let step = 1; step < 10; step++) {
      if (neuron.step(25.0, step)) {
        fired2 = true;
        break;
      }
    }
    assert.equal(fired2, true);
    assert.equal(neuron.spikeCount, 1);
    assert.equal(neuron.potential, -75.0); // Reset after action potential
  });

  await t.test('AstSpikeEncoder generates normalized features and multi-channel spike trains', () => {
    const encoder = new AstSpikeEncoder({
      encodingType: SpikeEncodingType.RATE_POISSON,
      totalTimeSteps: 40
    });

    const benignCode = 'function add(a, b) { return a + b; }';
    const dangerousCode = `
      const target = req.query.cmd;
      eval("child_process.exec(" + target + ")");
      obj.__proto__.polluted = true;
      const hex = "\\x61\\x62\\x63\\x64\\x65\\x66";
    `;

    const benignFeatures = encoder.extractFeatures(benignCode);
    const dangerousFeatures = encoder.extractFeatures(dangerousCode);

    assert.equal(benignFeatures.length, 6);
    assert.equal(dangerousFeatures.length, 6);
    // Dangerous code should have higher sink and obfuscation density
    assert.ok(dangerousFeatures[1] > benignFeatures[1]); // Sink density
    assert.ok(dangerousFeatures[2] > benignFeatures[2]); // Obfuscation density

    const spikeTrains = encoder.encodeToSpikeTrains(dangerousFeatures);
    assert.equal(spikeTrains.size, 40);
  });

  await t.test('SynapticWeightMatrix updates synaptic weights via STDP plasticity', () => {
    const synapses = new SynapticWeightMatrix(2, 2, { aPlus: 0.1, aMinus: 0.05 });
    const initialWeight = synapses.weights[0][0];

    // Pre-synaptic fires at t=5, post-synaptic fires at t=8 -> LTP (weight increases)
    synapses.applyStdp(5, 8, 0, 0);
    assert.ok(synapses.weights[0][0] > initialWeight);

    // Post-synaptic fires at t=10, pre-synaptic fires at t=15 -> LTD (weight decreases)
    const weightBeforeLtd = synapses.weights[0][0];
    synapses.applyStdp(15, 10, 0, 0);
    assert.ok(synapses.weights[0][0] < weightBeforeLtd);
  });

  await t.test('NeuromorphicSnnPredictor produces signed prediction receipt and discriminates code', () => {
    const predictor = new NeuromorphicSnnPredictor({ simulationSteps: 40 });

    const cleanCode = `
      export function sanitizeInput(str) {
        if (typeof str !== 'string') return '';
        return str.replace(/[<>]/g, '');
      }
    `;

    const maliciousZeroDayCode = `
      function dispatchPayload(req) {
        const payload = req.body.data;
        const fn = new Function("arg", "\\x65\\x76\\x61\\x6c" + "(" + "\\x63\\x68\\x69\\x6c\\x64\\x5f\\x70\\x72\\x6f\\x63\\x65\\x73\\x73" + ".exec(arg))");
        Object.prototype.__proto__.backdoor = true;
        fn(payload);
      }
    `;

    const cleanReceipt = predictor.predict(cleanCode);
    const maliciousReceipt = predictor.predict(maliciousZeroDayCode);

    assert.ok(cleanReceipt instanceof NeuromorphicPredictionReceipt);
    assert.ok(cleanReceipt.verify());
    assert.equal(cleanReceipt.classification, NeuromorphicAnomalyClass.BENIGN_SAFE);
    assert.ok(cleanReceipt.emergenceScore < 0.35);

    assert.ok(maliciousReceipt instanceof NeuromorphicPredictionReceipt);
    assert.ok(maliciousReceipt.verify());
    assert.notEqual(maliciousReceipt.classification, NeuromorphicAnomalyClass.BENIGN_SAFE);
    assert.ok(maliciousReceipt.emergenceScore >= 0.35);
    assert.ok(maliciousReceipt.totalSpikes > 0);
    assert.ok(maliciousReceipt.peakVoltageMv > -70.0);
  });
});
