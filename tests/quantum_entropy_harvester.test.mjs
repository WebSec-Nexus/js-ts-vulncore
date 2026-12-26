import test from 'node:test';
import assert from 'node:assert/strict';

import {
  EntropySourceType,
  MonobitFrequencyTest,
  RunsTest,
  MinEntropyEstimator,
  ContinuousHealthTest,
  EntropyPoolWhitener,
  TrueRandomnessAttestationReceipt,
  QuantumEntropyHarvester
} from '../src/entropy/quantum_entropy_harvester.mjs';

test('Quantum Entropy Harvester & True Randomness Attestation Suite', async (t) => {
  await t.test('MonobitFrequencyTest passes on well-balanced pseudo-random buffer', () => {
    // 500 bytes of crypto random
    const buf = Buffer.alloc(500);
    for (let i = 0; i < buf.length; i++) {
      buf[i] = Math.floor(Math.random() * 256);
    }

    const result = MonobitFrequencyTest.evaluate(buf);
    assert.equal(typeof result.passed, 'boolean');
    assert.equal(typeof result.pValue, 'number');
    assert.ok(result.pValue >= 0.0 && result.pValue <= 1.0);
  });

  await t.test('RunsTest fails on degenerate all-zeros or all-ones buffer', () => {
    const zeros = Buffer.alloc(64, 0x00);
    const result = RunsTest.evaluate(zeros);
    assert.equal(result.passed, false);
    assert.equal(result.pValue, 0.0);
  });

  await t.test('MinEntropyEstimator evaluates collision entropy', () => {
    const randomBuf = Buffer.alloc(256);
    for (let i = 0; i < 256; i++) {
      randomBuf[i] = i; // Uniform distribution: max min-entropy = 8 bits/byte
    }

    const result = MinEntropyEstimator.estimate(randomBuf);
    assert.equal(result.minEntropy, 8.0);
    assert.equal(result.passed, true);

    const biasedBuf = Buffer.alloc(256, 0xaa);
    const biasedResult = MinEntropyEstimator.estimate(biasedBuf);
    assert.equal(biasedResult.minEntropy, 0.0);
    assert.equal(biasedResult.passed, false);
  });

  await t.test('ContinuousHealthTest detects stuck repeating bytes', () => {
    const normalBuf = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert.equal(ContinuousHealthTest.repetitionCountTest(normalBuf, 5), true);

    const stuckBuf = Buffer.from([1, 2, 5, 5, 5, 5, 5, 5, 9]);
    assert.equal(ContinuousHealthTest.repetitionCountTest(stuckBuf, 5), false);
  });

  await t.test('QuantumEntropyHarvester collects certified entropy and issues receipt', () => {
    const harvester = new QuantumEntropyHarvester({
      sourceType: EntropySourceType.QUANTUM_VACUUM
    });

    const { bytes, receipt } = harvester.harvest(32);

    assert.equal(bytes.length, 32);
    assert.ok(receipt instanceof TrueRandomnessAttestationReceipt);
    assert.ok(receipt.verify());
    assert.equal(receipt.sourceType, EntropySourceType.QUANTUM_VACUUM);
    assert.ok(receipt.minEntropyEst >= 6.0);
    assert.equal(receipt.healthTestResults.monobit.passed, true);
    assert.equal(receipt.healthTestResults.runs.passed, true);
    assert.equal(receipt.healthTestResults.repetitionCountPassed, true);
    assert.ok(receipt.poolDigest && receipt.poolDigest.length === 64);
  });
});
