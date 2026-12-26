import test from 'node:test';
import assert from 'node:assert/strict';

import {
  NeuronDynamics,
  TemporalOperator,
  CognitiveAgentRole,
  NeutralizationAction,
  SpikeTrain,
  TemporalSymbolicFormula,
  CognitiveAgent,
  CognitiveReasoningReceipt,
  NeuromorphicCognitiveCore,
  computeSha256
} from '../src/cognitive/neuromorphic_cognitive_core.mjs';

test('Subsystem 58: Neuromorphic Multi-Agent Cognitive Reasoning Core', async (t) => {
  await t.test('NeuronDynamics and Enum Constants', () => {
    assert.strictEqual(NeuronDynamics.LIF, 'LIF');
    assert.strictEqual(NeuronDynamics.ADEX, 'ADEX');
    assert.strictEqual(NeuronDynamics.IZHIKEVICH, 'IZHIKEVICH');

    assert.strictEqual(TemporalOperator.ALWAYS, 'ALWAYS');
    assert.strictEqual(TemporalOperator.EVENTUALLY, 'EVENTUALLY');
    assert.strictEqual(TemporalOperator.UNTIL, 'UNTIL');
    assert.strictEqual(TemporalOperator.NEXT, 'NEXT');

    assert.strictEqual(CognitiveAgentRole.SENTINEL, 'SENTINEL');
    assert.strictEqual(CognitiveAgentRole.NEUTRALIZER, 'NEUTRALIZER');
    assert.strictEqual(NeutralizationAction.SYNTHESIZE_GUARD, 'SYNTHESIZE_GUARD');
  });

  await t.test('SpikeTrain tracking and firing rate calculations', () => {
    const train = new SpikeTrain({ neuronId: 'agent-1', sampleRateHz: 1000 });
    assert.strictEqual(train.neuronId, 'agent-1');
    assert.strictEqual(train.spikes.length, 0);

    train.addSpike(10);
    train.addSpike(25);
    train.addSpike(60);

    assert.deepStrictEqual(train.spikes, [10, 25, 60]);
    assert.strictEqual(train.computeFiringRate(100), 30); // 3 spikes in 0.1s = 30 Hz
    assert.deepStrictEqual(train.computeInterSpikeIntervals(), [15, 35]);
  });

  await t.test('TemporalSymbolicFormula evaluates LTL/MTL operators correctly', () => {
    const trace = [
      { step: 0, val: 5, sanitized: false },
      { step: 1, val: 10, sanitized: false },
      { step: 2, val: 15, sanitized: true },
      { step: 3, val: 20, sanitized: true }
    ];

    // Atomic predicate
    const isPositive = new TemporalSymbolicFormula({
      predicate: (state) => state.val > 0
    });
    assert.strictEqual(isPositive.evaluate(trace, 0), true);

    // ALWAYS (Box)
    const alwaysPositive = new TemporalSymbolicFormula({
      operator: TemporalOperator.ALWAYS,
      left: isPositive
    });
    assert.strictEqual(alwaysPositive.evaluate(trace, 0), true);

    // EVENTUALLY (Diamond)
    const eventuallySanitized = new TemporalSymbolicFormula({
      operator: TemporalOperator.EVENTUALLY,
      left: new TemporalSymbolicFormula({
        predicate: (state) => state.sanitized === true
      })
    });
    assert.strictEqual(eventuallySanitized.evaluate(trace, 0), true);

    // NEXT (Circle)
    const nextIsTen = new TemporalSymbolicFormula({
      operator: TemporalOperator.NEXT,
      left: new TemporalSymbolicFormula({
        predicate: (state) => state.val === 10
      })
    });
    assert.strictEqual(nextIsTen.evaluate(trace, 0), true);

    // UNTIL
    const untilSanitized = new TemporalSymbolicFormula({
      operator: TemporalOperator.UNTIL,
      left: new TemporalSymbolicFormula({
        predicate: (state) => state.val < 15
      }),
      right: new TemporalSymbolicFormula({
        predicate: (state) => state.sanitized === true
      })
    });
    assert.strictEqual(untilSanitized.evaluate(trace, 0), true);
  });

  await t.test('CognitiveAgent neuron dynamics (LIF, ADEX, IZHIKEVICH)', () => {
    // LIF Agent
    const lifAgent = new CognitiveAgent({
      agentId: 'lif-agent',
      dynamics: NeuronDynamics.LIF,
      membraneThreshold: -50.0
    });
    let spiked = false;
    for (let t = 0; t < 20; t++) {
      if (lifAgent.step(150.0, t, 1.0)) {
        spiked = true;
      }
    }
    assert.strictEqual(spiked, true);
    assert.ok(lifAgent.spikeTrain.spikes.length > 0);

    // ADEX Agent
    const adexAgent = new CognitiveAgent({
      agentId: 'adex-agent',
      dynamics: NeuronDynamics.ADEX
    });
    let adexSpiked = false;
    for (let t = 0; t < 30; t++) {
      if (adexAgent.step(80.0, t, 1.0)) {
        adexSpiked = true;
      }
    }
    assert.strictEqual(adexSpiked, true);

    // IZHIKEVICH Agent
    const izhAgent = new CognitiveAgent({
      agentId: 'izh-agent',
      dynamics: NeuronDynamics.IZHIKEVICH
    });
    let izhSpiked = false;
    for (let t = 0; t < 30; t++) {
      if (izhAgent.step(20.0, t, 1.0)) {
        izhSpiked = true;
      }
    }
    assert.strictEqual(izhSpiked, true);
  });

  await t.test('CognitiveReasoningReceipt cryptographic verification and tamper-evidence', () => {
    const receipt = new CognitiveReasoningReceipt({
      receiptId: 'test-receipt-001',
      temporalFormulasEvaluated: 5,
      satisfiedFormulas: 4,
      confidenceScore: 0.95
    });

    assert.strictEqual(receipt.verify(), true);

    // Tamper test
    receipt.confidenceScore = 0.5;
    assert.strictEqual(receipt.verify(), false);
  });

  await t.test('NeuromorphicCognitiveCore end-to-end deliberation and proactive neutralization', () => {
    const core = new NeuromorphicCognitiveCore({ simulationSteps: 30 });
    assert.ok(core.agents.size >= 4);

    // Ingest trace and generate verifiable reasoning receipt
    const receipt = core.reasonAndNeutralize({
      attackType: 'COMMAND_INJECTION_TAINT',
      sourceNode: 'req.body.filename',
      sinkNode: 'child_process.execFile',
      traceStates: [
        { step: 0, tainted: false, node: 'entry' },
        { step: 1, tainted: true, node: 'req.body.filename' },
        { step: 2, tainted: true, node: 'child_process.execFile' }
      ]
    });

    assert.ok(receipt instanceof CognitiveReasoningReceipt);
    assert.strictEqual(receipt.verify(), true);
    assert.ok(receipt.temporalFormulasEvaluated > 0);
    assert.ok(receipt.agentDecisions.length >= 4);
    assert.ok(receipt.neutralizationPlan.actions.length >= 3);
    assert.strictEqual(receipt.neutralizationPlan.actions[0].action, NeutralizationAction.SYNTHESIZE_GUARD);
  });
});
