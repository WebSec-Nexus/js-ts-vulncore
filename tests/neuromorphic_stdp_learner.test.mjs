import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  StdpNeuronType,
  PlasticityMode,
  SpikeEvent,
  SynapticConnection,
  StdpLearningReceipt,
  NeuromorphicStdpTaintLearner,
  computeSha256
} from '../src/stdp/neuromorphic_stdp_learner.mjs';

test('Neuromorphic Event-Driven STDP Taint Attention Learner Suite', async (t) => {
  await t.test('SpikeEvent initializes with deterministic eventHash', () => {
    const spike = new SpikeEvent({
      neuronId: 'src_req_param_id',
      neuronType: StdpNeuronType.SOURCE,
      timestampMs: 100,
      astNodeRef: 'req.params.id'
    });

    assert.equal(spike.neuronId, 'src_req_param_id');
    assert.equal(spike.neuronType, StdpNeuronType.SOURCE);
    assert.equal(spike.timestampMs, 100);
    assert.ok(spike.eventHash);
    assert.equal(typeof spike.eventHash, 'string');
    assert.equal(spike.eventHash.length, 64);
  });

  await t.test('SynapticConnection clamps initial weights in bounds [0.01, 10.0]', () => {
    const s1 = new SynapticConnection('n1', 'n2', 0.0001);
    assert.equal(s1.weight, 0.01);

    const s2 = new SynapticConnection('n1', 'n2', 99.0);
    assert.equal(s2.weight, 10.0);

    const s3 = new SynapticConnection('n1', 'n2', 2.5);
    assert.equal(s3.weight, 2.5);
  });

  await t.test('LTP Potentiation: Pre-spike preceding Post-spike increases synaptic conductance', () => {
    const learner = new NeuromorphicStdpTaintLearner({
      aPlus: 0.5,
      tauPlusMs: 20.0
    });

    learner.connectSynapse('source_query', 'sink_db_exec', 1.0);

    // Pre fires at t=10ms
    learner.ingestSpike({
      neuronId: 'source_query',
      neuronType: StdpNeuronType.SOURCE,
      timestampMs: 10
    });

    // Post fires at t=15ms (deltaT = +5ms)
    learner.ingestSpike({
      neuronId: 'sink_db_exec',
      neuronType: StdpNeuronType.SINK,
      timestampMs: 15
    });

    const synapse = learner.synapses.get('source_query->sink_db_exec');
    assert.ok(synapse.weight > 1.0, `Expected weight > 1.0, got ${synapse.weight}`);
    assert.equal(synapse.potentiationCount, 1);
    assert.equal(synapse.depressionCount, 0);
  });

  await t.test('LTD Depression: Post-spike preceding Pre-spike depresses synaptic conductance', () => {
    const learner = new NeuromorphicStdpTaintLearner({
      aMinus: 0.4,
      tauMinusMs: 20.0
    });

    learner.connectSynapse('intermediate_sanitizer', 'source_header', 2.0);

    // Post fires first at t=20ms
    learner.ingestSpike({
      neuronId: 'source_header',
      neuronType: StdpNeuronType.SOURCE,
      timestampMs: 20
    });

    // Pre fires after at t=30ms (deltaT = -10ms)
    learner.ingestSpike({
      neuronId: 'intermediate_sanitizer',
      neuronType: StdpNeuronType.INTERMEDIATE,
      timestampMs: 30
    });

    const synapse = learner.synapses.get('intermediate_sanitizer->source_header');
    assert.ok(synapse.weight < 2.0, `Expected weight < 2.0, got ${synapse.weight}`);
    assert.equal(synapse.depressionCount, 1);
  });

  await t.test('Homeostatic bounded plasticity stabilizes learning near boundary limits', () => {
    const learner = new NeuromorphicStdpTaintLearner({
      plasticityMode: PlasticityMode.HOMEOSTATIC_BOUNDED,
      aPlus: 0.8,
      maxWeight: 5.0
    });

    learner.connectSynapse('n_source', 'n_sink', 4.9);

    learner.ingestSpike({ neuronId: 'n_source', timestampMs: 50 });
    learner.ingestSpike({ neuronId: 'n_sink', timestampMs: 52 });

    const synapse = learner.synapses.get('n_source->n_sink');
    assert.ok(synapse.weight <= 5.0);
    assert.ok(synapse.weight >= 4.9);
  });

  await t.test('Sink Attention Score Calibration amplifies confirmed causal taint paths', () => {
    const learner = new NeuromorphicStdpTaintLearner();
    learner.connectSynapse('src_input', 'sink_eval', 1.0);
    learner.registerNeuron('sink_eval', StdpNeuronType.SINK);

    // Ingest streaming causal spikes
    learner.ingestSpikeStream([
      { neuronId: 'src_input', neuronType: StdpNeuronType.SOURCE, timestampMs: 100 },
      { neuronId: 'sink_eval', neuronType: StdpNeuronType.SINK, timestampMs: 105 },
      { neuronId: 'src_input', neuronType: StdpNeuronType.SOURCE, timestampMs: 200 },
      { neuronId: 'sink_eval', neuronType: StdpNeuronType.SINK, timestampMs: 204 }
    ]);

    const calibration = learner.calibrateSinkAttention('sink_eval', 6.0);
    assert.equal(calibration.sinkId, 'sink_eval');
    assert.equal(calibration.baselineScore, 6.0);
    assert.ok(calibration.calibratedScore > 6.0, `Expected score > 6.0, got ${calibration.calibratedScore}`);
    assert.ok(calibration.amplificationFactor > 1.0);
    assert.equal(calibration.contributingSynapses, 1);
  });

  await t.test('StdpLearningReceipt generates cryptographically verifiable receipt and detects tampering', () => {
    const learner = new NeuromorphicStdpTaintLearner();
    learner.connectSynapse('pre_node', 'post_sink', 1.0);
    learner.registerNeuron('post_sink', StdpNeuronType.SINK);

    learner.ingestSpike({ neuronId: 'pre_node', timestampMs: 10 });
    learner.ingestSpike({ neuronId: 'post_sink', timestampMs: 15 });

    const receipt = learner.generateReceipt({ post_sink: 5.0 });

    assert.ok(receipt.receiptId.startsWith('STDP-RECEIPT-'));
    assert.equal(StdpLearningReceipt.verify(receipt), true);

    // Tamper test
    const tampered = { ...receipt, averageSynapticWeight: 999.9 };
    assert.equal(StdpLearningReceipt.verify(tampered), false);
  });
});
