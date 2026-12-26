// Role: Neuromorphic Event-Driven STDP Taint Attention Learner
// Flow: Streaming AST Execution Events -> Spike Encoding -> Bio-Inspired STDP Synaptic Adaptation -> Sink Attention Calibration -> Cryptographic Receipt
// Invariant: Zero external runtime dependencies; pure ESM; deterministic mathematical STDP plasticity & SHA-256 tamper-evident attestation

import crypto from 'node:crypto';

/**
 * Neuron classification in the neuromorphic taint graph
 */
export const StdpNeuronType = Object.freeze({
  SOURCE: 'SOURCE',
  INTERMEDIATE: 'INTERMEDIATE',
  SANITIZER: 'SANITIZER',
  SINK: 'SINK',
  ASYNC_MUTATION: 'ASYNC_MUTATION'
});

/**
 * Synaptic plasticity mode
 */
export const PlasticityMode = Object.freeze({
  CLASSICAL_BI_PHASIC: 'CLASSICAL_BI_PHASIC',
  TRIPLET_STDP: 'TRIPLET_STDP',
  HOMEOSTATIC_BOUNDED: 'HOMEOSTATIC_BOUNDED'
});

/**
 * SHA-256 helper for deterministic hashing
 */
export function computeSha256(data) {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Spike event representing discrete arrival of tainted data at an AST node
 */
export class SpikeEvent {
  /**
   * @param {object} params
   * @param {string} params.neuronId
   * @param {string} params.neuronType
   * @param {number} params.timestampMs
   * @param {string} [params.astNodeRef]
   * @param {object} [params.metadata]
   */
  constructor({
    neuronId,
    neuronType = StdpNeuronType.SOURCE,
    timestampMs = 0,
    astNodeRef = '',
    metadata = {}
  }) {
    this.neuronId = String(neuronId);
    this.neuronType = neuronType;
    this.timestampMs = Number(timestampMs);
    this.astNodeRef = String(astNodeRef || neuronId);
    this.metadata = metadata;
    this.eventHash = computeSha256({
      neuronId: this.neuronId,
      neuronType: this.neuronType,
      timestampMs: this.timestampMs,
      astNodeRef: this.astNodeRef
    });
  }
}

/**
 * Synaptic connection holding adaptive conductance weight between two neurons
 */
export class SynapticConnection {
  /**
   * @param {string} preNeuronId
   * @param {string} postNeuronId
   * @param {number} [initialWeight=1.0]
   */
  constructor(preNeuronId, postNeuronId, initialWeight = 1.0) {
    this.preNeuronId = preNeuronId;
    this.postNeuronId = postNeuronId;
    this.weight = Math.max(0.01, Math.min(10.0, Number(initialWeight)));
    this.initialWeight = this.weight;
    this.lastPreSpikeTime = null;
    this.lastPostSpikeTime = null;
    this.potentiationCount = 0;
    this.depressionCount = 0;
    this.lastDeltaW = 0.0;
  }
}

/**
 * Tamper-evident STDP learning receipt
 */
export class StdpLearningReceipt {
  constructor({
    receiptId,
    plasticityMode,
    totalSpikesIngested,
    activeNeurons,
    activeSynapses,
    potentiationEvents,
    depressionEvents,
    averageSynapticWeight,
    maxSynapticWeight,
    minSynapticWeight,
    sinkAttentionCalibrations,
    traceDigest,
    timestamp,
    receiptHash
  }) {
    this.receiptId = receiptId;
    this.plasticityMode = plasticityMode;
    this.totalSpikesIngested = totalSpikesIngested;
    this.activeNeurons = activeNeurons;
    this.activeSynapses = activeSynapses;
    this.potentiationEvents = potentiationEvents;
    this.depressionEvents = depressionEvents;
    this.averageSynapticWeight = averageSynapticWeight;
    this.maxSynapticWeight = maxSynapticWeight;
    this.minSynapticWeight = minSynapticWeight;
    this.sinkAttentionCalibrations = sinkAttentionCalibrations;
    this.traceDigest = traceDigest;
    this.timestamp = timestamp || new Date().toISOString();
    this.receiptHash = receiptHash || this.computeHash();
  }

  computeHash() {
    return computeSha256({
      receiptId: this.receiptId,
      plasticityMode: this.plasticityMode,
      totalSpikesIngested: this.totalSpikesIngested,
      activeNeurons: this.activeNeurons,
      activeSynapses: this.activeSynapses,
      potentiationEvents: this.potentiationEvents,
      depressionEvents: this.depressionEvents,
      averageSynapticWeight: this.averageSynapticWeight,
      maxSynapticWeight: this.maxSynapticWeight,
      minSynapticWeight: this.minSynapticWeight,
      sinkAttentionCalibrations: this.sinkAttentionCalibrations,
      traceDigest: this.traceDigest,
      timestamp: this.timestamp
    });
  }

  static verify(receipt) {
    if (!receipt || typeof receipt !== 'object') return false;
    const instance = new StdpLearningReceipt({
      ...receipt,
      receiptHash: undefined
    });
    return instance.computeHash() === receipt.receiptHash;
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      plasticityMode: this.plasticityMode,
      totalSpikesIngested: this.totalSpikesIngested,
      activeNeurons: this.activeNeurons,
      activeSynapses: this.activeSynapses,
      potentiationEvents: this.potentiationEvents,
      depressionEvents: this.depressionEvents,
      averageSynapticWeight: this.averageSynapticWeight,
      maxSynapticWeight: this.maxSynapticWeight,
      minSynapticWeight: this.minSynapticWeight,
      sinkAttentionCalibrations: this.sinkAttentionCalibrations,
      traceDigest: this.traceDigest,
      timestamp: this.timestamp,
      receiptHash: this.receiptHash
    };
  }
}

/**
 * Neuromorphic Spike-Timing-Dependent Plasticity (STDP) Taint Learner
 */
export class NeuromorphicStdpTaintLearner {
  /**
   * @param {object} [options={}]
   * @param {string} [options.plasticityMode=PlasticityMode.CLASSICAL_BI_PHASIC]
   * @param {number} [options.aPlus=0.25] Potentiation learning rate
   * @param {number} [options.aMinus=0.20] Depression learning rate
   * @param {number} [options.tauPlusMs=20.0] Potentiation time constant in ms
   * @param {number} [options.tauMinusMs=25.0] Depression time constant in ms
   * @param {number} [options.minWeight=0.01] Lower bound of synaptic weight
   * @param {number} [options.maxWeight=10.0] Upper bound of synaptic weight
   * @param {number} [options.homeostaticDecayRate=0.001] Passive decay rate towards initial weight
   */
  constructor(options = {}) {
    this.plasticityMode = options.plasticityMode || PlasticityMode.CLASSICAL_BI_PHASIC;
    this.aPlus = Number(options.aPlus ?? 0.25);
    this.aMinus = Number(options.aMinus ?? 0.20);
    this.tauPlusMs = Number(options.tauPlusMs ?? 20.0);
    this.tauMinusMs = Number(options.tauMinusMs ?? 25.0);
    this.minWeight = Number(options.minWeight ?? 0.01);
    this.maxWeight = Number(options.maxWeight ?? 10.0);
    this.homeostaticDecayRate = Number(options.homeostaticDecayRate ?? 0.001);

    /** @type {Map<string, { neuronId: string, neuronType: string, astNodeRef: string, lastSpikeTime: number }>} */
    this.neurons = new Map();

    /** @type {Map<string, SynapticConnection>} Key: `${preId}->${postId}` */
    this.synapses = new Map();

    /** @type {SpikeEvent[]} */
    this.spikeHistory = [];

    this.totalPotentiations = 0;
    this.totalDepressions = 0;
  }

  /**
   * Register a neuron if not already present
   */
  registerNeuron(neuronId, neuronType = StdpNeuronType.SOURCE, astNodeRef = '') {
    if (!this.neurons.has(neuronId)) {
      this.neurons.set(neuronId, {
        neuronId,
        neuronType,
        astNodeRef: astNodeRef || neuronId,
        lastSpikeTime: null
      });
    } else if (neuronType && neuronType !== StdpNeuronType.SOURCE) {
      this.neurons.get(neuronId).neuronType = neuronType;
    }
    return this.neurons.get(neuronId);
  }

  /**
   * Connect pre-synaptic and post-synaptic neurons
   */
  connectSynapse(preNeuronId, postNeuronId, initialWeight = 1.0, preType = StdpNeuronType.SOURCE, postType = StdpNeuronType.SINK) {
    this.registerNeuron(preNeuronId, preType);
    this.registerNeuron(postNeuronId, postType);
    const key = `${preNeuronId}->${postNeuronId}`;
    if (!this.synapses.has(key)) {
      this.synapses.set(key, new SynapticConnection(preNeuronId, postNeuronId, initialWeight));
    }
    return this.synapses.get(key);
  }

  /**
   * Ingest a discrete spike event into the network
   * @param {SpikeEvent|object} rawEvent
   */
  ingestSpike(rawEvent) {
    const spike = rawEvent instanceof SpikeEvent ? rawEvent : new SpikeEvent(rawEvent);
    this.spikeHistory.push(spike);

    const neuron = this.registerNeuron(spike.neuronId, spike.neuronType, spike.astNodeRef);
    const currentSpikeTime = spike.timestampMs;

    // 1. Check all incoming synapses where this neuron is POST-synaptic
    for (const [key, synapse] of this.synapses.entries()) {
      if (synapse.postNeuronId === spike.neuronId) {
        if (synapse.lastPreSpikeTime !== null) {
          const deltaT = currentSpikeTime - synapse.lastPreSpikeTime;
          this.applyPlasticity(synapse, deltaT);
        }
        synapse.lastPostSpikeTime = currentSpikeTime;
      }
    }

    // 2. Check all outgoing synapses where this neuron is PRE-synaptic
    for (const [key, synapse] of this.synapses.entries()) {
      if (synapse.preNeuronId === spike.neuronId) {
        if (synapse.lastPostSpikeTime !== null) {
          // Post fired before this pre: anti-causal (negative deltaT)
          const deltaT = synapse.lastPostSpikeTime - currentSpikeTime;
          this.applyPlasticity(synapse, deltaT);
        }
        synapse.lastPreSpikeTime = currentSpikeTime;
      }
    }

    neuron.lastSpikeTime = currentSpikeTime;
    return spike;
  }

  /**
   * Ingest a batch of streaming spike events
   * @param {Array<SpikeEvent|object>} spikeStream
   */
  ingestSpikeStream(spikeStream) {
    if (!Array.isArray(spikeStream)) return [];
    // Sort chronologically by timestamp
    const sorted = [...spikeStream].sort((a, b) => (a.timestampMs || 0) - (b.timestampMs || 0));
    return sorted.map((s) => this.ingestSpike(s));
  }

  /**
   * Apply Spike-Timing-Dependent Plasticity rule
   * @param {SynapticConnection} synapse
   * @param {number} deltaT = t_post - t_pre (in ms)
   */
  applyPlasticity(synapse, deltaT) {
    let deltaW = 0.0;

    if (deltaT > 0) {
      // Long-Term Potentiation (LTP): Pre preceded Post -> causal taint flow confirmed
      deltaW = this.aPlus * Math.exp(-deltaT / this.tauPlusMs);
      synapse.potentiationCount++;
      this.totalPotentiations++;
    } else if (deltaT < 0) {
      // Long-Term Depression (LTD): Post preceded Pre -> non-causal or sanitization bypass
      deltaW = -this.aMinus * Math.exp(deltaT / this.tauMinusMs);
      synapse.depressionCount++;
      this.totalDepressions++;
    } else {
      // Synchronous co-firing: immediate potentiation
      deltaW = this.aPlus;
      synapse.potentiationCount++;
      this.totalPotentiations++;
    }

    if (this.plasticityMode === PlasticityMode.HOMEOSTATIC_BOUNDED) {
      // Homeostatic soft-bounding: scaling dampens near boundaries
      if (deltaW > 0) {
        deltaW *= (this.maxWeight - synapse.weight) / (this.maxWeight - this.minWeight);
      } else {
        deltaW *= (synapse.weight - this.minWeight) / (this.maxWeight - this.minWeight);
      }
    }

    synapse.lastDeltaW = deltaW;
    synapse.weight = Math.max(this.minWeight, Math.min(this.maxWeight, synapse.weight + deltaW));
    return synapse.weight;
  }

  /**
   * Calibrate attention score of an AST sink using learned synaptic weights from reachable sources
   * @param {string} sinkNeuronId
   * @param {number} [baselineAttentionScore=5.0] [0, 10]
   * @returns {{ sinkId: string, baselineScore: number, calibratedScore: number, amplificationFactor: number, contributingSynapses: number }}
   */
  calibrateSinkAttention(sinkNeuronId, baselineAttentionScore = 5.0) {
    let totalWeight = 0.0;
    let count = 0;

    for (const [key, synapse] of this.synapses.entries()) {
      if (synapse.postNeuronId === sinkNeuronId) {
        totalWeight += synapse.weight;
        count++;
      }
    }

    // Default to 1.0 amplification if no incoming connections exist
    const effectiveWeight = count > 0 ? totalWeight / count : 1.0;
    const amplificationFactor = Number(effectiveWeight.toFixed(4));
    const calibratedScore = Number(
      Math.max(0.0, Math.min(10.0, baselineAttentionScore * (effectiveWeight / 1.0))).toFixed(4)
    );

    return {
      sinkId: sinkNeuronId,
      baselineScore: Number(baselineAttentionScore.toFixed(4)),
      calibratedScore,
      amplificationFactor,
      contributingSynapses: count
    };
  }

  /**
   * Calibrate all registered sinks in the network
   * @param {Record<string, number>} [baselineMap={}] Map of sinkNeuronId -> baselineScore
   */
  calibrateAllSinks(baselineMap = {}) {
    const results = [];
    for (const [id, neuron] of this.neurons.entries()) {
      if (neuron.neuronType === StdpNeuronType.SINK) {
        const baseline = baselineMap[id] ?? 5.0;
        results.push(this.calibrateSinkAttention(id, baseline));
      }
    }
    return results;
  }

  /**
   * Generate signed learning receipt
   * @param {Record<string, number>} [baselineMap={}]
   * @returns {StdpLearningReceipt}
   */
  generateReceipt(baselineMap = {}) {
    const calibrations = this.calibrateAllSinks(baselineMap);
    const weights = Array.from(this.synapses.values()).map((s) => s.weight);

    const averageSynapticWeight =
      weights.length > 0
        ? Number((weights.reduce((a, b) => a + b, 0) / weights.length).toFixed(4))
        : 1.0;
    const maxSynapticWeight = weights.length > 0 ? Number(Math.max(...weights).toFixed(4)) : 1.0;
    const minSynapticWeight = weights.length > 0 ? Number(Math.min(...weights).toFixed(4)) : 1.0;

    const traceDigest = computeSha256(
      this.spikeHistory.map((s) => ({
        id: s.neuronId,
        t: s.timestampMs,
        h: s.eventHash
      }))
    );

    const receiptId = `STDP-RECEIPT-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

    return new StdpLearningReceipt({
      receiptId,
      plasticityMode: this.plasticityMode,
      totalSpikesIngested: this.spikeHistory.length,
      activeNeurons: this.neurons.size,
      activeSynapses: this.synapses.size,
      potentiationEvents: this.totalPotentiations,
      depressionEvents: this.totalDepressions,
      averageSynapticWeight,
      maxSynapticWeight,
      minSynapticWeight,
      sinkAttentionCalibrations: calibrations,
      traceDigest
    });
  }
}
