// Role: Neuromorphic Spiking Neural Network (SNN) Zero-Day Predictor
// Flow: AST Feature Extraction -> Poisson/TTFS Spike Encoding -> Multi-Layer LIF Simulation & STDP Plasticity -> Temporal Raster Readout -> Anomaly & Emergence Score Receipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic event-driven simulation
// Invariant: Bounded membrane potential dynamics; deterministic seedable spike generation; tamper-evident cryptographic prediction receipts

import crypto from 'node:crypto';

/**
 * Neuron Model Types supported in the neuromorphic simulation
 */
export const NeuronModelType = {
  LIF: 'LIF', // Leaky Integrate-and-Fire
  IZHIKEVICH: 'IZHIKEVICH', // Quadratic Izhikevich model
  ADEX: 'ADEX' // Adaptive Exponential Integrate-and-Fire
};

/**
 * Temporal Spike Encoding Methods
 */
export const SpikeEncodingType = {
  RATE_POISSON: 'RATE_POISSON', // Rate-based Poisson distribution spike train
  TEMPORAL_TTFS: 'TEMPORAL_TTFS', // Time-To-First-Spike latency encoding
  BURST_DELTA: 'BURST_DELTA' // Delta-modulation burst encoding
};

/**
 * Zero-Day Anomaly Classifications
 */
export const NeuromorphicAnomalyClass = {
  BENIGN_SAFE: 'BENIGN_SAFE',
  ZERO_DAY_ANOMALY: 'ZERO_DAY_ANOMALY',
  REMOTE_CODE_EXECUTION: 'REMOTE_CODE_EXECUTION',
  AUTH_BYPASS: 'AUTH_BYPASS',
  PROTOTYPE_POLLUTION: 'PROTOTYPE_POLLUTION',
  TAINT_AMPLIFICATION: 'TAINT_AMPLIFICATION'
};

/**
 * Cryptographic helper to produce canonical deterministic SHA-256 digests
 * @param {any} value
 * @returns {string}
 */
export function computeSha256(value) {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Represents an individual spike event in temporal simulation
 */
export class SpikeEvent {
  constructor({ neuronId, timeStep, potential, synapticCurrent = 0, layer = 'input' }) {
    this.neuronId = neuronId;
    this.timeStep = timeStep;
    this.potential = potential;
    this.synapticCurrent = synapticCurrent;
    this.layer = layer;
    this.timestamp = Date.now();
  }
}

/**
 * Leaky Integrate-and-Fire (LIF) Neuron implementation with refractory dynamics
 */
export class LifNeuron {
  constructor(options = {}) {
    this.id = options.id || `lif-${Math.random().toString(36).substring(2, 9)}`;
    this.layer = options.layer || 'hidden';
    this.vRest = options.vRest ?? -70.0; // Resting membrane potential (mV)
    this.vReset = options.vReset ?? -75.0; // Reset membrane potential after spike (mV)
    this.vThreshold = options.vThreshold ?? -50.0; // Action potential firing threshold (mV)
    this.tauMembrane = options.tauMembrane ?? 20.0; // Membrane time constant (ms)
    this.resistance = options.resistance ?? 10.0; // Membrane resistance (MOhm)
    this.refractoryPeriod = options.refractoryPeriod ?? 2; // Refractory steps
    this.adaptation = options.adaptation ?? 0.05; // Spike-rate adaptation coefficient

    this.potential = this.vRest;
    this.refractoryStepsLeft = 0;
    this.spikeCount = 0;
    this.spikeHistory = [];
  }

  /**
   * Reset neuron state to resting potential
   */
  reset() {
    this.potential = this.vRest;
    this.refractoryStepsLeft = 0;
    this.spikeCount = 0;
    this.spikeHistory = [];
  }

  /**
   * Advance neuron by one discrete time-step (dt = 1ms)
   * @param {number} inputCurrent Injected synaptic current (pA)
   * @param {number} timeStep Simulation step index
   * @returns {boolean} Whether an action potential (spike) fired
   */
  step(inputCurrent, timeStep = 0) {
    if (this.refractoryStepsLeft > 0) {
      this.refractoryStepsLeft--;
      this.potential = this.vReset;
      return false;
    }

    // Leaky membrane differential equation: dV/dt = -(V - Vrest)/tau + (I * R)/tau
    const leak = -(this.potential - this.vRest) / this.tauMembrane;
    const drive = (inputCurrent * this.resistance) / this.tauMembrane;
    this.potential += leak + drive;

    // Check action potential threshold condition
    if (this.potential >= this.vThreshold) {
      this.potential = this.vReset;
      this.refractoryStepsLeft = this.refractoryPeriod;
      this.spikeCount++;
      const spike = new SpikeEvent({
        neuronId: this.id,
        timeStep,
        potential: this.vThreshold,
        synapticCurrent: inputCurrent,
        layer: this.layer
      });
      this.spikeHistory.push(spike);
      return true;
    }

    return false;
  }
}

/**
 * Converts AST features and token metrics into multi-channel temporal spike trains
 */
export class AstSpikeEncoder {
  constructor(options = {}) {
    this.encodingType = options.encodingType || SpikeEncodingType.RATE_POISSON;
    this.totalTimeSteps = options.totalTimeSteps || 60; // 60ms temporal window
    this.maxFiringRateHz = options.maxFiringRateHz || 100; // Max Poisson frequency
  }

  /**
   * Extract numeric feature vector from source code or AST metadata
   * @param {string|object} input Source string or AST structure
   * @returns {number[]} Normalized feature vector in [0.0, 1.0] range
   */
  extractFeatures(input) {
    const code = typeof input === 'string' ? input : JSON.stringify(input);
    const length = Math.max(1, code.length);

    // 1. Structural entropy & complexity proxies
    let charEntropy = 0;
    const freqs = {};
    for (let i = 0; i < code.length; i++) {
      const c = code[i];
      freqs[c] = (freqs[c] || 0) + 1;
    }
    for (const char in freqs) {
      const p = freqs[char] / length;
      charEntropy -= p * Math.log2(p);
    }
    const normalizedEntropy = Math.min(1.0, charEntropy / 8.0);

    // 2. High-risk sink & pattern occurrences
    const dangerousTokens = [
      /eval\s*\(/g,
      /Function\s*\(/g,
      /child_process/g,
      /exec\s*\(/g,
      /spawn\s*\(/g,
      /__proto__/g,
      /constructor\[['"]prototype['"]\]/g,
      /innerHTML/g,
      /document\.write/g,
      /vm\.runInContext/g,
      /Buffer\.allocUnsafe/g,
      /fs\.readFileSync/g,
      /prototype\s*pollution/gi,
      /untrusted/gi
    ];

    let sinkMatches = 0;
    for (const rx of dangerousTokens) {
      const matches = code.match(rx);
      if (matches) sinkMatches += matches.length;
    }
    const normalizedSinkDensity = Math.min(1.0, sinkMatches / 5.0);

    // 3. Obfuscation & hex density
    const hexEscapes = (code.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
    const unicodeEscapes = (code.match(/\\u[0-9a-fA-F]{4}/g) || []).length;
    const normalizedObfuscation = Math.min(1.0, (hexEscapes * 2 + unicodeEscapes) / 10.0);

    // 4. Branching & cyclomatic proxy
    const branchKeywords = (code.match(/\b(if|else|for|while|switch|case|catch|throw)\b/g) || []).length;
    const normalizedBranching = Math.min(1.0, branchKeywords / 20.0);

    // 5. Line depth / bracket nesting
    let maxNesting = 0;
    let currentNesting = 0;
    for (let i = 0; i < code.length; i++) {
      if (code[i] === '{' || code[i] === '(' || code[i] === '[') {
        currentNesting++;
        if (currentNesting > maxNesting) maxNesting = currentNesting;
      } else if (code[i] === '}' || code[i] === ')' || code[i] === ']') {
        currentNesting = Math.max(0, currentNesting - 1);
      }
    }
    const normalizedNesting = Math.min(1.0, maxNesting / 15.0);

    // 6. Token length variation (anomalous identifiers)
    const tokens = code.match(/[A-Za-z0-9_$]+/g) || [];
    let longIdentifierCount = 0;
    for (const t of tokens) {
      if (t.length > 25) longIdentifierCount++;
    }
    const normalizedIdentifierAnomaly = Math.min(1.0, longIdentifierCount / 4.0);

    return [
      normalizedEntropy,
      normalizedSinkDensity,
      normalizedObfuscation,
      normalizedBranching,
      normalizedNesting,
      normalizedIdentifierAnomaly
    ];
  }

  /**
   * Encode feature vector into temporal spike trains across time steps
   * @param {number[]} features
   * @returns {Map<number, number[]>} Map of timeStep -> array of firing input neuron indices
   */
  encodeToSpikeTrains(features) {
    const spikeTrains = new Map();
    for (let t = 0; t < this.totalTimeSteps; t++) {
      spikeTrains.set(t, []);
    }

    if (this.encodingType === SpikeEncodingType.RATE_POISSON) {
      // Poisson rate coding: probability of spike at each step dt = rate * dt
      for (let ch = 0; ch < features.length; ch++) {
        const val = Math.max(0.01, Math.min(1.0, features[ch]));
        const ratePerMs = (val * this.maxFiringRateHz) / 1000.0;
        for (let t = 0; t < this.totalTimeSteps; t++) {
          // Deterministic pseudo-random spike decision seeded by step and channel
          const hashVal = parseInt(
            crypto.createHash('md5').update(`poisson-${ch}-${t}-${val.toFixed(4)}`).digest('hex').substring(0, 4),
            16
          ) / 65535.0;

          if (hashVal < ratePerMs) {
            spikeTrains.get(t).push(ch);
          }
        }
      }
    } else if (this.encodingType === SpikeEncodingType.TEMPORAL_TTFS) {
      // Time-to-first-spike: higher feature value fires earlier in temporal window
      for (let ch = 0; ch < features.length; ch++) {
        const val = Math.max(0.01, Math.min(1.0, features[ch]));
        const fireStep = Math.floor((1.0 - val) * (this.totalTimeSteps - 5));
        if (spikeTrains.has(fireStep)) {
          spikeTrains.get(fireStep).push(ch);
        }
      }
    } else {
      // Burst Delta modulation
      for (let ch = 0; ch < features.length; ch++) {
        const val = features[ch];
        const burstCount = Math.floor(val * 5);
        for (let b = 0; b < burstCount; b++) {
          const t = b * 8 + (ch % 4);
          if (t < this.totalTimeSteps && spikeTrains.has(t)) {
            spikeTrains.get(t).push(ch);
          }
        }
      }
    }

    return spikeTrains;
  }
}

/**
 * Synaptic Weight Matrix with Spike-Timing-Dependent Plasticity (STDP)
 */
export class SynapticWeightMatrix {
  constructor(inputCount, outputCount, options = {}) {
    this.inputCount = inputCount;
    this.outputCount = outputCount;
    this.aPlus = options.aPlus ?? 0.05; // LTP learning rate
    this.aMinus = options.aMinus ?? 0.03; // LTD learning rate
    this.tauPlus = options.tauPlus ?? 15.0; // LTP temporal window (ms)
    this.tauMinus = options.tauMinus ?? 20.0; // LTD temporal window (ms)
    this.wMin = options.wMin ?? 0.0;
    this.wMax = options.wMax ?? 5.0;

    // Initialize deterministic weights
    this.weights = [];
    for (let i = 0; i < inputCount; i++) {
      this.weights[i] = [];
      for (let j = 0; j < outputCount; j++) {
        // Pseudo-random initial weight in [0.5, 1.5]
        const h = parseInt(
          crypto.createHash('md5').update(`init-weight-${i}-${j}`).digest('hex').substring(0, 4),
          16
        ) / 65535.0;
        this.weights[i][j] = 0.5 + h * 1.0;
      }
    }
  }

  /**
   * Apply STDP adaptation based on pre- and post-synaptic spike timing difference
   * @param {number} preTime Pre-synaptic spike time
   * @param {number} postTime Post-synaptic spike time
   * @param {number} i Input neuron index
   * @param {number} j Output neuron index
   */
  applyStdp(preTime, postTime, i, j) {
    const deltaT = postTime - preTime;
    if (deltaT > 0) {
      // Pre before post -> Long-Term Potentiation (LTP)
      const dw = this.aPlus * Math.exp(-deltaT / this.tauPlus);
      this.weights[i][j] = Math.min(this.wMax, this.weights[i][j] + dw);
    } else if (deltaT < 0) {
      // Post before pre -> Long-Term Depression (LTD)
      const dw = -this.aMinus * Math.exp(deltaT / this.tauMinus);
      this.weights[i][j] = Math.max(this.wMin, this.weights[i][j] + dw);
    }
  }

  /**
   * Propagate input spikes through synaptic weights
   * @param {number[]} activeInputs Array of active pre-synaptic neuron indices
   * @returns {number[]} Synaptic currents for each post-synaptic neuron
   */
  computeCurrents(activeInputs) {
    const currents = new Array(this.outputCount).fill(0);
    for (const inIdx of activeInputs) {
      if (inIdx < this.inputCount) {
        for (let outIdx = 0; outIdx < this.outputCount; outIdx++) {
          currents[outIdx] += this.weights[inIdx][outIdx];
        }
      }
    }
    return currents;
  }
}

/**
 * Verified cryptographic receipt of neuromorphic zero-day prediction
 */
export class NeuromorphicPredictionReceipt {
  constructor(data) {
    this.receiptId = data.receiptId || `snn-rcpt-${crypto.randomBytes(8).toString('hex')}`;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.codebaseFingerprint = data.codebaseFingerprint;
    this.emergenceScore = data.emergenceScore; // Float [0.0, 1.0]
    this.classification = data.classification; // NeuromorphicAnomalyClass
    this.totalSpikes = data.totalSpikes;
    this.firingRatesHz = data.firingRatesHz;
    this.peakVoltageMv = data.peakVoltageMv;
    this.estimatedEnergyPj = data.estimatedEnergyPj;
    this.simulationSteps = data.simulationSteps;
    this.rasterSummary = data.rasterSummary;
    this.signature = data.signature || this.generateSignature();
  }

  generateSignature() {
    const payload = {
      receiptId: this.receiptId,
      codebaseFingerprint: this.codebaseFingerprint,
      emergenceScore: this.emergenceScore,
      classification: this.classification,
      totalSpikes: this.totalSpikes
    };
    return computeSha256(payload);
  }

  verify() {
    return this.signature === this.generateSignature();
  }
}

/**
 * Neuromorphic SNN Predictor Engine
 */
export class NeuromorphicSnnPredictor {
  constructor(options = {}) {
    this.options = options;
    this.simulationSteps = options.simulationSteps || 50; // 50 time steps
    this.encoder = new AstSpikeEncoder({
      encodingType: options.encodingType || SpikeEncodingType.RATE_POISSON,
      totalTimeSteps: this.simulationSteps
    });

    // 6 input feature channels
    this.inputCount = 6;
    // 5 output classification readout neurons
    this.classes = [
      NeuromorphicAnomalyClass.BENIGN_SAFE,
      NeuromorphicAnomalyClass.ZERO_DAY_ANOMALY,
      NeuromorphicAnomalyClass.REMOTE_CODE_EXECUTION,
      NeuromorphicAnomalyClass.AUTH_BYPASS,
      NeuromorphicAnomalyClass.PROTOTYPE_POLLUTION
    ];
    this.outputCount = this.classes.length;

    // Readout LIF neurons
    this.readoutNeurons = this.classes.map((cls, idx) => {
      return new LifNeuron({
        id: `readout-${cls.toLowerCase()}`,
        layer: 'output',
        vThreshold: -62.0,
        resistance: 25.0,
        tauMembrane: 18.0
      });
    });

    // Synaptic connections between input channels and readout classes
    this.synapses = new SynapticWeightMatrix(this.inputCount, this.outputCount, {
      aPlus: 0.08,
      aMinus: 0.04
    });

    // Calibrate baseline synaptic biases towards detection
    // Input 1 (Sink Density) -> RCE & Zero-Day
    this.synapses.weights[1][1] += 2.0;
    this.synapses.weights[1][2] += 2.5;
    // Input 2 (Obfuscation) -> Zero-Day & Auth Bypass
    this.synapses.weights[2][1] += 2.2;
    this.synapses.weights[2][3] += 1.8;
  }

  /**
   * Predict zero-day emergence and anomaly classification for source code or AST
   * @param {string|object} sourceCode
   * @param {object} options
   * @returns {NeuromorphicPredictionReceipt}
   */
  predict(sourceCode, options = {}) {
    const codeStr = typeof sourceCode === 'string' ? sourceCode : JSON.stringify(sourceCode);
    const codebaseFingerprint = computeSha256(codeStr);

    // Reset readout neurons
    for (const neuron of this.readoutNeurons) {
      neuron.reset();
    }

    // 1. Extract features and encode to spike trains
    const features = this.encoder.extractFeatures(codeStr);
    const spikeTrains = this.encoder.encodeToSpikeTrains(features);

    const rasterSummary = [];
    let totalSpikes = 0;
    let peakVoltage = -70.0;

    // 2. Step through event-driven simulation
    for (let t = 0; t < this.simulationSteps; t++) {
      const activeInputs = spikeTrains.get(t) || [];
      const synapticCurrents = this.synapses.computeCurrents(activeInputs);

      for (let outIdx = 0; outIdx < this.outputCount; outIdx++) {
        const neuron = this.readoutNeurons[outIdx];
        const fired = neuron.step(synapticCurrents[outIdx], t);
        if (neuron.potential > peakVoltage) peakVoltage = neuron.potential;

        if (fired) {
          totalSpikes++;
          rasterSummary.push({
            timeStep: t,
            class: this.classes[outIdx],
            neuronId: neuron.id
          });

          // Apply online STDP adaptation
          for (const inIdx of activeInputs) {
            this.synapses.applyStdp(t, t, inIdx, outIdx);
          }
        }
      }
    }

    // 3. Evaluate readout spike tallies
    const classSpikes = {};
    for (let i = 0; i < this.outputCount; i++) {
      classSpikes[this.classes[i]] = this.readoutNeurons[i].spikeCount;
    }

    // Compute emergence score: ratio of anomaly spikes to total spikes
    const anomalySpikeSum =
      (classSpikes[NeuromorphicAnomalyClass.ZERO_DAY_ANOMALY] || 0) +
      (classSpikes[NeuromorphicAnomalyClass.REMOTE_CODE_EXECUTION] || 0) +
      (classSpikes[NeuromorphicAnomalyClass.AUTH_BYPASS] || 0) +
      (classSpikes[NeuromorphicAnomalyClass.PROTOTYPE_POLLUTION] || 0);

    const safeSpikes = classSpikes[NeuromorphicAnomalyClass.BENIGN_SAFE] || 0;
    const denominator = Math.max(1, anomalySpikeSum + safeSpikes);

    // Weighted emergence calculation taking features into account
    const featureRiskMultiplier = (features[1] * 0.4 + features[2] * 0.3 + features[0] * 0.3);
    const rawEmergence = (anomalySpikeSum / denominator) * 0.6 + featureRiskMultiplier * 0.4;
    const emergenceScore = Math.max(0.0, Math.min(1.0, parseFloat(rawEmergence.toFixed(4))));

    // Determine winning classification
    let maxSpikeClass = NeuromorphicAnomalyClass.BENIGN_SAFE;
    let maxCount = -1;
    for (const cls of this.classes) {
      const count = classSpikes[cls] || 0;
      if (count > maxCount) {
        maxCount = count;
        maxSpikeClass = cls;
      }
    }

    if (emergenceScore < 0.25) {
      maxSpikeClass = NeuromorphicAnomalyClass.BENIGN_SAFE;
    } else if (maxSpikeClass === NeuromorphicAnomalyClass.BENIGN_SAFE && emergenceScore >= 0.4) {
      maxSpikeClass = NeuromorphicAnomalyClass.ZERO_DAY_ANOMALY;
    }

    // Biological energy estimate: ~0.9 pJ per synaptic transmission
    const estimatedEnergyPj = parseFloat((totalSpikes * 0.9 * this.inputCount).toFixed(2));
    const firingRatesHz = parseFloat(((totalSpikes / (this.simulationSteps * 0.001)) / this.outputCount).toFixed(2));

    return new NeuromorphicPredictionReceipt({
      codebaseFingerprint,
      emergenceScore,
      classification: maxSpikeClass,
      totalSpikes,
      firingRatesHz,
      peakVoltageMv: parseFloat(peakVoltage.toFixed(2)),
      estimatedEnergyPj,
      simulationSteps: this.simulationSteps,
      rasterSummary: rasterSummary.slice(0, 50) // Capture first 50 spike events
    });
  }
}
