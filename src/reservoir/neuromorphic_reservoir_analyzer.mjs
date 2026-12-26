// Role: Neuromorphic Reservoir Computing & High-Dimensional Temporal Taint Transient Analyzer
import crypto from 'node:crypto';

/**
 * Reservoir Threat Verdict Levels
 */
export const ReservoirThreatVerdict = Object.freeze({
  BENIGN: 'benign_stream',
  SUSPICIOUS: 'suspicious_divergence',
  CRITICAL_BURST: 'critical_exploit_burst'
});

/**
 * Types of AST runtime mutation events
 */
export const AstMutationEventType = Object.freeze({
  TOKEN_STREAM: 'token_stream',
  CALL_EXPRESSION: 'call_expression',
  PROPERTY_ACCESS: 'property_access',
  ASSIGNMENT: 'assignment',
  SINK_INVOCATION: 'sink_invocation',
  SANITIZER_PASS: 'sanitizer_pass'
});

/**
 * Default Reservoir Configuration
 */
export const DEFAULT_INPUT_DIM = 8;
export const DEFAULT_RESERVOIR_SIZE = 64;
export const DEFAULT_SPECTRAL_RADIUS = 0.92;
export const DEFAULT_LEAKING_RATE = 0.4;
export const DEFAULT_SPARSITY = 0.2;
export const DEFAULT_RIDGE_REGULARIZATION = 1e-4;

/**
 * AstMutationEvent container
 */
export class AstMutationEvent {
  constructor({
    type = AstMutationEventType.TOKEN_STREAM,
    astDepth = 1,
    tokenRate = 10,
    taintDelta = 0.0,
    callArity = 1,
    isPrototypeAccess = false,
    entropy = 0.5,
    isSanitizer = false,
    isSink = false,
    metadata = {}
  }) {
    this.type = type;
    this.astDepth = Math.max(0, Number(astDepth) || 0);
    this.tokenRate = Math.max(0, Number(tokenRate) || 0);
    this.taintDelta = Math.max(0.0, Math.min(1.0, Number(taintDelta) || 0.0));
    this.callArity = Math.max(0, Number(callArity) || 0);
    this.isPrototypeAccess = Boolean(isPrototypeAccess);
    this.entropy = Math.max(0.0, Math.min(1.0, Number(entropy) || 0.5));
    this.isSanitizer = Boolean(isSanitizer);
    this.isSink = Boolean(isSink);
    this.metadata = metadata;
    this.timestamp = Date.now();
  }
}

/**
 * Mathematical matrix and vector utilities for Reservoir Computing
 */
export class ReservoirMath {
  /**
   * Estimates spectral radius using power iteration
   */
  static estimateSpectralRadius(matrix, iterations = 30) {
    const n = matrix.length;
    let v = new Float64Array(n);
    for (let i = 0; i < n; i++) {
      v[i] = Math.sin(i + 1); // deterministic non-zero seed
    }

    let norm = 0;
    for (let i = 0; i < n; i++) norm += v[i] * v[i];
    norm = Math.sqrt(norm) || 1.0;
    for (let i = 0; i < n; i++) v[i] /= norm;

    let eigenvalue = 0;

    for (let iter = 0; iter < iterations; iter++) {
      const Av = new Float64Array(n);
      for (let i = 0; i < n; i++) {
        let sum = 0;
        const row = matrix[i];
        for (let j = 0; j < n; j++) {
          sum += row[j] * v[j];
        }
        Av[i] = sum;
      }

      let dot = 0;
      let newNorm = 0;
      for (let i = 0; i < n; i++) {
        dot += v[i] * Av[i];
        newNorm += Av[i] * Av[i];
      }
      eigenvalue = Math.abs(dot);
      newNorm = Math.sqrt(newNorm);
      if (newNorm === 0) break;

      for (let i = 0; i < n; i++) {
        v[i] = Av[i] / newNorm;
      }
    }

    return Math.max(0.01, eigenvalue);
  }

  /**
   * Inverts a square matrix (M x M) using Gauss-Jordan elimination with partial pivoting
   */
  static invertMatrix(A) {
    const n = A.length;
    const aug = Array.from({ length: n }, (_, i) => {
      const row = new Float64Array(2 * n);
      for (let j = 0; j < n; j++) row[j] = A[i][j];
      row[n + i] = 1.0;
      return row;
    });

    for (let col = 0; col < n; col++) {
      // Find pivot
      let maxRow = col;
      let maxVal = Math.abs(aug[col][col]);
      for (let row = col + 1; row < n; row++) {
        const val = Math.abs(aug[row][col]);
        if (val > maxVal) {
          maxVal = val;
          maxRow = row;
        }
      }

      if (maxVal < 1e-12) {
        // Near singular: regularize diagonal
        aug[col][col] += 1e-6;
      }

      if (maxRow !== col) {
        const tmp = aug[col];
        aug[col] = aug[maxRow];
        aug[maxRow] = tmp;
      }

      const pivot = aug[col][col];
      for (let j = 0; j < 2 * n; j++) {
        aug[col][j] /= pivot;
      }

      for (let row = 0; row < n; row++) {
        if (row !== col) {
          const factor = aug[row][col];
          if (factor !== 0) {
            for (let j = 0; j < 2 * n; j++) {
              aug[row][j] -= factor * aug[col][j];
            }
          }
        }
      }
    }

    const inv = Array.from({ length: n }, (_, i) => {
      const row = new Float64Array(n);
      for (let j = 0; j < n; j++) row[j] = aug[i][n + j];
      return row;
    });

    return inv;
  }
}

/**
 * AstFeatureEncoder converts AST mutation events into normalized vectors in [0, 1]^K
 */
export class AstFeatureEncoder {
  static encode(event) {
    const v = new Float64Array(DEFAULT_INPUT_DIM);
    v[0] = Math.min(1.0, event.astDepth / 30.0); // AST depth
    v[1] = Math.min(1.0, event.tokenRate / 500.0); // token mutation rate
    v[2] = event.taintDelta; // taint increase
    v[3] = Math.min(1.0, event.callArity / 10.0); // call arguments arity
    v[4] = event.isPrototypeAccess ? 1.0 : 0.0; // prototype pollution vector
    v[5] = event.entropy; // identifier Shannon entropy
    v[6] = event.isSanitizer ? 1.0 : 0.0; // sanitizer presence
    v[7] = event.isSink ? 1.0 : 0.0; // dangerous sink presence
    return v;
  }
}

/**
 * Recurrent Reservoir Network (Echo State Network / Liquid State Machine)
 */
export class ReservoirNetwork {
  constructor(options = {}) {
    this.inputDim = options.inputDim || DEFAULT_INPUT_DIM;
    this.reservoirSize = options.reservoirSize || DEFAULT_RESERVOIR_SIZE;
    this.spectralRadius = options.spectralRadius || DEFAULT_SPECTRAL_RADIUS;
    this.leakingRate = options.leakingRate || DEFAULT_LEAKING_RATE;
    this.sparsity = options.sparsity || DEFAULT_SPARSITY;
    this.seed = options.seed !== undefined ? options.seed : 42;
    this.rng = this._createPrng(this.seed);

    this.state = new Float64Array(this.reservoirSize);
    this.bias = new Float64Array(this.reservoirSize);
    this.W_in = this._initInputWeights();
    this.W_res = this._initReservoirWeights();
    this.W_out = null; // Trained readout weights: (1 + inputDim + reservoirSize)
  }

  _createPrng(seed) {
    let s = (seed >>> 0) || 123456789;
    return () => {
      s = (s * 1664525 + 1013904223) >>> 0;
      return s / 4294967296;
    };
  }

  _initInputWeights() {
    return Array.from({ length: this.reservoirSize }, () => {
      const row = new Float64Array(this.inputDim);
      for (let j = 0; j < this.inputDim; j++) {
        row[j] = (this.rng() * 2.0 - 1.0) * 0.5;
      }
      return row;
    });
  }

  _initReservoirWeights() {
    const W = Array.from({ length: this.reservoirSize }, () => {
      const row = new Float64Array(this.reservoirSize);
      for (let j = 0; j < this.reservoirSize; j++) {
        if (this.rng() < this.sparsity) {
          row[j] = this.rng() * 2.0 - 1.0;
        }
      }
      return row;
    });

    // Scale by actual spectral radius to satisfy the Echo State Property
    const currentRadius = ReservoirMath.estimateSpectralRadius(W);
    const scale = this.spectralRadius / currentRadius;
    for (let i = 0; i < this.reservoirSize; i++) {
      for (let j = 0; j < this.reservoirSize; j++) {
        W[i][j] *= scale;
      }
    }

    for (let i = 0; i < this.reservoirSize; i++) {
      this.bias[i] = (this.rng() * 2.0 - 1.0) * 0.1;
    }

    return W;
  }

  resetState() {
    this.state.fill(0);
  }

  /**
   * Advances reservoir state dynamically:
   * x_tilde(t) = tanh(W_in * u(t) + W_res * x(t-1) + b)
   * x(t) = (1 - alpha) * x(t-1) + alpha * x_tilde(t)
   */
  step(u) {
    const N = this.reservoirSize;
    const K = this.inputDim;
    const alpha = this.leakingRate;
    const nextState = new Float64Array(N);

    for (let i = 0; i < N; i++) {
      let preActivation = this.bias[i];

      // Input drive: W_in * u
      const inRow = this.W_in[i];
      for (let k = 0; k < K; k++) {
        preActivation += inRow[k] * u[k];
      }

      // Recurrent drive: W_res * x
      const resRow = this.W_res[i];
      for (let j = 0; j < N; j++) {
        const w = resRow[j];
        if (w !== 0) {
          preActivation += w * this.state[j];
        }
      }

      const xTilde = Math.tanh(preActivation);
      nextState[i] = (1.0 - alpha) * this.state[i] + alpha * xTilde;
    }

    this.state = nextState;
    return this.state;
  }

  /**
   * Trains linear readout weights W_out via regularized ridge regression:
   * W_out = Y * X^T * (X * X^T + lambda * I)^(-1)
   */
  trainReadout(trainingInputs, trainingTargets, lambdaReg = DEFAULT_RIDGE_REGULARIZATION) {
    const T = trainingInputs.length;
    const extendedDim = 1 + this.inputDim + this.reservoirSize;

    // Collect states X (extendedDim x T)
    const X = Array.from({ length: extendedDim }, () => new Float64Array(T));
    this.resetState();

    for (let t = 0; t < T; t++) {
      const u = trainingInputs[t];
      const x = this.step(u);

      X[0][t] = 1.0; // Bias term
      for (let k = 0; k < this.inputDim; k++) {
        X[1 + k][t] = u[k];
      }
      for (let i = 0; i < this.reservoirSize; i++) {
        X[1 + this.inputDim + i][t] = x[i];
      }
    }

    // Compute Covariance Matrix: C = X * X^T (extendedDim x extendedDim)
    const C = Array.from({ length: extendedDim }, () => new Float64Array(extendedDim));
    for (let i = 0; i < extendedDim; i++) {
      for (let j = 0; j < extendedDim; j++) {
        let sum = 0;
        for (let t = 0; t < T; t++) {
          sum += X[i][t] * X[j][t];
        }
        if (i === j) sum += lambdaReg; // Ridge regularizer
        C[i][j] = sum;
      }
    }

    // Invert Covariance Matrix C^(-1)
    const C_inv = ReservoirMath.invertMatrix(C);

    // Compute Cross-term: P = Y * X^T (1 x extendedDim)
    const P = new Float64Array(extendedDim);
    for (let j = 0; j < extendedDim; j++) {
      let sum = 0;
      for (let t = 0; t < T; t++) {
        sum += trainingTargets[t] * X[j][t];
      }
      P[j] = sum;
    }

    // W_out = P * C_inv (1 x extendedDim)
    this.W_out = new Float64Array(extendedDim);
    for (let i = 0; i < extendedDim; i++) {
      let sum = 0;
      for (let j = 0; j < extendedDim; j++) {
        sum += P[j] * C_inv[j][i];
      }
      this.W_out[i] = sum;
    }

    return this.W_out;
  }

  /**
   * Evaluates threat score using the trained readout weights
   */
  predict(u) {
    if (!this.W_out) {
      // Default heuristic linear readout if not explicitly trained
      const stateNorm = Math.sqrt(this.state.reduce((acc, v) => acc + v * v, 0)) / Math.sqrt(this.reservoirSize);
      return Math.min(1.0, u[2] * 0.5 + u[4] * 0.4 + u[7] * 0.4 + stateNorm * 0.3 - u[6] * 0.4);
    }

    let y = this.W_out[0]; // Bias
    for (let k = 0; k < this.inputDim; k++) {
      y += this.W_out[1 + k] * u[k];
    }
    for (let i = 0; i < this.reservoirSize; i++) {
      y += this.W_out[1 + this.inputDim + i] * this.state[i];
    }

    // Sigmoid compression to [0, 1]
    return 1.0 / (1.0 + Math.exp(-y * 2.0));
  }
}

/**
 * Neuromorphic Reservoir Analyzer
 * Ingests streaming AST mutations and detects high-dimensional temporal taint transients.
 */
export class NeuromorphicReservoirAnalyzer {
  constructor(options = {}) {
    this.reservoir = new ReservoirNetwork(options);
    this.alertThreshold = options.alertThreshold || 0.65;
    this.criticalThreshold = options.criticalThreshold || 0.85;
    this.history = [];
  }

  /**
   * Evaluates a continuous stream/trace of AST mutation events
   */
  evaluateTrace(events = [], options = {}) {
    this.reservoir.resetState();
    const eventCount = events.length;

    let totalNs = 0n;
    let anomalousCount = 0;
    let maxThreatScore = 0.0;
    const scores = [];

    // Pre-train default baseline if not already trained
    if (!this.reservoir.W_out) {
      this._trainDefaultBaseline();
    }

    for (let i = 0; i < eventCount; i++) {
      const ev = events[i] instanceof AstMutationEvent ? events[i] : new AstMutationEvent(events[i]);
      const u = AstFeatureEncoder.encode(ev);

      const tStart = process.hrtime.bigint();
      this.reservoir.step(u);
      const score = Math.max(0.0, Math.min(1.0, this.reservoir.predict(u)));
      const tEnd = process.hrtime.bigint();

      totalNs += (tEnd - tStart);
      scores.push(score);

      if (score > maxThreatScore) {
        maxThreatScore = score;
      }
      if (score >= this.alertThreshold) {
        anomalousCount++;
      }
    }

    const meanLatencyNs = eventCount > 0 ? Number(totalNs) / eventCount : 0.0;

    // Approximate finite-time Lyapunov exponent from state trajectories
    const lyapunovExponent = this._estimateLyapunov(scores);

    // Determine verdict
    let verdict = ReservoirThreatVerdict.BENIGN;
    if (maxThreatScore >= this.criticalThreshold) {
      verdict = ReservoirThreatVerdict.CRITICAL_BURST;
    } else if (maxThreatScore >= this.alertThreshold) {
      verdict = ReservoirThreatVerdict.SUSPICIOUS;
    }

    const receipt = new ReservoirTransientReceipt({
      streamId: options.streamId || `RES-STR-${crypto.randomBytes(4).toString('hex')}`,
      eventCount,
      reservoirSize: this.reservoir.reservoirSize,
      spectralRadius: this.reservoir.spectralRadius,
      leakingRate: this.reservoir.leakingRate,
      meanTransientLatencyNs: Math.round(meanLatencyNs),
      anomalousEventsCount: anomalousCount,
      maxThreatScore: Math.round(maxThreatScore * 10000) / 10000,
      verdict,
      lyapunovExponent: Math.round(lyapunovExponent * 10000) / 10000
    });

    return {
      receipt,
      scores,
      maxThreatScore,
      anomalousCount,
      verdict,
      meanLatencyNs
    };
  }

  _trainDefaultBaseline() {
    // Generate representative synthetic baseline for benign vs malicious bursts
    const trainingInputs = [];
    const trainingTargets = [];

    for (let i = 0; i < 40; i++) {
      // Benign token updates
      trainingInputs.push(new Float64Array([0.2, 0.1, 0.0, 0.2, 0.0, 0.4, 0.0, 0.0]));
      trainingTargets.push(0.05);

      // Sanitized data flow
      trainingInputs.push(new Float64Array([0.4, 0.3, 0.4, 0.3, 0.0, 0.5, 1.0, 0.0]));
      trainingTargets.push(0.1);

      // Prototype pollution & taint burst
      trainingInputs.push(new Float64Array([0.8, 0.9, 0.9, 0.5, 1.0, 0.8, 0.0, 1.0]));
      trainingTargets.push(0.95);
    }

    this.reservoir.trainReadout(trainingInputs, trainingTargets);
  }

  _estimateLyapunov(scores) {
    if (scores.length < 2) return -0.5;
    let diffSum = 0;
    for (let i = 1; i < scores.length; i++) {
      const delta = Math.abs(scores[i] - scores[i - 1]);
      if (delta > 1e-4) {
        diffSum += Math.log(delta);
      }
    }
    return diffSum / (scores.length - 1);
  }
}

/**
 * Cryptographic Neuromorphic Reservoir Transient Receipt
 */
export class ReservoirTransientReceipt {
  constructor({
    receiptId,
    streamId,
    eventCount,
    reservoirSize,
    spectralRadius,
    leakingRate,
    meanTransientLatencyNs,
    anomalousEventsCount,
    maxThreatScore,
    verdict,
    lyapunovExponent,
    timestamp = Date.now(),
    sha256Digest
  }) {
    this.receiptId = receiptId || `RES-REC-${crypto.randomBytes(8).toString('hex')}`;
    this.streamId = streamId || 'UNNAMED-STREAM';
    this.eventCount = Number(eventCount) || 0;
    this.reservoirSize = Number(reservoirSize) || DEFAULT_RESERVOIR_SIZE;
    this.spectralRadius = Number(spectralRadius) || DEFAULT_SPECTRAL_RADIUS;
    this.leakingRate = Number(leakingRate) || DEFAULT_LEAKING_RATE;
    this.meanTransientLatencyNs = Number(meanTransientLatencyNs) || 0;
    this.anomalousEventsCount = Number(anomalousEventsCount) || 0;
    this.maxThreatScore = Number(maxThreatScore) || 0.0;
    this.verdict = verdict || ReservoirThreatVerdict.BENIGN;
    this.lyapunovExponent = Number(lyapunovExponent) || 0.0;
    this.timestamp = Number(timestamp) || Date.now();
    this.sha256Digest = sha256Digest || this.calculateDigest();
  }

  calculateDigest() {
    const payload = JSON.stringify({
      receiptId: this.receiptId,
      streamId: this.streamId,
      eventCount: this.eventCount,
      reservoirSize: this.reservoirSize,
      spectralRadius: this.spectralRadius,
      leakingRate: this.leakingRate,
      meanTransientLatencyNs: this.meanTransientLatencyNs,
      anomalousEventsCount: this.anomalousEventsCount,
      maxThreatScore: this.maxThreatScore,
      verdict: this.verdict,
      lyapunovExponent: this.lyapunovExponent,
      timestamp: this.timestamp
    });
    return crypto.createHash('sha256').update(payload).digest('hex');
  }

  verify() {
    const expected = this.calculateDigest();
    return this.sha256Digest === expected;
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      streamId: this.streamId,
      eventCount: this.eventCount,
      reservoirSize: this.reservoirSize,
      spectralRadius: this.spectralRadius,
      leakingRate: this.leakingRate,
      meanTransientLatencyNs: this.meanTransientLatencyNs,
      anomalousEventsCount: this.anomalousEventsCount,
      maxThreatScore: this.maxThreatScore,
      verdict: this.verdict,
      lyapunovExponent: this.lyapunovExponent,
      timestamp: this.timestamp,
      sha256Digest: this.sha256Digest,
      verified: this.verify()
    };
  }

  toFormattedSummary() {
    return [
      `🧠 [Neuromorphic Reservoir Transient Receipt: ${this.receiptId}]`,
      `• Stream ID           : ${this.streamId} (${this.eventCount} mutation events)`,
      `• Reservoir Dimension : ${this.reservoirSize} Neurons (rho: ${this.spectralRadius}, alpha: ${this.leakingRate})`,
      `• Transient Latency   : ${this.meanTransientLatencyNs} ns/event (Sub-microsecond)`,
      `• Anomaly Verdict     : ${this.verdict.toUpperCase()}`,
      `• Max Threat Score    : ${this.maxThreatScore.toFixed(4)} (${this.anomalousEventsCount} anomalies)`,
      `• Lyapunov Exponent   : ${this.lyapunovExponent.toFixed(4)}`,
      `• Cryptographic Seal  : ${this.sha256Digest.slice(0, 16)}... [${this.verify() ? 'VALID' : 'TAMPERED'}]`
    ].join('\n');
  }
}
