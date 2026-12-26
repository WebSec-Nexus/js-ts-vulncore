// Role: Neuromorphic Cyber-Physical Digital Twin & Live State Synchronizer
// Flow: Real-Time Process Telemetry (Heap, Syscalls, AST Mutations) -> State Vector Construction -> Continuous Dynamical Integration -> Lyapunov Stability Analysis -> Predictive Anomaly Containment -> Merkle State Snapshot -> CyberPhysicalTwinReceipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic mathematical modeling
// Invariant: Conservative Lyapunov divergence tracking; bounded state updates; atomic virtual patch & containment triggering; cryptographic state seal

import crypto from 'node:crypto';

/**
 * Stability state classification of the cyber-physical digital twin runtime.
 */
export const TwinStabilityState = {
  STABLE: 'STABLE',                     // lambda <= 0.0: stable bounded attractor
  MARGINAL_DRIFT: 'MARGINAL_DRIFT',     // 0.0 < lambda <= 0.25: slight drift, monitoring elevated
  DIVERGENT: 'DIVERGENT',               // 0.25 < lambda <= 0.60: exponential divergence, automated mitigation
  CRITICAL_ANOMALY: 'CRITICAL_ANOMALY'  // lambda > 0.60: immediate process isolation / emergency containment
};

/**
 * Predictive containment actions triggered when divergence thresholds are breached.
 */
export const ContainmentAction = {
  NONE: 'NONE',
  ALERT_TELEMETRY: 'ALERT_TELEMETRY',
  RESTRICT_SYSCALLS: 'RESTRICT_SYSCALLS',
  FREEZE_TAINT_SINK: 'FREEZE_TAINT_SINK',
  APPLY_VIRTUAL_PATCH: 'APPLY_VIRTUAL_PATCH',
  ISOLATE_PROCESS: 'ISOLATE_PROCESS'
};

/**
 * Common syscall classifications monitored by the digital twin.
 */
export const SyscallCategory = {
  IO_READ: 'read',
  IO_WRITE: 'write',
  FS_OPEN: 'openat',
  MEM_MPROTECT: 'mprotect',
  PROC_EXEC: 'execve',
  PROC_CLONE: 'clone',
  NET_CONNECT: 'connect',
  PROC_EXIT: 'exit'
};

/**
 * Deterministic SHA-256 digest computation.
 * @param {any} data
 * @returns {string}
 */
export function computeSha256(data) {
  const serialized = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Represents a 6-dimensional state vector of the runtime environment.
 */
export class DigitalTwinStateVector {
  /**
   * @param {object} [init={}]
   * @param {number} [init.heapStress=0.0] - 0.0 to 1.0: heap memory saturation ratio
   * @param {number} [init.fragmentationIndex=0.0] - 0.0 to 1.0: heap fragmentation index
   * @param {number} [init.syscallEntropy=0.0] - 0.0 to 1.0: Shannon entropy of observed syscalls
   * @param {number} [init.taintDensity=0.0] - 0.0 to 1.0: ratio of tainted AST nodes in scope
   * @param {number} [init.mutationRate=0.0] - 0.0 to 1.0: live code mutation / dynamic evaluation rate
   * @param {number} [init.anomalyScore=0.0] - 0.0 to 1.0: aggregate anomaly metric
   */
  constructor(init = {}) {
    this.heapStress = this._clamp(init.heapStress ?? 0.0);
    this.fragmentationIndex = this._clamp(init.fragmentationIndex ?? 0.0);
    this.syscallEntropy = this._clamp(init.syscallEntropy ?? 0.0);
    this.taintDensity = this._clamp(init.taintDensity ?? 0.0);
    this.mutationRate = this._clamp(init.mutationRate ?? 0.0);
    this.anomalyScore = this._clamp(init.anomalyScore ?? 0.0);
  }

  _clamp(v) {
    if (typeof v !== 'number' || Number.isNaN(v)) return 0.0;
    return Math.max(0.0, Math.min(1.0, v));
  }

  /**
   * Converts state vector to numerical array.
   * @returns {number[]}
   */
  toArray() {
    return [
      this.heapStress,
      this.fragmentationIndex,
      this.syscallEntropy,
      this.taintDensity,
      this.mutationRate,
      this.anomalyScore
    ];
  }

  /**
   * Computes Euclidean distance to another state vector.
   * @param {DigitalTwinStateVector} other
   * @returns {number}
   */
  distanceTo(other) {
    const a = this.toArray();
    const b = other.toArray();
    let sumSq = 0;
    for (let i = 0; i < a.length; i++) {
      const diff = a[i] - b[i];
      sumSq += diff * diff;
    }
    return Math.sqrt(sumSq);
  }

  /**
   * Computes L2 Euclidean norm.
   * @returns {number}
   */
  norm() {
    const a = this.toArray();
    let sumSq = 0;
    for (let i = 0; i < a.length; i++) {
      sumSq += a[i] * a[i];
    }
    return Math.sqrt(sumSq);
  }

  /**
   * Clones this state vector.
   * @returns {DigitalTwinStateVector}
   */
  clone() {
    return new DigitalTwinStateVector({
      heapStress: this.heapStress,
      fragmentationIndex: this.fragmentationIndex,
      syscallEntropy: this.syscallEntropy,
      taintDensity: this.taintDensity,
      mutationRate: this.mutationRate,
      anomalyScore: this.anomalyScore
    });
  }

  /**
   * Blends this vector towards a target vector by a factor alpha (exponential smoothing).
   * @param {DigitalTwinStateVector} target
   * @param {number} alpha
   * @returns {DigitalTwinStateVector}
   */
  blend(target, alpha = 0.2) {
    const a = Math.max(0, Math.min(1, alpha));
    return new DigitalTwinStateVector({
      heapStress: this.heapStress * (1 - a) + target.heapStress * a,
      fragmentationIndex: this.fragmentationIndex * (1 - a) + target.fragmentationIndex * a,
      syscallEntropy: this.syscallEntropy * (1 - a) + target.syscallEntropy * a,
      taintDensity: this.taintDensity * (1 - a) + target.taintDensity * a,
      mutationRate: this.mutationRate * (1 - a) + target.mutationRate * a,
      anomalyScore: this.anomalyScore * (1 - a) + target.anomalyScore * a
    });
  }
}

/**
 * Computes Shannon entropy of an array of categorical observations (e.g. syscalls)
 * normalized against the total monitored alphabet size (default: 16).
 * @param {string[]} items
 * @param {number} [totalAlphabetSize=16]
 * @returns {number} Normalized entropy between 0.0 and 1.0
 */
export function computeCategoryEntropy(items, totalAlphabetSize = 16) {
  if (!items || items.length === 0) return 0.0;
  const counts = new Map();
  for (const item of items) {
    counts.set(item, (counts.get(item) || 0) + 1);
  }
  const n = items.length;
  let entropy = 0.0;
  for (const count of counts.values()) {
    const p = count / n;
    entropy -= p * Math.log2(p);
  }
  const maxEntropy = Math.log2(Math.max(2, totalAlphabetSize));
  return Math.min(1.0, entropy / maxEntropy);
}

/**
 * Cryptographic receipt documenting the digital twin state, Lyapunov stability, and active containment.
 */
export class CyberPhysicalTwinReceipt {
  /**
   * @param {object} params
   */
  constructor(params) {
    this.receiptId = params.receiptId || `twin-rec-${crypto.randomBytes(8).toString('hex')}`;
    this.twinId = params.twinId || 'twin-core-01';
    this.targetProcessId = params.targetProcessId || 'v8-isolate-main';
    this.epochStep = params.epochStep ?? 0;
    this.stateVector = params.stateVector instanceof DigitalTwinStateVector
      ? params.stateVector.toArray()
      : params.stateVector;
    this.lyapunovExponent = Number(Number(params.lyapunovExponent ?? 0).toFixed(6));
    this.stabilityState = params.stabilityState || TwinStabilityState.STABLE;
    this.activeContainments = Array.isArray(params.activeContainments) ? params.activeContainments : [];
    this.merkleStateRoot = params.merkleStateRoot || computeSha256(this.stateVector);
    this.timestamp = params.timestamp || new Date().toISOString();
    this.sha256Seal = params.sha256Seal || this._computeSeal();
  }

  _computeSeal() {
    const payload = {
      receiptId: this.receiptId,
      twinId: this.twinId,
      targetProcessId: this.targetProcessId,
      epochStep: this.epochStep,
      stateVector: this.stateVector,
      lyapunovExponent: this.lyapunovExponent,
      stabilityState: this.stabilityState,
      activeContainments: this.activeContainments,
      merkleStateRoot: this.merkleStateRoot,
      timestamp: this.timestamp
    };
    return computeSha256(payload);
  }

  verifyIntegrity() {
    const expected = this._computeSeal();
    if (this.sha256Seal !== expected) return false;
    if (this.stabilityState === TwinStabilityState.CRITICAL_ANOMALY && this.lyapunovExponent <= 0.60) {
      return false;
    }
    return true;
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      twinId: this.twinId,
      targetProcessId: this.targetProcessId,
      epochStep: this.epochStep,
      stateVector: this.stateVector,
      lyapunovExponent: this.lyapunovExponent,
      stabilityState: this.stabilityState,
      activeContainments: this.activeContainments,
      merkleStateRoot: this.merkleStateRoot,
      timestamp: this.timestamp,
      sha256Seal: this.sha256Seal
    };
  }

  toFormattedSummary() {
    return [
      `=== [Cyber-Physical Digital Twin & Live State Synchronizer Receipt] ===`,
      `Receipt ID:         ${this.receiptId}`,
      `Twin Target:        ${this.twinId} (PID: ${this.targetProcessId})`,
      `Epoch Step:         ${this.epochStep}`,
      `State Vector:       [heap: ${this.stateVector[0].toFixed(2)}, frag: ${this.stateVector[1].toFixed(2)}, ent: ${this.stateVector[2].toFixed(2)}, taint: ${this.stateVector[3].toFixed(2)}, mut: ${this.stateVector[4].toFixed(2)}, anom: ${this.stateVector[5].toFixed(2)}]`,
      `Lyapunov Exponent:  ${this.lyapunovExponent >= 0 ? '+' : ''}${this.lyapunovExponent} (lambda)`,
      `Stability State:    ${this.stabilityState}`,
      `Containment State:  ${this.activeContainments.length > 0 ? this.activeContainments.join(', ') : 'NONE (NORMAL OPERATION)'}`,
      `Merkle State Root:  ${this.merkleStateRoot}`,
      `Cryptographic Seal: ${this.sha256Seal}`,
      `Timestamp:          ${this.timestamp}`
    ].join('\n');
  }
}

/**
 * High-fidelity Cyber-Physical Digital Twin engine simulating live process dynamics.
 */
export class CyberPhysicalTwinEngine {
  /**
   * @param {object} [options={}]
   * @param {string} [options.twinId='twin-core-01']
   * @param {string} [options.targetProcessId='v8-isolate-main']
   * @param {number} [options.warnThreshold=0.25] - Lyapunov exponent warning threshold
   * @param {number} [options.critThreshold=0.60] - Lyapunov exponent critical containment threshold
   */
  constructor(options = {}) {
    this.twinId = options.twinId || 'twin-core-01';
    this.targetProcessId = options.targetProcessId || 'v8-isolate-main';
    this.warnThreshold = options.warnThreshold ?? 0.25;
    this.critThreshold = options.critThreshold ?? 0.60;
    this.baselineTolerance = options.baselineTolerance ?? 0.35;

    this.baselineState = new DigitalTwinStateVector({
      heapStress: 0.15,
      fragmentationIndex: 0.10,
      syscallEntropy: 0.35,
      taintDensity: 0.05,
      mutationRate: 0.02,
      anomalyScore: 0.05
    });

    this.currentState = this.baselineState.clone();
    this.epochStep = 0;
    this.history = [this.currentState.clone()];
    this.containments = [];
    this.lyapunovExponent = 0.0;
  }

  /**
   * Ingests a live runtime telemetry observation and updates the internal state vector.
   * @param {object} snapshot
   * @param {number} [snapshot.heapUsed] - Bytes used
   * @param {number} [snapshot.heapTotal] - Max / allocated heap
   * @param {string[]} [snapshot.syscalls] - Recent syscall sequence
   * @param {number} [snapshot.astMutations=0] - Dynamic evaluations / AST rewrites observed
   * @param {number} [snapshot.taintedNodes=0] - Tainted variables / expressions
   * @param {number} [snapshot.totalNodes=100] - Total AST nodes in scope
   * @returns {DigitalTwinStateVector} Updated state vector
   */
  ingestTelemetry(snapshot = {}) {
    this.epochStep++;

    const heapStress = (snapshot.heapTotal && snapshot.heapTotal > 0)
      ? Math.min(1.0, (snapshot.heapUsed || 0) / snapshot.heapTotal)
      : this.currentState.heapStress;

    const fragmentationIndex = snapshot.fragmentation ?? this.currentState.fragmentationIndex;
    const syscallEntropy = snapshot.syscalls && snapshot.syscalls.length > 0
      ? computeCategoryEntropy(snapshot.syscalls)
      : this.currentState.syscallEntropy;

    const taintDensity = (snapshot.totalNodes && snapshot.totalNodes > 0)
      ? Math.min(1.0, (snapshot.taintedNodes || 0) / snapshot.totalNodes)
      : this.currentState.taintDensity;

    const mutationRate = typeof snapshot.astMutations === 'number'
      ? Math.min(1.0, snapshot.astMutations / 10.0)
      : this.currentState.mutationRate;

    // Detect high-risk syscall sequences (e.g. execve or mprotect spikes)
    let seqRisk = 0.0;
    if (snapshot.syscalls) {
      if (snapshot.syscalls.includes(SyscallCategory.PROC_EXEC)) seqRisk += 0.4;
      if (snapshot.syscalls.includes(SyscallCategory.MEM_MPROTECT)) seqRisk += 0.3;
    }

    const anomalyScore = Math.min(1.0, (heapStress * 0.2) + (taintDensity * 0.3) + (mutationRate * 0.3) + (seqRisk * 0.2));

    const targetVector = new DigitalTwinStateVector({
      heapStress,
      fragmentationIndex,
      syscallEntropy,
      taintDensity,
      mutationRate,
      anomalyScore
    });

    // Smooth state transition via exponential integration
    this.currentState = this.currentState.blend(targetVector, 0.35);
    this.history.push(this.currentState.clone());
    if (this.history.length > 100) {
      this.history.shift();
    }

    this._updateLyapunovExponent();
    this._evaluateAutoContainment();

    return this.currentState;
  }

  /**
   * Advances the internal dynamical model by a discrete step dt.
   * Models spontaneous entropy dissipation / relaxation towards baseline in the absence of attacks.
   * @param {number} [dt=0.1]
   * @returns {DigitalTwinStateVector}
   */
  stepSimulation(dt = 0.1) {
    this.epochStep++;
    // Dissipative dynamical relaxation: dx/dt = -gamma * (x - x_baseline)
    const gamma = 0.05 * dt;
    this.currentState = this.currentState.blend(this.baselineState, gamma);
    this.history.push(this.currentState.clone());
    if (this.history.length > 100) {
      this.history.shift();
    }

    this._updateLyapunovExponent();
    this._evaluateAutoContainment();
    return this.currentState;
  }

  /**
   * Computes the maximum Lyapunov exponent lambda:
   * Models the rate of trajectory divergence relative to the nominal attractor basin.
   * Inside the attractor basin (weighted distance <= tolerance and low anomaly), lambda <= 0.
   * Outside, lambda > 0 scaling with the logarithm of distance ratio and anomaly score.
   * @private
   */
  _updateLyapunovExponent() {
    const weights = [0.2, 0.1, 0.1, 0.3, 0.3, 0.5];
    const a = this.currentState.toArray();
    const b = this.baselineState.toArray();
    let weightedSq = 0;
    for (let i = 0; i < a.length; i++) {
      const d = a[i] - b[i];
      weightedSq += weights[i] * (d * d);
    }
    const currentDistance = Math.sqrt(weightedSq);

    let rawLambda = 0.0;
    if (currentDistance <= this.baselineTolerance && this.currentState.anomalyScore < 0.35) {
      // Inward-attracting / bounded trajectory
      rawLambda = -0.4 * (1.0 - (currentDistance / this.baselineTolerance)) + (this.currentState.anomalyScore - 0.25) * 0.4;
    } else {
      // Divergent trajectory
      const divergenceRatio = Math.max(1.0, currentDistance / this.baselineTolerance);
      rawLambda = Math.log(divergenceRatio) * 0.75 + (this.currentState.anomalyScore - 0.25) * 1.2;
    }

    this.lyapunovExponent = Number(rawLambda.toFixed(6));
  }

  /**
   * Evaluates current stability and triggers containment if thresholds are exceeded.
   * @private
   */
  _evaluateAutoContainment() {
    this.containments = [];
    const lambda = this.lyapunovExponent;

    if (lambda > this.critThreshold || this.currentState.anomalyScore > 0.8) {
      this.containments.push(ContainmentAction.ISOLATE_PROCESS);
      this.containments.push(ContainmentAction.APPLY_VIRTUAL_PATCH);
      this.containments.push(ContainmentAction.FREEZE_TAINT_SINK);
    } else if (lambda > this.warnThreshold || this.currentState.anomalyScore > 0.5) {
      this.containments.push(ContainmentAction.FREEZE_TAINT_SINK);
      this.containments.push(ContainmentAction.RESTRICT_SYSCALLS);
      this.containments.push(ContainmentAction.ALERT_TELEMETRY);
    } else if (lambda > 0.05) {
      this.containments.push(ContainmentAction.ALERT_TELEMETRY);
    }
  }

  /**
   * Classifies current stability state.
   * @returns {string} TwinStabilityState
   */
  getStabilityState() {
    const lambda = this.lyapunovExponent;
    if (lambda > this.critThreshold) return TwinStabilityState.CRITICAL_ANOMALY;
    if (lambda > this.warnThreshold) return TwinStabilityState.DIVERGENT;
    if (lambda > 0.05) return TwinStabilityState.MARGINAL_DRIFT;
    return TwinStabilityState.STABLE;
  }

  /**
   * Computes Merkle state root over the history window.
   * @returns {string}
   */
  computeMerkleRoot() {
    let combined = '';
    for (const v of this.history) {
      combined = computeSha256(combined + JSON.stringify(v.toArray()));
    }
    return combined || computeSha256(this.currentState.toArray());
  }

  /**
   * Generates verifiable cryptographic receipt of the twin state snapshot.
   * @returns {CyberPhysicalTwinReceipt}
   */
  generateSnapshotReceipt() {
    return new CyberPhysicalTwinReceipt({
      twinId: this.twinId,
      targetProcessId: this.targetProcessId,
      epochStep: this.epochStep,
      stateVector: this.currentState,
      lyapunovExponent: this.lyapunovExponent,
      stabilityState: this.getStabilityState(),
      activeContainments: [...this.containments],
      merkleStateRoot: this.computeMerkleRoot()
    });
  }
}
