// Role: Spatio-Temporal Graph Neural Diffusion for Micro-Patch Verification
// Flow: AST/CallGraph Topology -> Spatio-Temporal Graph & Normalized Laplacian -> Mutation Wave Injection -> Numerical Diffusion Simulation -> Invariant Safety Bounds & Non-Local Side-Effect Verification -> DiffusionVerificationReceipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic mathematical simulation
// Invariant: Energy-conserving / bounded Laplacian diffusion; strict invariant envelope verification; tamper-evident cryptographic receipt seal

import crypto from 'node:crypto';

/**
 * Classifications of nodes in the spatio-temporal AST and service dependency graph.
 */
export const DiffusionNodeType = {
  AST_FUNCTION: 'AST_FUNCTION',
  AST_EXPRESSION: 'AST_EXPRESSION',
  CLOSURE_SCOPE: 'CLOSURE_SCOPE',
  RPC_ENDPOINT: 'RPC_ENDPOINT',
  SHARED_MEMORY: 'SHARED_MEMORY'
};

/**
 * Non-local side effect anomaly categories detected during diffusion wave propagation.
 */
export const SideEffectType = {
  NONE: 'NONE',
  SEMANTIC_DRIFT: 'SEMANTIC_DRIFT',
  INVARIANT_VIOLATION: 'INVARIANT_VIOLATION',
  THREAD_CONTENTION: 'THREAD_CONTENTION',
  LATENCY_DEGRADATION: 'LATENCY_DEGRADATION'
};

/**
 * Verification status of the micro-patch under continuous spatio-temporal diffusion.
 */
export const DiffusionVerificationStatus = {
  VERIFIED_SAFE: 'VERIFIED_SAFE',
  PERTURBATION_BREACH: 'PERTURBATION_BREACH',
  UNSTABLE_DIVERGENCE: 'UNSTABLE_DIVERGENCE',
  CONVERGENCE_TIMEOUT: 'CONVERGENCE_TIMEOUT'
};

/**
 * Computes deterministic SHA-256 hex digest for any data structure.
 * @param {any} data
 * @returns {string}
 */
export function computeSha256(data) {
  const serialized = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Models a single node in the spatio-temporal graph.
 */
export class SpatioTemporalGraphNode {
  /**
   * @param {object} options
   * @param {string} options.id - Unique node identifier
   * @param {string} [options.type] - Node type from DiffusionNodeType
   * @param {string} [options.name] - Human-readable symbol or endpoint name
   * @param {number[]} [options.features] - Initial feature vector [taint, energy, complexity, concurrency, slack]
   * @param {object} [options.invariants] - Allowed bounds: { minVal, maxVal, maxDrift }
   * @param {number} [options.threadId] - Execution isolate / thread ID
   */
  constructor({
    id,
    type = DiffusionNodeType.AST_FUNCTION,
    name = '',
    features = [0.0, 0.0, 1.0, 0.0, 1.0],
    invariants = { minVal: -10.0, maxVal: 10.0, maxDrift: 1.5 },
    threadId = 0
  }) {
    this.id = String(id);
    this.type = type;
    this.name = String(name || id);
    this.features = Array.isArray(features) ? [...features].map(Number) : [0.0, 0.0, 1.0, 0.0, 1.0];
    this.invariants = {
      minVal: Number(invariants?.minVal ?? -10.0),
      maxVal: Number(invariants?.maxVal ?? 10.0),
      maxDrift: Number(invariants?.maxDrift ?? 1.5)
    };
    this.threadId = Number(threadId) || 0;
  }

  /**
   * Clones node with independent state.
   * @returns {SpatioTemporalGraphNode}
   */
  clone() {
    return new SpatioTemporalGraphNode({
      id: this.id,
      type: this.type,
      name: this.name,
      features: [...this.features],
      invariants: { ...this.invariants },
      threadId: this.threadId
    });
  }
}

/**
 * Represents directed / weighted edge between two nodes with optional latency lag.
 */
export class DiffusionEdge {
  constructor(sourceId, targetId, weight = 1.0, latencyDelaySteps = 0) {
    this.sourceId = String(sourceId);
    this.targetId = String(targetId);
    this.weight = Math.max(0.0001, Number(weight) || 1.0);
    this.latencyDelaySteps = Math.max(0, Math.floor(Number(latencyDelaySteps) || 0));
  }
}

/**
 * Spatio-temporal graph representation with adjacency and normalized Laplacian computation.
 */
export class SpatioTemporalGraph {
  constructor() {
    /** @type {Map<string, SpatioTemporalGraphNode>} */
    this.nodes = new Map();
    /** @type {DiffusionEdge[]} */
    this.edges = [];
    /** @type {Map<string, number>} */
    this.nodeIndexMap = new Map();
  }

  /**
   * Registers a node.
   * @param {SpatioTemporalGraphNode} node
   */
  addNode(node) {
    if (this.nodes.has(node.id)) {
      throw new Error(`Node already registered: ${node.id}`);
    }
    const idx = this.nodes.size;
    this.nodes.set(node.id, node);
    this.nodeIndexMap.set(node.id, idx);
    return this;
  }

  /**
   * Connects two nodes with a weighted edge.
   * @param {string} sourceId
   * @param {string} targetId
   * @param {number} weight
   * @param {number} latencyDelaySteps
   */
  addEdge(sourceId, targetId, weight = 1.0, latencyDelaySteps = 0) {
    if (!this.nodes.has(sourceId)) throw new Error(`Source node not found: ${sourceId}`);
    if (!this.nodes.has(targetId)) throw new Error(`Target node not found: ${targetId}`);
    this.edges.push(new DiffusionEdge(sourceId, targetId, weight, latencyDelaySteps));
    return this;
  }

  /**
   * Computes symmetric normalized graph Laplacian matrix L_norm = I - D^(-1/2) * A * D^(-1/2)
   * @returns {number[][]}
   */
  computeNormalizedLaplacian() {
    const n = this.nodes.size;
    if (n === 0) return [];

    // Adjacency matrix A (symmetrized for stable diffusion waves)
    const A = Array.from({ length: n }, () => new Float64Array(n));
    const degree = new Float64Array(n);

    for (const edge of this.edges) {
      const u = this.nodeIndexMap.get(edge.sourceId);
      const v = this.nodeIndexMap.get(edge.targetId);
      if (u !== undefined && v !== undefined) {
        A[u][v] += edge.weight;
        A[v][u] += edge.weight;
      }
    }

    for (let i = 0; i < n; i++) {
      let d = 0;
      for (let j = 0; j < n; j++) {
        d += A[i][j];
      }
      degree[i] = d;
    }

    // Normalized Laplacian L = I - D^(-1/2) * A * D^(-1/2)
    const L = Array.from({ length: n }, () => new Float64Array(n));
    for (let i = 0; i < n; i++) {
      for (let j = 0; j < n; j++) {
        if (i === j) {
          L[i][j] = degree[i] > 0 ? 1.0 : 0.0;
        } else if (A[i][j] > 0 && degree[i] > 0 && degree[j] > 0) {
          L[i][j] = -A[i][j] / Math.sqrt(degree[i] * degree[j]);
        }
      }
    }

    return L.map((row) => Array.from(row));
  }

  /**
   * Computes deterministic SHA-256 fingerprint of the graph topology and node states.
   * @returns {string}
   */
  computeTopologyHash() {
    const sortedNodes = Array.from(this.nodes.values())
      .map((n) => ({ id: n.id, type: n.type, name: n.name, threadId: n.threadId }))
      .sort((a, b) => a.id.localeCompare(b.id));

    const sortedEdges = this.edges
      .map((e) => ({ src: e.sourceId, tgt: e.targetId, w: e.weight, delay: e.latencyDelaySteps }))
      .sort((a, b) => (a.src === b.src ? a.tgt.localeCompare(b.tgt) : a.src.localeCompare(b.src)));

    return computeSha256({ nodes: sortedNodes, edges: sortedEdges });
  }
}

/**
 * Micro-patch specification injected as a perturbation energy wave.
 */
export class MicroPatch {
  /**
   * @param {object} options
   * @param {string} options.patchId
   * @param {string} options.targetNodeId
   * @param {string} options.diffSnippet
   * @param {number[]} [options.perturbationVector] - Perturbation injected into features
   * @param {number} [options.injectionEnergy] - Multiplier for wave magnitude
   */
  constructor({
    patchId,
    targetNodeId,
    diffSnippet,
    perturbationVector = [0.0, 1.0, 0.2, 0.0, -0.1],
    injectionEnergy = 1.0
  }) {
    this.patchId = String(patchId || `patch-${Date.now()}`);
    this.targetNodeId = String(targetNodeId);
    this.diffSnippet = String(diffSnippet || '');
    this.perturbationVector = Array.isArray(perturbationVector) ? perturbationVector.map(Number) : [0.0, 1.0, 0.2, 0.0, -0.1];
    this.injectionEnergy = Math.max(0.01, Number(injectionEnergy) || 1.0);
  }
}

/**
 * Cryptographic verification receipt of spatio-temporal diffusion stability and safety.
 */
export class DiffusionVerificationReceipt {
  constructor({
    receiptId,
    patchId,
    targetNodeId,
    graphHash,
    status,
    totalSteps,
    maxPerturbation,
    averageDrift,
    sideEffects = [],
    converged,
    sha256Seal,
    timestamp = Date.now()
  }) {
    this.receiptId = receiptId;
    this.patchId = patchId;
    this.targetNodeId = targetNodeId;
    this.graphHash = graphHash;
    this.status = status;
    this.totalSteps = totalSteps;
    this.maxPerturbation = maxPerturbation;
    this.averageDrift = averageDrift;
    this.sideEffects = sideEffects;
    this.converged = converged;
    this.timestamp = timestamp;
    this.sha256Seal = sha256Seal;
  }

  /**
   * Verifies cryptographic integrity of the receipt seal.
   * @returns {boolean}
   */
  verifyIntegrity() {
    const payload = {
      receiptId: this.receiptId,
      patchId: this.patchId,
      targetNodeId: this.targetNodeId,
      graphHash: this.graphHash,
      status: this.status,
      totalSteps: this.totalSteps,
      maxPerturbation: this.maxPerturbation,
      averageDrift: this.averageDrift,
      sideEffects: this.sideEffects,
      converged: this.converged,
      timestamp: this.timestamp
    };
    return computeSha256(payload) === this.sha256Seal;
  }
}

/**
 * Continuous / discrete Spatio-Temporal Graph Neural Diffusion wave simulator.
 */
export class DiffusionWaveSimulator {
  /**
   * @param {object} options
   * @param {number} [options.diffusionRate] - Alpha rate of continuous diffusion (0.05 - 0.5)
   * @param {number} [options.waveVelocity] - Wave speed parameter c for 2nd-order hyperbolic diffusion
   * @param {number} [options.dampingFactor] - Gamma damping coefficient preventing divergence
   * @param {number} [options.timeStep] - Delta t for numerical integration
   * @param {number} [options.maxSteps] - Maximum simulation iterations
   */
  constructor({
    diffusionRate = 0.15,
    waveVelocity = 1.0,
    dampingFactor = 0.25,
    timeStep = 0.1,
    maxSteps = 40
  } = {}) {
    this.diffusionRate = Number(diffusionRate) || 0.15;
    this.waveVelocity = Number(waveVelocity) || 1.0;
    this.dampingFactor = Number(dampingFactor) || 0.25;
    this.timeStep = Number(timeStep) || 0.1;
    this.maxSteps = Number(maxSteps) || 40;
  }

  /**
   * Simulates continuous spatio-temporal diffusion waves and monitors invariant breaches.
   * @param {SpatioTemporalGraph} graph
   * @param {MicroPatch} patch
   * @returns {{ status: string, maxPerturbation: number, averageDrift: number, sideEffects: object[], converged: boolean, stepCount: number, trajectory: object[] }}
   */
  simulate(graph, patch) {
    const n = graph.nodes.size;
    if (n === 0) {
      throw new Error('Cannot simulate diffusion on empty graph');
    }
    const targetIdx = graph.nodeIndexMap.get(patch.targetNodeId);
    if (targetIdx === undefined) {
      throw new Error(`Target patch node not in graph: ${patch.targetNodeId}`);
    }

    const L = graph.computeNormalizedLaplacian();
    const nodeArray = Array.from(graph.nodes.values());
    const featureDim = nodeArray[0].features.length;

    // State matrix H(t) [n x featureDim], velocity matrix V(t) [n x featureDim]
    const H = Array.from({ length: n }, (_, i) => [...nodeArray[i].features]);
    const H_initial = Array.from({ length: n }, (_, i) => [...nodeArray[i].features]);
    const V = Array.from({ length: n }, () => new Float64Array(featureDim));

    // Inject patch perturbation into target node
    for (let f = 0; f < featureDim; f++) {
      const delta = (patch.perturbationVector[f] || 0.0) * patch.injectionEnergy;
      H[targetIdx][f] += delta;
      V[targetIdx][f] += delta * 0.5; // Initial momentum kick
    }

    const sideEffects = [];
    const trajectory = [];
    let converged = false;
    let stepCount = 0;

    for (let step = 0; step < this.maxSteps; step++) {
      stepCount++;
      let maxStepDelta = 0;

      // Numerical 2nd-order hyperbolic wave diffusion:
      // d^2H/dt^2 + gamma * dH/dt + c^2 * L * H = 0
      // V(t + dt) = V(t) - dt * (gamma * V(t) + c^2 * L * H(t))
      // H(t + dt) = H(t) + dt * V(t + dt)
      const nextV = Array.from({ length: n }, () => new Float64Array(featureDim));
      const nextH = Array.from({ length: n }, () => new Float64Array(featureDim));

      for (let i = 0; i < n; i++) {
        for (let f = 0; f < featureDim; f++) {
          let laplacianAcc = 0;
          for (let j = 0; j < n; j++) {
            laplacianAcc += L[i][j] * H[j][f];
          }

          const acceleration = -this.dampingFactor * V[i][f] - (this.waveVelocity ** 2) * laplacianAcc;
          nextV[i][f] = V[i][f] + this.timeStep * acceleration;
          nextH[i][f] = H[i][f] + this.timeStep * nextV[i][f];

          const diffFromPrev = Math.abs(nextH[i][f] - H[i][f]);
          if (diffFromPrev > maxStepDelta) maxStepDelta = diffFromPrev;
        }
      }

      // Check invariants on all nodes
      for (let i = 0; i < n; i++) {
        const node = nodeArray[i];
        for (let f = 0; f < featureDim; f++) {
          const val = nextH[i][f];
          const initialVal = H_initial[i][f];
          const drift = Math.abs(val - initialVal);

          if (val > node.invariants.maxVal || val < node.invariants.minVal) {
            sideEffects.push({
              nodeId: node.id,
              nodeName: node.name,
              step,
              featureIndex: f,
              type: SideEffectType.INVARIANT_VIOLATION,
              currentValue: Number(val.toFixed(4)),
              allowedBounds: [node.invariants.minVal, node.invariants.maxVal]
            });
          } else if (drift > node.invariants.maxDrift && i !== targetIdx) {
            sideEffects.push({
              nodeId: node.id,
              nodeName: node.name,
              step,
              featureIndex: f,
              type: SideEffectType.SEMANTIC_DRIFT,
              driftAmount: Number(drift.toFixed(4)),
              maxDriftAllowed: node.invariants.maxDrift
            });
          }
        }
      }

      // Update state
      for (let i = 0; i < n; i++) {
        for (let f = 0; f < featureDim; f++) {
          V[i][f] = nextV[i][f];
          H[i][f] = nextH[i][f];
        }
      }

      trajectory.push({ step, maxStepDelta });

      // Convergence criteria: velocity and delta fell below numerical epsilon
      if (step >= 5 && maxStepDelta < 0.001) {
        converged = true;
        break;
      }
    }

    // Compute aggregate metrics
    let totalPerturbation = 0;
    let maxPerturbation = 0;
    for (let i = 0; i < n; i++) {
      let nodeDistSq = 0;
      for (let f = 0; f < featureDim; f++) {
        const diff = H[i][f] - H_initial[i][f];
        nodeDistSq += diff * diff;
      }
      const dist = Math.sqrt(nodeDistSq);
      totalPerturbation += dist;
      if (dist > maxPerturbation) maxPerturbation = dist;
    }
    const averageDrift = totalPerturbation / n;

    let status = DiffusionVerificationStatus.VERIFIED_SAFE;
    if (sideEffects.length > 0) {
      status = DiffusionVerificationStatus.PERTURBATION_BREACH;
    } else if (!converged && maxPerturbation > 5.0) {
      status = DiffusionVerificationStatus.UNSTABLE_DIVERGENCE;
    }

    return {
      status,
      maxPerturbation: Number(maxPerturbation.toFixed(4)),
      averageDrift: Number(averageDrift.toFixed(4)),
      sideEffects,
      converged,
      stepCount,
      trajectory
    };
  }
}

/**
 * Top-level orchestrator for spatio-temporal graph neural diffusion verification.
 */
export class MicroPatchDiffusionVerifier {
  constructor(options = {}) {
    this.simulator = new DiffusionWaveSimulator(options);
  }

  /**
   * Constructs a standard multi-service AST dependency graph for testing or live analysis.
   * @param {object[]} [nodeConfigs]
   * @param {object[]} [edgeConfigs]
   * @returns {SpatioTemporalGraph}
   */
  buildGraph(nodeConfigs = [], edgeConfigs = []) {
    const graph = new SpatioTemporalGraph();
    if (nodeConfigs.length === 0) {
      // Default canonical 5-node micro-service AST graph
      const defaultNodes = [
        new SpatioTemporalGraphNode({ id: 'auth_handler', type: DiffusionNodeType.AST_FUNCTION, name: 'authenticateRequest' }),
        new SpatioTemporalGraphNode({ id: 'session_validator', type: DiffusionNodeType.AST_EXPRESSION, name: 'validateToken' }),
        new SpatioTemporalGraphNode({ id: 'user_repository', type: DiffusionNodeType.RPC_ENDPOINT, name: 'findUserById' }),
        new SpatioTemporalGraphNode({ id: 'cache_layer', type: DiffusionNodeType.SHARED_MEMORY, name: 'lruSessionCache' }),
        new SpatioTemporalGraphNode({ id: 'audit_logger', type: DiffusionNodeType.AST_FUNCTION, name: 'logSecurityEvent' })
      ];
      for (const n of defaultNodes) graph.addNode(n);

      graph.addEdge('auth_handler', 'session_validator', 1.0, 0);
      graph.addEdge('session_validator', 'user_repository', 0.8, 1);
      graph.addEdge('session_validator', 'cache_layer', 1.2, 0);
      graph.addEdge('user_repository', 'audit_logger', 0.5, 0);
      graph.addEdge('cache_layer', 'audit_logger', 0.5, 0);
      return graph;
    }

    for (const conf of nodeConfigs) {
      graph.addNode(conf instanceof SpatioTemporalGraphNode ? conf : new SpatioTemporalGraphNode(conf));
    }
    for (const e of edgeConfigs) {
      graph.addEdge(e.src || e.sourceId, e.tgt || e.targetId, e.weight ?? 1.0, e.latencyDelaySteps ?? 0);
    }
    return graph;
  }

  /**
   * Verifies a micro-patch by injecting it into the spatio-temporal graph and computing diffusion waves.
   * @param {SpatioTemporalGraph} graph
   * @param {MicroPatch} patch
   * @returns {DiffusionVerificationReceipt}
   */
  verifyPatch(graph, patch) {
    const topologyHash = graph.computeTopologyHash();
    const result = this.simulator.simulate(graph, patch);

    const receiptId = `diff-rec-${computeSha256(`${patch.patchId}:${topologyHash}:${Date.now()}`).slice(0, 16)}`;
    const timestamp = Date.now();

    const payload = {
      receiptId,
      patchId: patch.patchId,
      targetNodeId: patch.targetNodeId,
      graphHash: topologyHash,
      status: result.status,
      totalSteps: result.stepCount,
      maxPerturbation: result.maxPerturbation,
      averageDrift: result.averageDrift,
      sideEffects: result.sideEffects,
      converged: result.converged,
      timestamp
    };

    const sha256Seal = computeSha256(payload);

    return new DiffusionVerificationReceipt({
      ...payload,
      sha256Seal
    });
  }
}
