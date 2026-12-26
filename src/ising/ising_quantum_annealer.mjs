// Role: Quantum Spin-Glass Ising Annealing & Combinatorial Exploit Path Minimizer
import crypto from 'node:crypto';

/**
 * AST Node Category classification for Ising spin mapping
 */
export const AstNodeType = Object.freeze({
  SOURCE: 'source_input',
  PROPAGATION: 'propagation_hop',
  BRANCH: 'conditional_branch',
  SANITIZER: 'sanitizer_filter',
  SINK: 'sink_target',
  BENIGN: 'benign_call'
});

/**
 * Annealing schedule function types
 */
export const AnnealingScheduleType = Object.freeze({
  LINEAR: 'linear',
  COSINE: 'cosine',
  EXPONENTIAL: 'exponential'
});

/**
 * Default Ising & Annealing parameters
 */
export const DEFAULT_TROTTER_SLICES = 16;
export const DEFAULT_ANNEALING_STEPS = 200;
export const DEFAULT_INITIAL_TRANSVERSE_FIELD = 3.5;
export const DEFAULT_TEMPERATURE = 0.8;
export const DEFAULT_SANITIZER_PENALTY = 6.0;
export const DEFAULT_TARGET_INCENTIVE = 3.0;

/**
 * AstGraphNode representation for call-graph reachability
 */
export class AstGraphNode {
  constructor({ id, name = '', type = AstNodeType.PROPAGATION, baseTaint = 0.0, metadata = {} }) {
    if (!id || typeof id !== 'string') {
      throw new Error('AstGraphNode requires a non-empty string id');
    }
    this.id = id;
    this.name = name || id;
    this.type = type;
    this.baseTaint = Math.max(0.0, Math.min(1.0, Number(baseTaint) || 0.0));
    this.metadata = metadata;
  }
}

/**
 * AstGraphEdge representing call or data-flow between nodes
 */
export class AstGraphEdge {
  constructor({ from, to, weight = 1.0, transferRate = 0.95 }) {
    if (!from || !to) {
      throw new Error('AstGraphEdge requires valid "from" and "to" node IDs');
    }
    this.from = from;
    this.to = to;
    this.weight = Number(weight) || 1.0;
    this.transferRate = Math.max(0.0, Math.min(1.0, Number(transferRate) || 0.95));
  }
}

/**
 * Classical Ising Hamiltonian Model:
 * H(s) = - sum_{i < j} J_{ij} s_i s_j - sum_i h_i s_i
 * where s_i in {-1, +1}
 */
export class IsingModel {
  constructor(nodeIds = []) {
    this.nodeIds = [...nodeIds];
    this.nodeCount = this.nodeIds.length;
    this.nodeIndexMap = new Map();
    for (let i = 0; i < this.nodeCount; i++) {
      this.nodeIndexMap.set(this.nodeIds[i], i);
    }

    // Dense J coupling matrix (N x N)
    this.J = Array.from({ length: this.nodeCount }, () => new Float64Array(this.nodeCount));
    // External field vector h (N)
    this.h = new Float64Array(this.nodeCount);
  }

  setCoupling(nodeIdA, nodeIdB, value) {
    const i = this.nodeIndexMap.get(nodeIdA);
    const j = this.nodeIndexMap.get(nodeIdB);
    if (i !== undefined && j !== undefined && i !== j) {
      const v = Number(value) || 0.0;
      this.J[i][j] = v;
      this.J[j][i] = v;
    }
  }

  setField(nodeId, value) {
    const i = this.nodeIndexMap.get(nodeId);
    if (i !== undefined) {
      this.h[i] = Number(value) || 0.0;
    }
  }

  /**
   * Evaluates classical Hamiltonian energy E(s) for a given spin configuration s in {-1, +1}^N
   */
  calculateEnergy(spins) {
    if (spins.length !== this.nodeCount) {
      throw new Error(`Spin vector length ${spins.length} does not match model size ${this.nodeCount}`);
    }
    let energy = 0.0;

    // Interaction energy: - sum_{i < j} J_{ij} s_i s_j
    for (let i = 0; i < this.nodeCount; i++) {
      const si = spins[i];
      for (let j = i + 1; j < this.nodeCount; j++) {
        const Jij = this.J[i][j];
        if (Jij !== 0.0) {
          energy -= Jij * si * spins[j];
        }
      }
    }

    // External field energy: - sum_i h_i s_i
    for (let i = 0; i < this.nodeCount; i++) {
      const hi = this.h[i];
      if (hi !== 0.0) {
        energy -= hi * spins[i];
      }
    }

    return energy;
  }

  /**
   * Computes O(N) delta energy if spin at index k is flipped: s_k -> -s_k
   * Delta E = E(flipped) - E(current) = 2 s_k ( sum_{j != k} J_{kj} s_j + h_k )
   */
  calculateDeltaEnergy(spins, flipIndex) {
    const sk = spins[flipIndex];
    let localField = this.h[flipIndex];
    const row = this.J[flipIndex];
    for (let j = 0; j < this.nodeCount; j++) {
      if (j !== flipIndex && row[j] !== 0.0) {
        localField += row[j] * spins[j];
      }
    }
    return 2.0 * sk * localField;
  }
}

/**
 * AstIsingMapper translates an AST call-graph reachability trace into an Ising Hamiltonian
 */
export class AstIsingMapper {
  static mapCallGraph(astTrace, options = {}) {
    const nodes = (astTrace.nodes || []).map((n) => (n instanceof AstGraphNode ? n : new AstGraphNode(n)));
    const edges = (astTrace.edges || []).map((e) => (e instanceof AstGraphEdge ? e : new AstGraphEdge(e)));

    const nodeIds = nodes.map((n) => n.id);
    const model = new IsingModel(nodeIds);

    const targetIncentive = options.targetIncentive || DEFAULT_TARGET_INCENTIVE;
    const sanitizerPenalty = options.sanitizerPenalty || DEFAULT_SANITIZER_PENALTY;
    const couplingBase = options.couplingBase || 1.2;

    // 1. External field assignment based on AST node semantics
    for (const node of nodes) {
      if (node.type === AstNodeType.SOURCE) {
        // Positive incentive to activate source
        model.setField(node.id, targetIncentive * (1.0 + node.baseTaint * 0.5));
      } else if (node.type === AstNodeType.SINK) {
        // Positive incentive to activate sink target
        model.setField(node.id, targetIncentive * 1.2);
      } else if (node.type === AstNodeType.SANITIZER) {
        // Strong negative bias to penalize path traversing sanitizer
        model.setField(node.id, -sanitizerPenalty);
      } else if (node.type === AstNodeType.BRANCH) {
        // Mild negative bias representing branching guard condition
        model.setField(node.id, -0.3);
      } else {
        // Propagation / benign nodes: mild sparsity penalty to enforce minimal paths
        model.setField(node.id, -0.2);
      }
    }

    // 2. Pairwise coupling assignment based on call-graph flow
    for (const edge of edges) {
      const fromNode = nodes.find((n) => n.id === edge.from);
      const toNode = nodes.find((n) => n.id === edge.to);
      if (!fromNode || !toNode) continue;

      let coupling = couplingBase * edge.weight * edge.transferRate;

      // Antiferromagnetic repulsion if flow connects into or through sanitizer
      if (fromNode.type === AstNodeType.SANITIZER || toNode.type === AstNodeType.SANITIZER) {
        coupling = -sanitizerPenalty * 0.8;
      }

      model.setCoupling(edge.from, edge.to, coupling);
    }

    return { model, nodes, edges };
  }
}

/**
 * Simulated Transverse-Field Quantum Annealing (TFQA) Engine
 * using Suzuki-Trotter Path-Integral Monte Carlo (PIMC)
 */
export class QuantumAnnealer {
  constructor(options = {}) {
    this.trotterSlices = options.trotterSlices || DEFAULT_TROTTER_SLICES;
    this.steps = options.steps || DEFAULT_ANNEALING_STEPS;
    this.initialTransverseField = options.initialTransverseField || DEFAULT_INITIAL_TRANSVERSE_FIELD;
    this.temperature = options.temperature || DEFAULT_TEMPERATURE;
    this.scheduleType = options.scheduleType || AnnealingScheduleType.COSINE;
    this.seed = options.seed !== undefined ? options.seed : 42;
    this.rng = this._createPrng(this.seed);
  }

  _createPrng(seed) {
    let s = (seed >>> 0) || 123456789;
    return () => {
      s = (s * 1664525 + 1013904223) >>> 0;
      return s / 4294967296;
    };
  }

  _getTransverseField(stepRatio) {
    const gamma0 = this.initialTransverseField;
    const t = Math.max(0.0, Math.min(1.0, stepRatio));
    if (this.scheduleType === AnnealingScheduleType.LINEAR) {
      return gamma0 * (1.0 - t);
    } else if (this.scheduleType === AnnealingScheduleType.COSINE) {
      return gamma0 * Math.cos((Math.PI * t) / 2.0);
    } else if (this.scheduleType === AnnealingScheduleType.EXPONENTIAL) {
      return gamma0 * Math.exp(-4.0 * t);
    }
    return gamma0 * (1.0 - t);
  }

  /**
   * Runs Suzuki-Trotter Quantum Monte Carlo Annealing on the Ising model
   */
  anneal(model) {
    const N = model.nodeCount;
    const P = this.trotterSlices;
    const T = this.temperature;

    // Initialize P Trotter slices with random spins in {-1, +1}
    const slices = Array.from({ length: P }, () => {
      const arr = new Int8Array(N);
      for (let i = 0; i < N; i++) {
        arr[i] = this.rng() < 0.5 ? -1 : 1;
      }
      return arr;
    });

    let bestSpins = new Int8Array(N);
    let bestEnergy = Infinity;

    // Annealing loop over Monte Carlo steps
    for (let step = 0; step < this.steps; step++) {
      const stepRatio = step / Math.max(1, this.steps - 1);
      const gamma = this._getTransverseField(stepRatio);

      // Inter-slice coupling J_perp: -0.5 * ln(tanh(gamma / (P * T)))
      const arg = Math.max(1e-5, Math.min(0.99999, gamma / (P * T)));
      const Jperp = -0.5 * Math.log(Math.tanh(arg));

      // Sweep through all Trotter slices and spins
      for (let p = 0; p < P; p++) {
        const prevP = (p - 1 + P) % P;
        const nextP = (p + 1) % P;
        const currentSlice = slices[p];
        const prevSlice = slices[prevP];
        const nextSlice = slices[nextP];

        for (let i = 0; i < N; i++) {
          // Classical energy delta divided by Trotter slices
          const deltaClassical = model.calculateDeltaEnergy(currentSlice, i) / P;
          // Quantum transverse coupling delta with neighboring Trotter replicas
          const si = currentSlice[i];
          const deltaQuantum = 2.0 * si * Jperp * (prevSlice[i] + nextSlice[i]);

          const deltaTotal = deltaClassical + deltaQuantum;

          // Metropolis-Hastings acceptance condition
          if (deltaTotal <= 0.0 || this.rng() < Math.exp(-deltaTotal / T)) {
            currentSlice[i] = -si; // Flip accepted
          }
        }
      }

      // Check energies across slices at this step
      for (let p = 0; p < P; p++) {
        const energy = model.calculateEnergy(slices[p]);
        if (energy < bestEnergy) {
          bestEnergy = energy;
          bestSpins.set(slices[p]);
        }
      }
    }

    // Compute Trotter consensus coherence (tunneling fidelity)
    let coherenceSum = 0.0;
    for (let i = 0; i < N; i++) {
      let spinSum = 0;
      for (let p = 0; p < P; p++) {
        spinSum += slices[p][i];
      }
      coherenceSum += Math.abs(spinSum / P);
    }
    const tunnelingFidelity = coherenceSum / Math.max(1, N);

    // Estimate energy gap using second lowest energy state observed
    const sliceEnergies = slices.map((s) => model.calculateEnergy(s)).sort((a, b) => a - b);
    const uniqueEnergies = Array.from(new Set(sliceEnergies.map((e) => Math.round(e * 10000) / 10000)));
    const energyGap = uniqueEnergies.length > 1 ? Math.abs(uniqueEnergies[1] - uniqueEnergies[0]) : 0.45;

    return {
      bestSpins: Array.from(bestSpins),
      bestEnergy,
      tunnelingFidelity,
      energyGap,
      trotterSlices: P,
      steps: this.steps
    };
  }
}

/**
 * Combinatorial Exploit Path Minimizer
 */
export class ExploitPathMinimizer {
  static minimize(astTrace, options = {}) {
    const { model, nodes, edges } = AstIsingMapper.mapCallGraph(astTrace, options);
    const annealer = new QuantumAnnealer(options);
    const result = annealer.anneal(model);

    // Selected nodes are those where optimal spin is +1 (activated in exploit state)
    const selectedNodeIds = [];
    for (let i = 0; i < nodes.length; i++) {
      if (result.bestSpins[i] === 1) {
        selectedNodeIds.push(nodes[i].id);
      }
    }

    // Build directed reachability adjacency for path extraction
    const selectedSet = new Set(selectedNodeIds);
    const adj = new Map();
    for (const id of selectedNodeIds) {
      adj.set(id, []);
    }
    for (const edge of edges) {
      if (selectedSet.has(edge.from) && selectedSet.has(edge.to)) {
        adj.get(edge.from).push(edge.to);
      }
    }

    // Find valid path from source to sink among selected nodes
    const sources = nodes.filter((n) => n.type === AstNodeType.SOURCE && selectedSet.has(n.id)).map((n) => n.id);
    const sinks = new Set(nodes.filter((n) => n.type === AstNodeType.SINK && selectedSet.has(n.id)).map((n) => n.id));
    const sanitizers = new Set(nodes.filter((n) => n.type === AstNodeType.SANITIZER).map((n) => n.id));

    let exploitPath = [];
    let isExploitable = false;

    for (const src of sources) {
      const queue = [[src]];
      const visited = new Set([src]);

      while (queue.length > 0) {
        const path = queue.shift();
        const curr = path[path.length - 1];

        if (sinks.has(curr)) {
          // Check if path is sanitized
          const hitsSanitizer = path.some((nid) => sanitizers.has(nid));
          if (!hitsSanitizer) {
            exploitPath = path;
            isExploitable = true;
            break;
          }
        }

        const neighbors = adj.get(curr) || [];
        for (const next of neighbors) {
          if (!visited.has(next)) {
            visited.add(next);
            queue.push([...path, next]);
          }
        }
      }

      if (isExploitable) break;
    }

    const receipt = new QuantumAnnealingReceipt({
      graphId: options.graphId || `AST-ISIN-${crypto.randomBytes(4).toString('hex')}`,
      nodeCount: nodes.length,
      edgeCount: edges.length,
      trotterSlices: result.trotterSlices,
      steps: result.steps,
      scheduleType: annealer.scheduleType,
      groundStateEnergy: result.bestEnergy,
      energyGap: result.energyGap,
      tunnelingFidelity: result.tunnelingFidelity,
      selectedNodeIds,
      exploitPath,
      isExploitable
    });

    return {
      receipt,
      groundStateEnergy: result.bestEnergy,
      selectedNodeIds,
      exploitPath,
      isExploitable,
      tunnelingFidelity: result.tunnelingFidelity
    };
  }
}

/**
 * Cryptographic Quantum Annealing Attestation Receipt
 */
export class QuantumAnnealingReceipt {
  constructor({
    receiptId,
    graphId,
    nodeCount,
    edgeCount,
    trotterSlices,
    steps,
    scheduleType,
    groundStateEnergy,
    energyGap,
    tunnelingFidelity,
    selectedNodeIds = [],
    exploitPath = [],
    isExploitable = false,
    timestamp = Date.now(),
    sha256Digest
  }) {
    this.receiptId = receiptId || `QA-REC-${crypto.randomBytes(8).toString('hex')}`;
    this.graphId = graphId || 'UNNAMED-GRAPH';
    this.nodeCount = Number(nodeCount) || 0;
    this.edgeCount = Number(edgeCount) || 0;
    this.trotterSlices = Number(trotterSlices) || DEFAULT_TROTTER_SLICES;
    this.steps = Number(steps) || DEFAULT_ANNEALING_STEPS;
    this.scheduleType = scheduleType || AnnealingScheduleType.COSINE;
    this.groundStateEnergy = Number(groundStateEnergy) || 0.0;
    this.energyGap = Number(energyGap) || 0.0;
    this.tunnelingFidelity = Number(tunnelingFidelity) || 0.0;
    this.selectedNodeIds = [...selectedNodeIds];
    this.exploitPath = [...exploitPath];
    this.isExploitable = Boolean(isExploitable);
    this.timestamp = Number(timestamp) || Date.now();
    this.sha256Digest = sha256Digest || this.calculateDigest();
  }

  calculateDigest() {
    const payload = JSON.stringify({
      receiptId: this.receiptId,
      graphId: this.graphId,
      nodeCount: this.nodeCount,
      edgeCount: this.edgeCount,
      trotterSlices: this.trotterSlices,
      steps: this.steps,
      scheduleType: this.scheduleType,
      groundStateEnergy: Math.round(this.groundStateEnergy * 1000000) / 1000000,
      energyGap: Math.round(this.energyGap * 1000000) / 1000000,
      tunnelingFidelity: Math.round(this.tunnelingFidelity * 1000000) / 1000000,
      selectedNodeIds: this.selectedNodeIds,
      exploitPath: this.exploitPath,
      isExploitable: this.isExploitable,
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
      graphId: this.graphId,
      nodeCount: this.nodeCount,
      edgeCount: this.edgeCount,
      trotterSlices: this.trotterSlices,
      steps: this.steps,
      scheduleType: this.scheduleType,
      groundStateEnergy: this.groundStateEnergy,
      energyGap: this.energyGap,
      tunnelingFidelity: this.tunnelingFidelity,
      selectedNodeIds: this.selectedNodeIds,
      exploitPath: this.exploitPath,
      isExploitable: this.isExploitable,
      timestamp: this.timestamp,
      sha256Digest: this.sha256Digest,
      verified: this.verify()
    };
  }

  toFormattedSummary() {
    return [
      `⚛️  [Quantum Spin-Glass Ising Annealing Receipt: ${this.receiptId}]`,
      `• Graph ID            : ${this.graphId} (${this.nodeCount} nodes, ${this.edgeCount} edges)`,
      `• Annealing Config    : ${this.trotterSlices} Trotters, ${this.steps} Steps (${this.scheduleType})`,
      `• Ground State Energy : ${this.groundStateEnergy.toFixed(4)} (Gap: ${this.energyGap.toFixed(4)})`,
      `• Tunneling Fidelity  : ${(this.tunnelingFidelity * 100).toFixed(2)}%`,
      `• Exploit Reachability: ${this.isExploitable ? 'EXPLOITABLE (Path Found)' : 'PROTECTED (Sanitized / Unreachable)'}`,
      `• Exploit Trajectory  : ${this.exploitPath.length > 0 ? this.exploitPath.join(' ➔ ') : 'None'}`,
      `• Cryptographic Seal  : ${this.sha256Digest.slice(0, 16)}... [${this.verify() ? 'VALID' : 'TAMPERED'}]`
    ].join('\n');
  }
}
