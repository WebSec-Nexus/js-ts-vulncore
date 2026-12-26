// Role: Hyperdimensional Riemannian Manifold Taint Geometry Subsystem
// Flow: AST / Call Graph / Taint Paths -> Non-Euclidean Hyperbolic Embedding (Poincaré Ball) -> Riemannian Metric & Geodesic Calculation -> Distortion Evaluation -> Cryptographic Geometry Receipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: Hyperbolic distance preservation, metric bounds, deterministic embedding, cryptographic receipts

import crypto from 'node:crypto';

/**
 * Computes deterministic pseudo-random float sequence [0, 1) from string seed using SHA-256.
 * @param {string} seed
 * @param {number} count
 * @returns {Float64Array}
 */
export function deterministicFloats(seed, count) {
  const result = new Float64Array(count);
  let hash = crypto.createHash('sha256').update(seed).digest();
  let byteOffset = 0;
  for (let i = 0; i < count; i++) {
    if (byteOffset + 4 > hash.length) {
      hash = crypto.createHash('sha256').update(hash).digest();
      byteOffset = 0;
    }
    const intVal = hash.readUInt32BE(byteOffset);
    result[i] = intVal / 4294967296.0;
    byteOffset += 4;
  }
  return result;
}

/**
 * High-dimensional Poincaré Ball Space for Non-Euclidean Hyperbolic Geometry.
 * Represents the manifold B_c^n = { x in R^n : c * ||x||^2 < 1 } with curvature c > 0.
 */
export class PoincareBallSpace {
  /**
   * @param {Object} [options]
   * @param {number} [options.dimension=16] Dimension of the embedding space
   * @param {number} [options.curvature=1.0] Curvature c > 0
   * @param {number} [options.epsilon=1e-6] Boundary margin for numerical stability
   */
  constructor({ dimension = 16, curvature = 1.0, epsilon = 1e-6 } = {}) {
    if (dimension < 2) throw new Error('Dimension must be at least 2');
    if (curvature <= 0) throw new Error('Curvature must be positive');
    this.dimension = dimension;
    this.curvature = curvature;
    this.epsilon = epsilon;
    this.maxRadius = (1.0 / Math.sqrt(curvature)) - epsilon;
  }

  /**
   * Euclidean norm ||x||.
   * @param {Float64Array|Array<number>} x
   * @returns {number}
   */
  norm(x) {
    let sum = 0;
    for (let i = 0; i < x.length; i++) {
      sum += x[i] * x[i];
    }
    return Math.sqrt(sum);
  }

  /**
   * Euclidean dot product <u, v>.
   * @param {Float64Array|Array<number>} u
   * @param {Float64Array|Array<number>} v
   * @returns {number}
   */
  dot(u, v) {
    let sum = 0;
    for (let i = 0; i < u.length; i++) {
      sum += u[i] * v[i];
    }
    return sum;
  }

  /**
   * Projects / clamps vector into the open Poincaré ball: ||x|| <= maxRadius.
   * @param {Float64Array|Array<number>} x
   * @returns {Float64Array}
   */
  project(x) {
    const res = new Float64Array(this.dimension);
    const n = this.norm(x);
    if (n === 0) return res;
    if (n > this.maxRadius) {
      const factor = (this.maxRadius * (1.0 - 1e-10)) / n;
      for (let i = 0; i < this.dimension; i++) {
        res[i] = (x[i] || 0) * factor;
      }
    } else {
      for (let i = 0; i < this.dimension; i++) {
        res[i] = x[i] || 0;
      }
    }
    return res;
  }

  /**
   * Conformal factor lambda_c(x) = 2 / (1 - c * ||x||^2).
   * @param {Float64Array|Array<number>} x
   * @returns {number}
   */
  conformalFactor(x) {
    const normSq = this.dot(x, x);
    const denom = Math.max(1e-15, 1.0 - this.curvature * normSq);
    return 2.0 / denom;
  }

  /**
   * Hyperbolic distance in Poincaré Ball:
   * d_c(u, v) = (1 / sqrt(c)) * arcosh(1 + 2 * c * ||u - v||^2 / ((1 - c*||u||^2) * (1 - c*||v||^2)))
   * @param {Float64Array|Array<number>} u
   * @param {Float64Array|Array<number>} v
   * @returns {number}
   */
  distance(u, v) {
    const uProj = this.project(u);
    const vProj = this.project(v);

    let diffSq = 0;
    for (let i = 0; i < this.dimension; i++) {
      const d = uProj[i] - vProj[i];
      diffSq += d * d;
    }

    const uNormSq = this.dot(uProj, uProj);
    const vNormSq = this.dot(vProj, vProj);

    const denomU = Math.max(1e-15, 1.0 - this.curvature * uNormSq);
    const denomV = Math.max(1e-15, 1.0 - this.curvature * vNormSq);

    const alpha = 1.0 + (2.0 * this.curvature * diffSq) / (denomU * denomV);
    // Stable arcosh(alpha) = ln(alpha + sqrt(alpha^2 - 1))
    const clampedAlpha = Math.max(1.0, alpha);
    const arcoshVal = Math.log(clampedAlpha + Math.sqrt(Math.max(0, clampedAlpha * clampedAlpha - 1.0)));

    return (1.0 / Math.sqrt(this.curvature)) * arcoshVal;
  }

  /**
   * Möbius Addition:
   * u \oplus_c v = [ (1 + 2c<u,v> + c||v||^2)u + (1 - c||u||^2)v ] / [ 1 + 2c<u,v> + c^2||u||^2||v||^2 ]
   * @param {Float64Array|Array<number>} u
   * @param {Float64Array|Array<number>} v
   * @returns {Float64Array}
   */
  mobiusAdd(u, v) {
    const uProj = this.project(u);
    const vProj = this.project(v);

    const uDotV = this.dot(uProj, vProj);
    const uNormSq = this.dot(uProj, uProj);
    const vNormSq = this.dot(vProj, vProj);
    const c = this.curvature;

    const denom = Math.max(1e-15, 1.0 + 2.0 * c * uDotV + c * c * uNormSq * vNormSq);
    const scalarU = 1.0 + 2.0 * c * uDotV + c * vNormSq;
    const scalarV = 1.0 - c * uNormSq;

    const res = new Float64Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) {
      res[i] = (scalarU * uProj[i] + scalarV * vProj[i]) / denom;
    }
    return this.project(res);
  }

  /**
   * Exponential map exp_x^c(v) from tangent space T_x B_c^n to manifold B_c^n.
   * @param {Float64Array|Array<number>} x Base point on manifold
   * @param {Float64Array|Array<number>} v Tangent vector
   * @returns {Float64Array}
   */
  expMap(x, v) {
    const xProj = this.project(x);
    const vNorm = this.norm(v);
    if (vNorm < 1e-15) return xProj;

    const c = this.curvature;
    const sqrtC = Math.sqrt(c);
    const lambda = this.conformalFactor(xProj);
    const factor = Math.tanh(sqrtC * (lambda * vNorm) / 2.0) / (sqrtC * vNorm);

    const scaledV = new Float64Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) {
      scaledV[i] = (v[i] || 0) * factor;
    }

    return this.mobiusAdd(xProj, scaledV);
  }

  /**
   * Logarithmic map log_x^c(y) from manifold B_c^n to tangent space T_x B_c^n.
   * @param {Float64Array|Array<number>} x Base point on manifold
   * @param {Float64Array|Array<number>} y Target point on manifold
   * @returns {Float64Array}
   */
  logMap(x, y) {
    const xProj = this.project(x);
    const yProj = this.project(y);

    const negX = new Float64Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) negX[i] = -xProj[i];

    const diff = this.mobiusAdd(negX, yProj);
    const diffNorm = this.norm(diff);
    const res = new Float64Array(this.dimension);
    if (diffNorm < 1e-15) return res;

    const c = this.curvature;
    const sqrtC = Math.sqrt(c);
    const lambda = this.conformalFactor(xProj);

    const arg = Math.min(1.0 - 1e-15, sqrtC * diffNorm);
    const artanhVal = 0.5 * Math.log((1.0 + arg) / (1.0 - arg));
    const factor = (2.0 / (sqrtC * lambda)) * (artanhVal / diffNorm);

    for (let i = 0; i < this.dimension; i++) {
      res[i] = diff[i] * factor;
    }
    return res;
  }

  /**
   * Geodesic interpolation between u and v at fraction t in [0, 1].
   * @param {Float64Array|Array<number>} u
   * @param {Float64Array|Array<number>} v
   * @param {number} t
   * @returns {Float64Array}
   */
  geodesic(u, v, t) {
    const uProj = this.project(u);
    const vProj = this.project(v);
    const logV = this.logMap(uProj, vProj);
    const scaled = new Float64Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) {
      scaled[i] = logV[i] * t;
    }
    return this.expMap(uProj, scaled);
  }

  /**
   * Hyperbolic radius / distance from the origin.
   * d_c(0, x) = (2 / sqrt(c)) * artanh(sqrt(c) * ||x||)
   * @param {Float64Array|Array<number>} x
   * @returns {number}
   */
  radius(x) {
    const xProj = this.project(x);
    const n = this.norm(xProj);
    const c = this.curvature;
    const sqrtC = Math.sqrt(c);
    const arg = Math.min(1.0 - 1e-15, sqrtC * n);
    return (2.0 / sqrtC) * 0.5 * Math.log((1.0 + arg) / (1.0 - arg));
  }

  /**
   * Generates deterministic vector inside the Poincaré ball from seed string.
   * @param {string} seed
   * @param {number} [targetRadius] Desired hyperbolic radius or normalized norm
   * @returns {Float64Array}
   */
  generateDeterministicVector(seed, targetRadius = null) {
    const raw = deterministicFloats(seed, this.dimension);
    // Center to [-1, 1]
    const vec = new Float64Array(this.dimension);
    for (let i = 0; i < this.dimension; i++) {
      vec[i] = raw[i] * 2.0 - 1.0;
    }
    const n = this.norm(vec);
    if (n === 0) return this.project(vec);

    let desiredNorm;
    if (targetRadius !== null && targetRadius >= 0) {
      // radius r -> norm = (1 / sqrt(c)) * tanh(r * sqrt(c) / 2)
      const rClamped = Math.min(20.0, targetRadius);
      desiredNorm = Math.min(this.maxRadius, (1.0 / Math.sqrt(this.curvature)) * Math.tanh((rClamped * Math.sqrt(this.curvature)) / 2.0));
    } else {
      // Default to 0.4 * maxRadius
      desiredNorm = this.maxRadius * 0.4;
    }

    const factor = desiredNorm / n;
    for (let i = 0; i < this.dimension; i++) {
      vec[i] *= factor;
    }
    return this.project(vec);
  }
}

/**
 * Hyperbolic AST & Call Graph Embedding Optimizer.
 * Maps discrete tree/graph nodes into Poincaré ball space minimizing non-Euclidean distortion.
 */
export class HyperbolicAstEmbedding {
  /**
   * @param {Object} [options]
   * @param {PoincareBallSpace} [options.space]
   * @param {number} [options.learningRate=0.02]
   * @param {number} [options.maxEpochs=50]
   */
  constructor({ space = null, learningRate = 0.02, maxEpochs = 50 } = {}) {
    this.space = space || new PoincareBallSpace({ dimension: 16, curvature: 1.0 });
    this.learningRate = learningRate;
    this.maxEpochs = maxEpochs;
    /** @type {Map<string, Float64Array>} */
    this.embeddings = new Map();
  }

  /**
   * Embeds hierarchical tree structure into Poincaré ball.
   * Tree roots are placed near center (r ~ 0); children placed on concentric spheres with exponential radial expansion.
   * @param {Object} rootNode
   * @param {Function} getChildren (node) => Array<node>
   * @param {Function} getId (node) => string
   * @returns {Map<string, Float64Array>}
   */
  embedTree(rootNode, getChildren, getId) {
    if (!rootNode) return this.embeddings;

    // BFS traversal with depth tracking
    const queue = [{ node: rootNode, depth: 0, angleStart: 0, angleEnd: 2 * Math.PI, parentId: null }];
    const rootId = getId(rootNode);

    // Root at origin with small perturbation
    const rootVec = this.space.generateDeterministicVector(`${rootId}_root`, 0.01);
    this.embeddings.set(rootId, rootVec);

    while (queue.length > 0) {
      const { node, depth, angleStart, angleEnd, parentId } = queue.shift();
      const children = getChildren(node) || [];
      if (children.length === 0) continue;

      const sectorStep = (angleEnd - angleStart) / children.length;
      for (let i = 0; i < children.length; i++) {
        const child = children[i];
        const childId = getId(child);
        const childAngleStart = angleStart + i * sectorStep;
        const childAngleEnd = childAngleStart + sectorStep;
        const midAngle = (childAngleStart + childAngleEnd) / 2.0;

        // Hyperbolic radius increases with depth: r(d) = 1.0 * (depth + 1)
        const targetRadius = 0.8 * (depth + 1);

        // Vector with angle mapped to first 2 dimensions, higher dimensions pseudo-randomly seeded
        const baseVec = this.space.generateDeterministicVector(`${childId}_d${depth + 1}`, targetRadius);
        const norm = this.space.norm(baseVec);
        if (norm > 0) {
          const cosA = Math.cos(midAngle);
          const sinA = Math.sin(midAngle);
          // Modulate 2 primary coordinates
          const targetNorm = this.space.norm(baseVec);
          baseVec[0] = targetNorm * cosA * 0.7;
          baseVec[1] = targetNorm * sinA * 0.7;
        }

        const projected = this.space.project(baseVec);
        this.embeddings.set(childId, projected);

        queue.push({
          node: child,
          depth: depth + 1,
          angleStart: childAngleStart,
          angleEnd: childAngleEnd,
          parentId: childId
        });
      }
    }

    return this.embeddings;
  }

  /**
   * Refines embeddings via Riemannian Stochastic Gradient Descent (RSGD) on graph edge pairs.
   * @param {Array<{ u: string, v: string, targetDist: number }>} edges
   * @param {number} [epochs]
   */
  refineWithEdges(edges, epochs = null) {
    const numEpochs = epochs || this.maxEpochs;
    const lr = this.learningRate;

    for (let ep = 0; ep < numEpochs; ep++) {
      for (const edge of edges) {
        const embU = this.embeddings.get(edge.u);
        const embV = this.embeddings.get(edge.v);
        if (!embU || !embV) continue;

        const currentDist = this.space.distance(embU, embV);
        const error = currentDist - edge.targetDist;
        if (Math.abs(error) < 1e-4) continue;

        // Compute Riemannian gradients via logMap
        // grad_u = 2 * error * (-log_u(v) / max(eps, dist))
        const logUtoV = this.space.logMap(embU, embV);
        const logVtoU = this.space.logMap(embV, embU);

        const stepU = new Float64Array(this.space.dimension);
        const stepV = new Float64Array(this.space.dimension);

        const scale = (lr * error) / Math.max(1e-4, currentDist);
        for (let i = 0; i < this.space.dimension; i++) {
          stepU[i] = logUtoV[i] * scale;
          stepV[i] = logVtoU[i] * scale;
        }

        // Exponential map update on manifold
        const newU = this.space.expMap(embU, stepU);
        const newV = this.space.expMap(embV, stepV);

        this.embeddings.set(edge.u, newU);
        this.embeddings.set(edge.v, newV);
      }
    }
  }

  /**
   * Computes distortion metrics between graph shortest path distance and Poincaré hyperbolic distance.
   * @param {Array<{ u: string, v: string, graphDist: number }>} pairs
   * @returns {{ meanAbsoluteError: number, maxDistortion: number, averageRatio: number, pairsEvaluated: number }}
   */
  evaluateDistortion(pairs) {
    if (!pairs || pairs.length === 0) {
      return { meanAbsoluteError: 0, maxDistortion: 0, averageRatio: 1.0, pairsEvaluated: 0 };
    }

    let totalError = 0;
    let maxDistortion = 0;
    let totalRatio = 0;
    let count = 0;

    for (const pair of pairs) {
      const embU = this.embeddings.get(pair.u);
      const embV = this.embeddings.get(pair.v);
      if (!embU || !embV || pair.graphDist <= 0) continue;

      const hypDist = this.space.distance(embU, embV);
      const absError = Math.abs(hypDist - pair.graphDist);
      const ratio = hypDist / pair.graphDist;
      const distortion = Math.abs(ratio - 1.0);

      totalError += absError;
      totalRatio += ratio;
      if (distortion > maxDistortion) maxDistortion = distortion;
      count++;
    }

    if (count === 0) {
      return { meanAbsoluteError: 0, maxDistortion: 0, averageRatio: 1.0, pairsEvaluated: 0 };
    }

    return {
      meanAbsoluteError: Math.round((totalError / count) * 10000) / 10000,
      maxDistortion: Math.round(maxDistortion * 10000) / 10000,
      averageRatio: Math.round((totalRatio / count) * 10000) / 10000,
      pairsEvaluated: count
    };
  }
}

/**
 * Cryptographic Attestation Receipt for Riemannian Manifold Taint Geometry.
 */
export class ManifoldTaintGeometryReceipt {
  /**
   * @param {Object} params
   */
  constructor({
    timestamp,
    dimension,
    curvature,
    nodeCount,
    edgeCount,
    meanAbsoluteError,
    maxDistortion,
    averageRatio,
    maxHyperbolicRadius,
    hierarchyDepth,
    receiptHash = null
  }) {
    this.timestamp = timestamp || new Date().toISOString();
    this.dimension = dimension;
    this.curvature = curvature;
    this.nodeCount = nodeCount;
    this.edgeCount = edgeCount;
    this.meanAbsoluteError = meanAbsoluteError;
    this.maxDistortion = maxDistortion;
    this.averageRatio = averageRatio;
    this.maxHyperbolicRadius = maxHyperbolicRadius;
    this.hierarchyDepth = hierarchyDepth;
    this.receiptHash = receiptHash || this.computeHash();
  }

  computeHash() {
    const payload = JSON.stringify({
      timestamp: this.timestamp,
      dimension: this.dimension,
      curvature: this.curvature,
      nodeCount: this.nodeCount,
      edgeCount: this.edgeCount,
      meanAbsoluteError: this.meanAbsoluteError,
      maxDistortion: this.maxDistortion,
      averageRatio: this.averageRatio,
      maxHyperbolicRadius: this.maxHyperbolicRadius,
      hierarchyDepth: this.hierarchyDepth
    });
    return crypto.createHash('sha256').update(payload).digest('hex');
  }

  verifyIntegrity() {
    return this.receiptHash === this.computeHash();
  }
}

/**
 * Primary Engine: Hyperdimensional Riemannian Manifold Taint Geometry.
 * Unifies AST call graphs, variable taint flows, and non-Euclidean Poincaré embeddings.
 */
export class RiemannianTaintManifold {
  /**
   * @param {Object} [options]
   * @param {number} [options.dimension=16]
   * @param {number} [options.curvature=1.0]
   * @param {number} [options.learningRate=0.02]
   */
  constructor({ dimension = 16, curvature = 1.0, learningRate = 0.02 } = {}) {
    this.space = new PoincareBallSpace({ dimension, curvature });
    this.embeddingOptimizer = new HyperbolicAstEmbedding({
      space: this.space,
      learningRate
    });
    /** @type {Map<string, { id: string, type: string, file: string, line: number, depth: number }>} */
    this.nodes = new Map();
    /** @type {Array<{ from: string, to: string, weight: number, kind: string }>} */
    this.edges = [];
  }

  /**
   * Adds a node into the manifold registry.
   * @param {string} id
   * @param {Object} [metadata]
   */
  addNode(id, metadata = {}) {
    this.nodes.set(id, {
      id,
      type: metadata.type || 'AST_NODE',
      file: metadata.file || 'unknown',
      line: metadata.line || 0,
      depth: metadata.depth || 0,
      ...metadata
    });
  }

  /**
   * Adds a directed or undirected edge between two nodes.
   * @param {string} from
   * @param {string} to
   * @param {Object} [options]
   */
  addEdge(from, to, { weight = 1.0, kind = 'CALL' } = {}) {
    if (!this.nodes.has(from)) this.addNode(from);
    if (!this.nodes.has(to)) this.addNode(to);
    this.edges.push({ from, to, weight, kind });
  }

  /**
   * Ingests call graph from AST scanner into Riemannian manifold.
   * @param {Object} callGraph CallGraph or inter-file graph instance
   */
  ingestCallGraph(callGraph) {
    if (!callGraph) return;

    // Handle map or entries
    if (callGraph.adjacencyList instanceof Map) {
      for (const [caller, callees] of callGraph.adjacencyList.entries()) {
        this.addNode(caller, { type: 'CALLER' });
        if (Array.isArray(callees)) {
          for (const callee of callees) {
            const calleeId = typeof callee === 'string' ? callee : (callee.name || callee.id || 'anonymous');
            this.addNode(calleeId, { type: 'CALLEE' });
            this.addEdge(caller, calleeId, { weight: 1.0, kind: 'CALL_GRAPH' });
          }
        }
      }
    }
  }

  /**
   * Ingests taint flows (source -> intermediate -> sanitizer -> sink).
   * @param {Array<Object>} taintFlows
   */
  ingestTaintFlows(taintFlows) {
    if (!Array.isArray(taintFlows)) return;

    for (const flow of taintFlows) {
      const sourceId = flow.source?.id || `source_${flow.source?.name || 'input'}`;
      const sinkId = flow.sink?.id || `sink_${flow.sink?.name || 'exec'}`;
      this.addNode(sourceId, { type: 'TAINT_SOURCE', depth: 0 });
      this.addNode(sinkId, { type: 'TAINT_SINK', depth: 3 });

      let lastId = sourceId;
      if (Array.isArray(flow.steps)) {
        for (let i = 0; i < flow.steps.length; i++) {
          const step = flow.steps[i];
          const stepId = step.id || `step_${i}_${step.variable || 'var'}`;
          this.addNode(stepId, { type: 'TAINT_STEP', depth: i + 1 });
          this.addEdge(lastId, stepId, { weight: 1.0, kind: 'TAINT_PROPAGATION' });
          lastId = stepId;
        }
      }
      this.addEdge(lastId, sinkId, { weight: 1.0, kind: 'TAINT_SINK_FLOW' });
    }
  }

  /**
   * Solves hyperbolic embedding for all registered nodes and edges.
   */
  computeEmbeddings() {
    if (this.nodes.size === 0) return;

    // Find roots (in-degree 0) or pick first node
    const inDegrees = new Map();
    for (const node of this.nodes.keys()) inDegrees.set(node, 0);
    for (const edge of this.edges) {
      inDegrees.set(edge.to, (inDegrees.get(edge.to) || 0) + 1);
    }

    const roots = [];
    for (const [node, deg] of inDegrees.entries()) {
      if (deg === 0) roots.push(node);
    }
    const primaryRoot = roots.length > 0 ? roots[0] : this.nodes.keys().next().value;

    // Adjacency tree mapping
    const adj = new Map();
    for (const node of this.nodes.keys()) adj.set(node, []);
    for (const edge of this.edges) {
      if (adj.has(edge.from)) adj.get(edge.from).push(edge.to);
    }

    // Embed tree from primary root
    this.embeddingOptimizer.embedTree(
      primaryRoot,
      (nodeId) => adj.get(nodeId) || [],
      (nodeId) => nodeId
    );

    // Any orphaned nodes get radial placement
    let orphanIdx = 0;
    for (const node of this.nodes.keys()) {
      if (!this.embeddingOptimizer.embeddings.has(node)) {
        const vec = this.space.generateDeterministicVector(`orphan_${node}_${orphanIdx++}`, 1.2);
        this.embeddingOptimizer.embeddings.set(node, vec);
      }
    }

    // Refine with graph edges
    const trainingPairs = this.edges.map((e) => ({
      u: e.from,
      v: e.to,
      targetDist: e.weight
    }));
    if (trainingPairs.length > 0) {
      this.embeddingOptimizer.refineWithEdges(trainingPairs, 15);
    }
  }

  /**
   * Queries non-Euclidean hyperbolic distance between two nodes.
   * @param {string} nodeA
   * @param {string} nodeB
   * @returns {number}
   */
  getDistance(nodeA, nodeB) {
    const vecA = this.embeddingOptimizer.embeddings.get(nodeA);
    const vecB = this.embeddingOptimizer.embeddings.get(nodeB);
    if (!vecA || !vecB) return Infinity;
    return this.space.distance(vecA, vecB);
  }

  /**
   * Queries top-k nearest neighbors in hyperbolic space.
   * @param {string} targetNode
   * @param {number} [k=5]
   * @returns {Array<{ id: string, distance: number, metadata: Object }>}
   */
  queryNearestNeighbors(targetNode, k = 5) {
    const targetVec = this.embeddingOptimizer.embeddings.get(targetNode);
    if (!targetVec) return [];

    const results = [];
    for (const [id, vec] of this.embeddingOptimizer.embeddings.entries()) {
      if (id === targetNode) continue;
      const dist = this.space.distance(targetVec, vec);
      results.push({
        id,
        distance: Math.round(dist * 10000) / 10000,
        metadata: this.nodes.get(id) || {}
      });
    }

    results.sort((a, b) => a.distance - b.distance);
    return results.slice(0, k);
  }

  /**
   * Evaluates hierarchy depth score of a node based on hyperbolic radius.
   * Radial distance reflects hierarchical nesting level in Poincaré ball.
   * @param {string} nodeId
   * @returns {{ radius: number, norm: number, hierarchyScore: number }}
   */
  evaluateHierarchy(nodeId) {
    const vec = this.embeddingOptimizer.embeddings.get(nodeId);
    if (!vec) return { radius: 0, norm: 0, hierarchyScore: 0 };

    const norm = this.space.norm(vec);
    const radius = this.space.radius(vec);
    // Normalized hierarchy score [0.0 - 1.0]
    const hierarchyScore = Math.min(1.0, norm / this.space.maxRadius);

    return {
      radius: Math.round(radius * 10000) / 10000,
      norm: Math.round(norm * 10000) / 10000,
      hierarchyScore: Math.round(hierarchyScore * 10000) / 10000
    };
  }

  /**
   * Generates cryptographic attestation receipt for the manifold geometry.
   * @returns {ManifoldTaintGeometryReceipt}
   */
  generateReceipt() {
    let maxRadius = 0;
    for (const vec of this.embeddingOptimizer.embeddings.values()) {
      const r = this.space.radius(vec);
      if (r > maxRadius) maxRadius = r;
    }

    const testPairs = this.edges.map((e) => ({
      u: e.from,
      v: e.to,
      graphDist: e.weight
    }));

    const distortion = this.embeddingOptimizer.evaluateDistortion(testPairs);

    // Compute maximum hierarchy depth
    let maxDepth = 0;
    for (const node of this.nodes.values()) {
      if (node.depth > maxDepth) maxDepth = node.depth;
    }

    return new ManifoldTaintGeometryReceipt({
      dimension: this.space.dimension,
      curvature: this.space.curvature,
      nodeCount: this.nodes.size,
      edgeCount: this.edges.length,
      meanAbsoluteError: distortion.meanAbsoluteError,
      maxDistortion: distortion.maxDistortion,
      averageRatio: distortion.averageRatio,
      maxHyperbolicRadius: Math.round(maxRadius * 10000) / 10000,
      hierarchyDepth: Math.max(1, maxDepth)
    });
  }
}
