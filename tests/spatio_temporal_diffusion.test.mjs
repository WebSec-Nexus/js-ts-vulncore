// Role: Unit & Integration Test Suite for Spatio-Temporal Graph Neural Diffusion
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DiffusionNodeType,
  SideEffectType,
  DiffusionVerificationStatus,
  SpatioTemporalGraphNode,
  SpatioTemporalGraph,
  MicroPatch,
  DiffusionVerificationReceipt,
  DiffusionWaveSimulator,
  MicroPatchDiffusionVerifier,
  computeSha256
} from '../src/diffusion/spatio_temporal_diffusion.mjs';

test('Spatio-Temporal Graph Neural Diffusion Suite', async (t) => {
  await t.test('Node & Graph topology construction and validation', () => {
    const graph = new SpatioTemporalGraph();
    const node1 = new SpatioTemporalGraphNode({
      id: 'node_alpha',
      type: DiffusionNodeType.AST_FUNCTION,
      name: 'alphaFunc',
      features: [0.1, 0.2, 1.0, 0.0, 0.5]
    });
    const node2 = new SpatioTemporalGraphNode({
      id: 'node_beta',
      type: DiffusionNodeType.RPC_ENDPOINT,
      name: 'betaRpc'
    });

    graph.addNode(node1);
    graph.addNode(node2);
    graph.addEdge('node_alpha', 'node_beta', 1.5, 1);

    assert.equal(graph.nodes.size, 2);
    assert.equal(graph.edges.length, 1);
    assert.throws(() => graph.addNode(node1), /already registered/);
    assert.throws(() => graph.addEdge('non_existent', 'node_beta'), /Source node not found/);

    const hash = graph.computeTopologyHash();
    assert.equal(typeof hash, 'string');
    assert.equal(hash.length, 64);
  });

  await t.test('Normalized Laplacian computation yields symmetric bounded values', () => {
    const graph = new SpatioTemporalGraph();
    const n1 = new SpatioTemporalGraphNode({ id: 'n1' });
    const n2 = new SpatioTemporalGraphNode({ id: 'n2' });
    const n3 = new SpatioTemporalGraphNode({ id: 'n3' });

    graph.addNode(n1).addNode(n2).addNode(n3);
    graph.addEdge('n1', 'n2', 1.0);
    graph.addEdge('n2', 'n3', 1.0);

    const L = graph.computeNormalizedLaplacian();
    assert.equal(L.length, 3);
    assert.equal(L[0].length, 3);

    // Diagonal elements should be 1.0 for connected nodes
    assert.ok(Math.abs(L[0][0] - 1.0) < 1e-6);
    assert.ok(Math.abs(L[1][1] - 1.0) < 1e-6);
    assert.ok(Math.abs(L[2][2] - 1.0) < 1e-6);

    // Off-diagonal symmetry: L[0][1] == L[1][0]
    assert.ok(Math.abs(L[0][1] - L[1][0]) < 1e-6);
  });

  await t.test('DiffusionWaveSimulator verifies safe, bounded micro-patch with convergence', () => {
    const verifier = new MicroPatchDiffusionVerifier({
      diffusionRate: 0.1,
      dampingFactor: 0.3,
      timeStep: 0.05,
      maxSteps: 30
    });

    const graph = verifier.buildGraph();
    const patch = new MicroPatch({
      patchId: 'patch-safe-001',
      targetNodeId: 'auth_handler',
      diffSnippet: '- req.query.id\n+ sanitize(req.query.id)',
      perturbationVector: [0.0, 0.2, 0.0, 0.0, 0.0],
      injectionEnergy: 0.5
    });

    const receipt = verifier.verifyPatch(graph, patch);
    assert.ok(receipt instanceof DiffusionVerificationReceipt);
    assert.equal(receipt.status, DiffusionVerificationStatus.VERIFIED_SAFE);
    assert.ok(receipt.maxPerturbation > 0);
    assert.ok(receipt.totalSteps > 0);
    assert.equal(receipt.sideEffects.length, 0);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('DiffusionWaveSimulator detects non-local invariant breach on excessive energy perturbation', () => {
    const verifier = new MicroPatchDiffusionVerifier({
      diffusionRate: 0.2,
      dampingFactor: 0.05, // low damping leads to large wave propagation
      timeStep: 0.1,
      maxSteps: 25
    });

    const graph = verifier.buildGraph();
    // Set tight drift limit on audit logger
    const loggerNode = graph.nodes.get('audit_logger');
    loggerNode.invariants.maxDrift = 0.05;

    const patch = new MicroPatch({
      patchId: 'patch-risky-002',
      targetNodeId: 'auth_handler',
      diffSnippet: '// Massive refactor without bounds check',
      perturbationVector: [2.5, 3.0, 1.5, 0.0, -1.0],
      injectionEnergy: 5.0
    });

    const receipt = verifier.verifyPatch(graph, patch);
    assert.equal(receipt.status, DiffusionVerificationStatus.PERTURBATION_BREACH);
    assert.ok(receipt.sideEffects.length > 0);
    const hasDriftOrViolation = receipt.sideEffects.some(
      (s) => s.type === SideEffectType.SEMANTIC_DRIFT || s.type === SideEffectType.INVARIANT_VIOLATION
    );
    assert.equal(hasDriftOrViolation, true);
    assert.equal(receipt.verifyIntegrity(), true);
  });

  await t.test('DiffusionVerificationReceipt detects tampering', () => {
    const verifier = new MicroPatchDiffusionVerifier();
    const graph = verifier.buildGraph();
    const patch = new MicroPatch({
      patchId: 'patch-tamper-check',
      targetNodeId: 'auth_handler',
      injectionEnergy: 0.2
    });

    const receipt = verifier.verifyPatch(graph, patch);
    assert.equal(receipt.verifyIntegrity(), true);

    // Tamper with receipt field
    receipt.status = DiffusionVerificationStatus.VERIFIED_SAFE;
    receipt.maxPerturbation = 9999.9;
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
