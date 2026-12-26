// Role: Test Specialist for Hyperdimensional Riemannian Manifold Taint Geometry
// Flow: Unit & Property Tests -> Poincaré Ball Metric -> Möbius Addition & Geodesics -> Tree & Graph Embeddings -> Distortion & Hierarchy Scoring -> Receipt Verification
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: 100% test pass rate; zero external test runners; strict deterministic assertions

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  PoincareBallSpace,
  HyperbolicAstEmbedding,
  RiemannianTaintManifold,
  ManifoldTaintGeometryReceipt,
  deterministicFloats
} from '../src/manifold/riemannian_taint_manifold.mjs';

test('Hyperdimensional Riemannian Manifold Taint Geometry Suite', async (t) => {
  await t.test('deterministicFloats produces repeatable bounded values', () => {
    const f1 = deterministicFloats('seed_alpha', 10);
    const f2 = deterministicFloats('seed_alpha', 10);
    const f3 = deterministicFloats('seed_beta', 10);

    assert.equal(f1.length, 10);
    assert.deepEqual(f1, f2);
    assert.notDeepEqual(f1, f3);

    for (let i = 0; i < 10; i++) {
      assert.ok(f1[i] >= 0 && f1[i] < 1.0, `Out of bounds: ${f1[i]}`);
    }
  });

  await t.test('PoincareBallSpace enforces open ball boundaries and projects excess norms', () => {
    const space = new PoincareBallSpace({ dimension: 4, curvature: 1.0, epsilon: 1e-5 });
    assert.ok(space.maxRadius < 1.0);

    const inside = new Float64Array([0.1, 0.2, 0.3, 0.1]);
    const projInside = space.project(inside);
    assert.ok(space.norm(projInside) < space.maxRadius);

    const outside = new Float64Array([2.0, 3.0, 0.0, 1.0]);
    const projOutside = space.project(outside);
    assert.ok(space.norm(projOutside) <= space.maxRadius);
  });

  await t.test('PoincareBallSpace metric satisfies symmetry, identity of indiscernibles and triangle inequality', () => {
    const space = new PoincareBallSpace({ dimension: 8, curvature: 1.0 });

    const u = space.generateDeterministicVector('node_x', 0.5);
    const v = space.generateDeterministicVector('node_y', 0.8);
    const w = space.generateDeterministicVector('node_z', 1.2);

    // Identity: d(u, u) = 0
    const dUU = space.distance(u, u);
    assert.ok(dUU < 1e-6, `Expected near zero distance, got: ${dUU}`);

    // Symmetry: d(u, v) = d(v, u)
    const dUV = space.distance(u, v);
    const dVU = space.distance(v, u);
    assert.ok(Math.abs(dUV - dVU) < 1e-10, `Asymmetric distances: ${dUV} vs ${dVU}`);

    // Positivity: d(u, v) > 0 for distinct points
    assert.ok(dUV > 0, `Expected positive distance, got: ${dUV}`);

    // Triangle Inequality: d(u, w) <= d(u, v) + d(v, w) + epsilon
    const dUW = space.distance(u, w);
    const dVW = space.distance(v, w);
    assert.ok(dUW <= dUV + dVW + 1e-6, `Triangle inequality breached: ${dUW} > ${dUV + dVW}`);
  });

  await t.test('PoincareBallSpace Möbius addition and exp/log maps are mutually inverse', () => {
    const space = new PoincareBallSpace({ dimension: 6, curvature: 1.0 });

    const x = space.generateDeterministicVector('base_point', 0.4);
    const y = space.generateDeterministicVector('target_point', 0.7);

    // log_x(y) gives tangent vector v in T_x
    const v = space.logMap(x, y);

    // exp_x(v) should map back to y
    const recoveredY = space.expMap(x, v);

    const dist = space.distance(y, recoveredY);
    assert.ok(dist < 1e-4, `Exp/log inversion error too large: ${dist}`);
  });

  await t.test('PoincareBallSpace geodesic produces smooth interpolation along hyperbolic arc', () => {
    const space = new PoincareBallSpace({ dimension: 4, curvature: 1.0 });

    const u = space.generateDeterministicVector('geodesic_start', 0.3);
    const v = space.generateDeterministicVector('geodesic_end', 0.9);

    const g0 = space.geodesic(u, v, 0.0);
    const gMid = space.geodesic(u, v, 0.5);
    const g1 = space.geodesic(u, v, 1.0);

    assert.ok(space.distance(u, g0) < 1e-5);
    assert.ok(space.distance(v, g1) < 1e-5);

    const totalDist = space.distance(u, v);
    const d1 = space.distance(u, gMid);
    const d2 = space.distance(gMid, v);

    assert.ok(Math.abs((d1 + d2) - totalDist) < 1e-4, `Geodesic distance non-linear: ${d1} + ${d2} != ${totalDist}`);
  });

  await t.test('HyperbolicAstEmbedding embeds tree preserving depth radially', () => {
    const space = new PoincareBallSpace({ dimension: 8, curvature: 1.0 });
    const optimizer = new HyperbolicAstEmbedding({ space });

    const tree = {
      id: 'root',
      children: [
        {
          id: 'child_1',
          children: [
            { id: 'leaf_1a', children: [] },
            { id: 'leaf_1b', children: [] }
          ]
        },
        {
          id: 'child_2',
          children: [
            { id: 'leaf_2a', children: [] }
          ]
        }
      ]
    };

    optimizer.embedTree(
      tree,
      (node) => node.children,
      (node) => node.id
    );

    const embRoot = optimizer.embeddings.get('root');
    const embChild1 = optimizer.embeddings.get('child_1');
    const embLeaf1a = optimizer.embeddings.get('leaf_1a');

    assert.ok(embRoot && embChild1 && embLeaf1a);

    // Root is closer to center than child, and child is closer than leaf
    const rRoot = space.radius(embRoot);
    const rChild1 = space.radius(embChild1);
    const rLeaf1a = space.radius(embLeaf1a);

    assert.ok(rRoot < rChild1, `Root radius ${rRoot} >= Child radius ${rChild1}`);
    assert.ok(rChild1 < rLeaf1a, `Child radius ${rChild1} >= Leaf radius ${rLeaf1a}`);
  });

  await t.test('RiemannianTaintManifold embeds call graph and taint paths, queries nearest neighbors and hierarchy', () => {
    const manifold = new RiemannianTaintManifold({ dimension: 16, curvature: 1.0 });

    // Ingest simulated AST call graph
    manifold.addNode('app_entry', { type: 'MODULE', depth: 0 });
    manifold.addNode('handle_request', { type: 'FUNCTION', depth: 1 });
    manifold.addNode('parse_input', { type: 'FUNCTION', depth: 2 });
    manifold.addNode('sanitize_sql', { type: 'SANITIZER', depth: 2 });
    manifold.addNode('execute_query', { type: 'SINK', depth: 3 });

    manifold.addEdge('app_entry', 'handle_request', { weight: 1.0 });
    manifold.addEdge('handle_request', 'parse_input', { weight: 1.0 });
    manifold.addEdge('handle_request', 'sanitize_sql', { weight: 1.0 });
    manifold.addEdge('sanitize_sql', 'execute_query', { weight: 1.0 });

    // Ingest taint flow
    manifold.ingestTaintFlows([
      {
        source: { id: 'req_body', name: 'req.body' },
        sink: { id: 'sink_eval', name: 'eval()' },
        steps: [
          { id: 'step_query_param', variable: 'rawParam' }
        ]
      }
    ]);

    manifold.computeEmbeddings();

    // Query distances
    const d1 = manifold.getDistance('app_entry', 'handle_request');
    assert.ok(d1 > 0 && Number.isFinite(d1));

    // Nearest neighbors
    const neighbors = manifold.queryNearestNeighbors('handle_request', 3);
    assert.ok(neighbors.length > 0);
    assert.ok(neighbors[0].distance >= 0);

    // Hierarchy evaluation
    const hierRoot = manifold.evaluateHierarchy('app_entry');
    const hierSink = manifold.evaluateHierarchy('execute_query');

    assert.ok(hierRoot.hierarchyScore <= hierSink.hierarchyScore);

    // Cryptographic attestation receipt
    const receipt = manifold.generateReceipt();
    assert.ok(receipt instanceof ManifoldTaintGeometryReceipt);
    assert.ok(receipt.verifyIntegrity());
    assert.ok(receipt.nodeCount >= 5);
    assert.ok(receipt.edgeCount >= 4);
    assert.ok(receipt.receiptHash.length === 64);
  });
});
