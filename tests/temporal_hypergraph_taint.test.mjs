import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  TemporalNodeType,
  HyperEdgeRelationType,
  RaceHazardType,
  TemporalHyperNode,
  TemporalHyperEdge,
  HyperGraphAttentionLayer,
  TemporalHyperGraphEngine,
  TemporalAttentionReceipt,
  dotProduct,
  vectorAdd,
  vectorScale,
  leakyRelu,
  softmax
} from '../src/temporal/temporal_hypergraph_taint.mjs';

test('Temporal Hyper-Graph Dynamic Taint Attention Network Suite', async (t) => {
  await t.test('Vector mathematics and activation functions', () => {
    const a = new Float64Array([1, 2, 3]);
    const b = new Float64Array([4, 5, 6]);

    assert.equal(dotProduct(a, b), 32); // 4 + 10 + 18 = 32

    const added = vectorAdd(a, b);
    assert.deepEqual(Array.from(added), [5, 7, 9]);

    const scaled = vectorScale(a, 2.5);
    assert.deepEqual(Array.from(scaled), [2.5, 5.0, 7.5]);

    assert.equal(leakyRelu(10), 10);
    assert.equal(leakyRelu(-10, 0.2), -2);

    const sm = softmax([1.0, 2.0, 3.0]);
    assert.equal(sm.length, 3);
    const sum = sm.reduce((acc, v) => acc + v, 0);
    assert.ok(Math.abs(sum - 1.0) < 1e-6);
  });

  await t.test('TemporalHyperNode tracks state history across ticks', () => {
    const node = new TemporalHyperNode({
      id: 'session_token',
      name: 'session_token',
      nodeType: TemporalNodeType.VARIABLE,
      dimension: 16
    });

    assert.equal(node.id, 'session_token');
    assert.equal(node.embedding.length, 16);
    assert.equal(node.getLatestTaintState(), false);

    node.recordState(1, false);
    node.recordState(2, true);

    assert.equal(node.history.length, 2);
    assert.equal(node.getLatestTaintState(), true);
  });

  await t.test('TemporalHyperEdge connects multiple nodes in hypergraph', () => {
    const edge = new TemporalHyperEdge({
      id: 'edge_mutation_1',
      nodes: ['user_balance', 'tx_lock', 'db_writer'],
      relationType: HyperEdgeRelationType.CONCURRENT_MUTATION,
      tick: 3,
      weight: 1.2
    });

    assert.equal(edge.nodes.length, 3);
    assert.ok(edge.hasNode('user_balance'));
    assert.ok(edge.hasNode('tx_lock'));
    assert.ok(edge.hasNode('db_writer'));
    assert.equal(edge.hasNode('unknown_node'), false);
  });

  await t.test('HyperGraphAttentionLayer computes temporal decaying multi-head attention', () => {
    const layer = new HyperGraphAttentionLayer({ dimension: 16, numHeads: 4, decayFactor: 0.8 });
    const nodeA = new TemporalHyperNode({ id: 'a', dimension: 16 });
    const nodeB = new TemporalHyperNode({ id: 'b', dimension: 16 });
    const edge = new TemporalHyperEdge({ nodes: ['a', 'b'], weight: 1.0 });

    const attn0 = layer.computeAttention(nodeA, nodeB, edge, 0);
    const attn5 = layer.computeAttention(nodeA, nodeB, edge, 5);

    assert.ok(typeof attn0 === 'number');
    assert.ok(typeof attn5 === 'number');
    // Attn with 5 ticks difference should be smaller than 0 tick difference due to decayFactor^5
    assert.ok(Math.abs(attn5) < Math.abs(attn0) + 1e-5);
  });

  await t.test('TemporalHyperGraphEngine detects TOCTOU and concurrent mutation hazards', () => {
    const engine = new TemporalHyperGraphEngine({ dimension: 16, numHeads: 4 });

    // Simulate async events:
    // 1. User authentication check at tick 1
    // 2. Async file write / payment execution at tick 4
    // 3. Concurrent untrusted request mutating shared state at tick 2
    engine.ingestAsyncTrace([
      {
        sourceId: 'check_auth_token',
        sourceName: 'checkAuth()',
        sourceType: TemporalNodeType.CALL_SITE,
        targetIds: ['user_context'],
        targetType: TemporalNodeType.VARIABLE,
        relationType: HyperEdgeRelationType.RACE_WINDOW,
        tainted: true,
        tick: 1,
        weight: 1.8
      },
      {
        sourceId: 'untrusted_body_mutation',
        sourceName: 'req.body.param',
        sourceType: TemporalNodeType.ASYNC_MUTATION,
        targetIds: ['user_context'],
        targetType: TemporalNodeType.VARIABLE,
        relationType: HyperEdgeRelationType.CONCURRENT_MUTATION,
        tainted: true,
        tick: 2,
        weight: 2.0
      },
      {
        sourceId: 'user_context',
        sourceName: 'user_context',
        sourceType: TemporalNodeType.VARIABLE,
        targetIds: ['fs_write_sink'],
        targetType: TemporalNodeType.STORAGE_IO,
        relationType: HyperEdgeRelationType.READ_AFTER_ASYNC_WRITE,
        tainted: true,
        tick: 4,
        weight: 1.5
      }
    ]);

    const { hazards, receipt, attentionStats } = engine.analyze({ threshold: 0.1 });

    assert.ok(hazards.length > 0);
    assert.ok(attentionStats.totalPairs > 0);
    assert.ok(receipt instanceof TemporalAttentionReceipt);
    assert.ok(receipt.verify());

    const hasToctouOrMutation = hazards.some(
      (h) => h.hazardType === RaceHazardType.TOCTOU || h.hazardType === RaceHazardType.UNSYNCHRONIZED_CONCURRENT_MUTATION
    );
    assert.ok(hasToctouOrMutation);
  });

  await t.test('TemporalAttentionReceipt verifies cryptographic signature and detects tampering', () => {
    const receipt = new TemporalAttentionReceipt({
      nodeCount: 5,
      edgeCount: 3,
      hazardCount: 2,
      maxAttentionScore: 0.8542,
      temporalTraceDigest: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    });

    assert.ok(receipt.verify());

    // Tampering test
    receipt.hazardCount = 999;
    assert.equal(receipt.verify(), false);
  });
});
