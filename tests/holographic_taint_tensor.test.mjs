// Role: Test Specialist for Holographic Memory Taint Tensor Compression
// Flow: Unit & Property Tests -> Vector Operations & HRR -> Holographic Item Memory -> Call Graph Compression & Reachability Query -> Receipt Verification
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: 100% test pass rate; zero external test runners; strict deterministic assertions

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  HolographicVectorSpace,
  HolographicItemMemory,
  HolographicTaintTensor,
  HolographicCompressionReceipt,
  VectorDistribution,
  inPlaceFft
} from '../src/holographic/holographic_taint_tensor.mjs';

test('Holographic Memory & Taint Tensor Compression Suite', async (t) => {
  await t.test('inPlaceFft handles forward and inverse transforms with Parseval preservation', () => {
    const D = 64;
    const re = new Float64Array(D);
    const im = new Float64Array(D);
    re[0] = 1.0;
    re[1] = 2.0;
    re[2] = 3.0;

    const origRe = Float64Array.from(re);
    inPlaceFft(re, im, false);
    inPlaceFft(re, im, true);

    for (let i = 0; i < D; i++) {
      assert.ok(Math.abs(re[i] - origRe[i]) < 1e-12, `Mismatch at index ${i}`);
      assert.ok(Math.abs(im[i]) < 1e-12, `Non-zero imaginary at index ${i}`);
    }
  });

  await t.test('HolographicVectorSpace generates deterministic orthogonal vectors across distributions', () => {
    const space = new HolographicVectorSpace({ dimension: 1024 });

    // Determinism: same seed produces identical vector
    const v1 = space.generateVector('symbol_ast_eval');
    const v2 = space.generateVector('symbol_ast_eval');
    assert.deepEqual(v1, v2);

    // Normalization: L2 norm is 1.0
    assert.ok(Math.abs(space.norm(v1) - 1.0) < 1e-12);

    // Orthogonality: distinct seeds have near-zero dot product
    const v3 = space.generateVector('symbol_ast_spawn');
    const sim = space.cosineSimilarity(v1, v3);
    assert.ok(Math.abs(sim) < 0.1, `Expected quasi-orthogonal dot product, got: ${sim}`);

    // Rademacher distribution
    const r1 = space.generateRademacherVector('token_a');
    const r2 = space.generateRademacherVector('token_b');
    assert.ok(Math.abs(space.norm(r1) - 1.0) < 1e-12);
    assert.ok(Math.abs(space.cosineSimilarity(r1, r2)) < 0.1);

    // Gaussian distribution
    const g1 = space.generateGaussianVector('node_x');
    const g2 = space.generateGaussianVector('node_y');
    assert.ok(Math.abs(space.norm(g1) - 1.0) < 1e-12);
    assert.ok(Math.abs(space.cosineSimilarity(g1, g2)) < 0.1);
  });

  await t.test('HolographicVectorSpace circular convolution binding & unbinding reconstruction (cosine similarity > 0.7)', () => {
    const space = new HolographicVectorSpace({ dimension: 1024, distribution: VectorDistribution.UNITARY });

    const key = space.generateVector('role_source');
    const val = space.generateVector('val_req_query_id');

    // Binding: circular convolution
    const bound = space.bind(key, val);
    assert.ok(Math.abs(space.norm(bound) - 1.0) < 1e-12);

    // Bound representation is quasi-orthogonal to both components
    assert.ok(Math.abs(space.cosineSimilarity(bound, key)) < 0.1);
    assert.ok(Math.abs(space.cosineSimilarity(bound, val)) < 0.1);

    // Unbinding: circular correlation
    const unbound = space.unbind(key, bound);

    // Reconstruction fidelity: cosine similarity > 0.7
    const reconSim = space.cosineSimilarity(val, unbound);
    assert.ok(reconSim > 0.7, `Expected unbinding cosine similarity > 0.7, received: ${reconSim}`);
    assert.ok(reconSim > 0.99, `Unitary HRR should have exact reconstruction fidelity: ${reconSim}`);

    // Direct circularCorrelation and circularConvolution methods
    const rawBound = space.circularConvolution(key, val);
    const rawUnbound = space.circularCorrelation(key, rawBound);
    const rawSim = space.cosineSimilarity(val, rawUnbound);
    assert.ok(rawSim > 0.7, `Direct circular correlation should yield similarity > 0.7, got: ${rawSim}`);
  });

  await t.test('HolographicVectorSpace permutation non-commutativity and cyclic roll properties', () => {
    const space = new HolographicVectorSpace({ dimension: 1024 });
    const vecA = space.generateVector('symbol_alpha');
    const vecB = space.generateVector('symbol_beta');

    // Permutation produces an orthogonal vector
    const perm1 = space.permute(vecA, 1);
    assert.notDeepEqual(perm1, vecA);
    assert.ok(Math.abs(space.cosineSimilarity(perm1, vecA)) < 0.15);

    // Isometry: preserves vector norm
    assert.ok(Math.abs(space.norm(perm1) - 1.0) < 1e-12);

    // Reversibility: Pi^-1(Pi^1(v)) = v
    const rev = space.permute(perm1, -1);
    assert.ok(space.cosineSimilarity(vecA, rev) > 0.9999);

    // Ordered sequence non-commutativity: [A, B] vs [B, A]
    const seqAB = space.add(vecA, space.permute(vecB, 1));
    const seqBA = space.add(vecB, space.permute(vecA, 1));
    const seqSim = space.cosineSimilarity(seqAB, seqBA);
    assert.ok(seqSim < 0.5, `Sequence ordering must be non-commutative, got: ${seqSim}`);

    // Seeded permutation composition non-commutativity: P1(P2(v)) != P2(P1(v))
    const p1p2 = space.permuteBySeed(space.permuteBySeed(vecA, 'P1'), 'P2');
    const p2p1 = space.permuteBySeed(space.permuteBySeed(vecA, 'P2'), 'P1');
    const permSim = space.cosineSimilarity(p1p2, p2p1);
    assert.ok(permSim < 0.2, `Permutations do not commute: ${permSim}`);

    // Directional transition non-commutativity in unbinding using seeded permutation:
    // Directed transition A -> B bound as A (*) P_seed(B)
    const pSeed = 'hop_direction_p';
    const transition = space.bind(vecA, space.permuteBySeed(vecB, pSeed));
    const unboundFromA = space.unbind(vecA, transition);
    const unboundFromB = space.unbind(vecB, transition);

    // Forward query from A should match B with permutation
    const forwardSim = space.cosineSimilarity(unboundFromA, space.permuteBySeed(vecB, pSeed));
    assert.ok(forwardSim > 0.7, `Forward query must match: ${forwardSim}`);

    // Backward query from B does NOT match A (asymmetric directionality)
    const backwardSim = space.cosineSimilarity(unboundFromB, space.permuteBySeed(vecA, pSeed));
    assert.ok(backwardSim < 0.2, `Reverse query must not match: ${backwardSim}`);
  });

  await t.test('HolographicItemMemory manages symbol codebook and clean-up lookup', () => {
    const space = new HolographicVectorSpace({ dimension: 1024 });
    const memory = new HolographicItemMemory({ vectorSpace: space });

    // Deterministic caching
    const src1 = memory.get('req.query.cmd');
    const src2 = memory.get('req.query.cmd');
    assert.strictEqual(src1, src2);

    // Specialized role registration
    memory.registerSource('req.body.code', { risk: 'HIGH' });
    memory.registerSink('child_process.exec', { cwe: 'CWE-78' });
    memory.registerSanitizer('validator.escape', { type: 'HTML_ESCAPE' });

    assert.equal(memory.has('req.body.code'), true);
    assert.equal(memory.has('child_process.exec'), true);
    assert.equal(memory.has('validator.escape'), true);
    assert.equal(memory.size, 4);

    // Nearest neighbor clean-up memory lookup
    const rawExec = memory.get('child_process.exec');
    // Add small noise vector
    const noise = space.generateGaussianVector('random_noise_jitter');
    const noisyExec = space.normalize(space.add(rawExec, space.permute(noise, 5)));

    const match = memory.lookupNearest(noisyExec, 0.5);
    assert.ok(match);
    assert.equal(match.symbol, 'child_process.exec');
    assert.equal(match.metadata.cwe, 'CWE-78');
    assert.ok(match.similarity > 0.6);
  });

  await t.test('HolographicTaintTensor multi-hop trace compression and call graph superposition', () => {
    const tensorEngine = new HolographicTaintTensor({ dimension: 1024 });

    // Multi-hop trace: source -> hop1 -> hop2 -> sink (distance 3)
    const trace = [
      'req.query.filename',
      'pathUtils.normalizePath',
      'fsService.validateAccess',
      'fs.readFileSync'
    ];

    const traceVec = tensorEngine.compressTrace(trace);
    assert.ok(traceVec instanceof Float64Array);
    assert.equal(traceVec.length, 1024);
    assert.ok(Math.abs(tensorEngine.vectorSpace.norm(traceVec) - 1.0) < 1e-12);
    assert.equal(tensorEngine.traceCount, 1);

    // Call graph compression
    const callGraph = [
      { from: 'expressRouter.get', to: 'handlerFn' },
      { caller: 'handlerFn', callee: 'dataService.fetch' },
      { from: 'dataService.fetch', to: 'dbPool.query' }
    ];

    tensorEngine.compressCallGraph(callGraph);
    assert.ok(tensorEngine.edgeCount >= 3);
    assert.ok(tensorEngine.vectorSpace.norm(tensorEngine.tensor) > 0.0);
  });

  await t.test('HolographicTaintTensor reachability query accurately identifies reachable vs unreachable paths', () => {
    const tensorEngine = new HolographicTaintTensor({ dimension: 2048, reachabilityThreshold: 0.15 });

    const trace1 = ['source_input', 'transform_a', 'dispatch_b', 'sink_exec']; // distance 3
    const trace2 = ['source_auth', 'token_verify', 'session_store']; // distance 2

    const callGraph = {
      'apiHandler': ['serviceLayer', 'logger'],
      'serviceLayer': ['sqlRepository'],
      'sqlRepository': ['rawDbDriver']
    };

    tensorEngine.compressProject([trace1, trace2], callGraph);

    // 1. Reachable path test (trace1: source_input -> sink_exec at distance 3)
    const res1 = tensorEngine.queryReachability('source_input', 'sink_exec', 5);
    assert.equal(res1.reachable, true);
    assert.equal(res1.estimatedDistance, 3);
    assert.ok(res1.confidence > 0.15, `Expected confidence > 0.15, got: ${res1.confidence}`);

    // 2. Reachable path test (trace2: source_auth -> session_store at distance 2)
    const res2 = tensorEngine.queryReachability('source_auth', 'session_store', 5);
    assert.equal(res2.reachable, true);
    assert.equal(res2.estimatedDistance, 2);

    // 3. Unreachable path test: disconnected nodes
    const unreachRes = tensorEngine.queryReachability('source_input', 'session_store', 5);
    assert.equal(unreachRes.reachable, false);
    assert.equal(unreachRes.estimatedDistance, -1);

    // 4. Completely unrelated symbol test
    const unrelatedRes = tensorEngine.queryReachability('source_input', 'non_existent_symbol', 5);
    assert.equal(unrelatedRes.reachable, false);
    assert.equal(unrelatedRes.estimatedDistance, -1);

    // 5. Query taint presence for existing pattern
    const pres1 = tensorEngine.queryTaintPresence(trace1);
    assert.equal(pres1.present, true);
    assert.ok(pres1.similarity > 0.15);

    // Query taint presence for non-existent pattern
    const pres2 = tensorEngine.queryTaintPresence(['source_input', 'arbitrary_fake_hop', 'sink_exec']);
    assert.ok(pres2.similarity < pres1.similarity);
  });

  await t.test('HolographicTaintTensor compression stats achieve > 90% compression ratio', () => {
    const tensorEngine = new HolographicTaintTensor({ dimension: 1024 });

    const traces = [];
    for (let i = 0; i < 20; i++) {
      traces.push([`source_${i}`, `hop_${i}_1`, `hop_${i}_2`, `sink_${i}`]);
    }
    const callGraph = [];
    for (let i = 0; i < 30; i++) {
      callGraph.push({ from: `caller_${i}`, to: `callee_${i}` });
    }

    tensorEngine.compressProject(traces, callGraph);
    const stats = tensorEngine.getCompressionStats();

    assert.equal(stats.dimension, 1024);
    assert.equal(stats.compressedTensorByteSize, 1024 * 8); // Float64Array
    assert.ok(stats.originalEstimatedByteSize > stats.compressedTensorByteSize);
    assert.ok(stats.compressionRatio > 0.90, `Compression ratio must exceed 90%, received: ${stats.compressionRatio}`);
    assert.ok(stats.compressionRatioPercent > 90.0);
    assert.match(stats.compressionRatioFormatted, /%/);
    assert.ok(typeof stats.sparsity === 'number');
  });

  await t.test('HolographicCompressionReceipt cryptographic verification and tamper detection', () => {
    const tensorEngine = new HolographicTaintTensor({ dimension: 1024 });
    const trace = ['user_input', 'parse_json', 'run_command'];
    const { receipt, tensor } = tensorEngine.compressProject([trace]);

    // Valid receipt verification
    assert.ok(receipt instanceof HolographicCompressionReceipt);
    assert.equal(receipt.verify(tensor), true);
    assert.equal(receipt.verify(), true);

    // Tamper detection 1: modified compression ratio
    const tamperedRatioReceipt = new HolographicCompressionReceipt({
      ...receipt,
      compressionRatio: 0.99999
    });
    assert.equal(tamperedRatioReceipt.verify(tensor), false);

    // Tamper detection 2: modified tensor dimension
    const tamperedDimReceipt = new HolographicCompressionReceipt({
      ...receipt,
      dimension: 2048
    });
    assert.equal(tamperedDimReceipt.verify(tensor), false);

    // Tamper detection 3: modified signature
    const tamperedSigReceipt = new HolographicCompressionReceipt({
      ...receipt,
      signature: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    });
    assert.equal(tamperedSigReceipt.verify(tensor), false);

    // Tamper detection 4: modified tensor content
    const corruptedTensor = Float64Array.from(tensor);
    corruptedTensor[0] += 0.5;
    assert.equal(receipt.verify(corruptedTensor), false);
  });
});
