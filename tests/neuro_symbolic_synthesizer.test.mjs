// Role: Automated Unit & Integration Tests for Neural-Symbolic Taint Constraint Synthesis
// Flow: Obfuscation Classification -> AST Embedding Vectors -> SMT Constraint Formulation -> DPLL(T) Solving -> Receipt Cryptographic Verification
// Invariant: Pure ESM; Node.js test runner (node:test); 100% assertions pass; zero flaky tests

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ObfuscationPatternType,
  computeShannonEntropy,
  ObfuscationPatternClassifier,
  AstEmbeddingVector,
  NeuroSymbolicConstraint,
  NeuroSymbolicReceipt,
  NeuroSymbolicSynthesizer
} from '../src/neurosmt/neuro_symbolic_synthesizer.mjs';
import { JsTsScanner } from '../src/index.mjs';

test('Neural-Symbolic Taint Constraint Synthesis Suite', async (t) => {
  await t.test('Shannon entropy and obfuscation pattern classification', () => {
    const classifier = new ObfuscationPatternClassifier();

    // 1. Plain readable code
    const cleanCode = 'function greet(name) { return "Hello, " + name; }';
    const cleanResult = classifier.classify(cleanCode);
    assert.equal(cleanResult.isObfuscated, false);
    assert.ok(cleanResult.entropy < 4.2);

    // 2. Hex and Base64 encoded payload
    const obfuscatedCode = `
      var _0x1a2b = ['\\x65\\x76\\x61\\x6c', '\\x63\\x68\\x69\\x6c\\x64\\x5f\\x70\\x72\\x6f\\x63\\x65\\x73\\x73', '\\x73\\x70\\x61\\x77\\x6e'];
      function _0x3c4d(idx) { return _0x1a2b[idx]; }
      const payload = Buffer.from('Y29tbWFuZF9pbmplY3Rpb24=', 'base64').toString();
      window[_0x3c4d(0)](payload);
    `;
    const obfResult = classifier.classify(obfuscatedCode);
    assert.equal(obfResult.isObfuscated, true);
    assert.ok(obfResult.obfuscationScore > 0.5);
    assert.ok(obfResult.patterns.some((p) => p.type === ObfuscationPatternType.HEX_ENCODED_LITERALS));
    assert.ok(obfResult.patterns.some((p) => p.type === ObfuscationPatternType.BASE64_PAYLOAD_CONCEALMENT));
  });

  await t.test('AstEmbeddingVector: 64-dim properties, cosine similarity and euclidean distance', () => {
    const v1 = new AstEmbeddingVector(new Float64Array(64).fill(0.1));
    const v2 = new AstEmbeddingVector(new Float64Array(64).fill(0.1));
    const v3 = new AstEmbeddingVector(new Float64Array(64).fill(-0.1));

    assert.equal(v1.dimension, 64);
    assert.ok(Math.abs(v1.cosineSimilarity(v2) - 1.0) < 1e-6);
    assert.ok(Math.abs(v1.cosineSimilarity(v3) - (-1.0)) < 1e-6);
    assert.equal(v1.euclideanDistance(v2), 0);
    assert.ok(v1.euclideanDistance(v3) > 0);
  });

  await t.test('Deobfuscation of hexadecimal and unicode escape characters', () => {
    const engine = new NeuroSymbolicSynthesizer();
    const raw = "const cmd = '\\x63\\x61\\x74 \\x2f\\x65\\x74\\x63\\x2f\\x70\\x61\\x73\\x73\\x77\\x64';";
    const { deobfuscatedCode, replacedLiteralsCount } = engine.deobfuscatePatterns(raw);
    assert.ok(replacedLiteralsCount > 0);
    assert.ok(deobfuscatedCode.includes('cat /etc/passwd'));
  });

  await t.test('Constraint synthesis proves reachability (SAT) for vulnerable sink', () => {
    const engine = new NeuroSymbolicSynthesizer();
    const vulnerableSource = `
      function handleRequest(req, res) {
        const query = req.query.cmd;
        exec(query);
      }
    `;

    const { constraints, embedding, classification } = engine.synthesizeConstraints(vulnerableSource, {
      targetSink: 'exec',
      taintSource: 'query'
    });

    assert.ok(constraints.length > 0);
    assert.equal(embedding.dimension, 64);

    const solveResult = engine.solveConstraints(constraints);
    assert.equal(solveResult.sat, true);
    assert.equal(solveResult.status, 'SAT');
  });

  await t.test('Constraint synthesis proves unreachability (UNSAT) when sanitized', () => {
    const engine = new NeuroSymbolicSynthesizer();
    const sanitizedSource = `
      function handleRequest(req, res) {
        const query = req.query.cmd;
        const clean = sanitizeInput(query);
        exec(clean);
      }
    `;

    const { constraints } = engine.synthesizeConstraints(sanitizedSource, {
      targetSink: 'exec',
      taintSource: 'query'
    });

    const solveResult = engine.solveConstraints(constraints);
    assert.equal(solveResult.sat, false);
    assert.equal(solveResult.status, 'UNSAT');
  });

  await t.test('NeuroSymbolicReceipt: cryptographic proof generation and tamper verification', () => {
    const engine = new NeuroSymbolicSynthesizer();
    const vulnerableSource = 'function run(query) { exec(query); }';
    const receipt = engine.verifyTaintReachability(vulnerableSource, { targetSink: 'exec' });

    assert.ok(receipt.receiptId.startsWith('ns-rcpt-'));
    assert.equal(receipt.status, 'SAT');
    assert.equal(receipt.isReachable, true);
    assert.ok(receipt.confidenceScore >= 0.7);
    assert.equal(receipt.verify(), true);

    // Tamper test
    receipt.status = 'UNSAT';
    assert.equal(receipt.verify(), false);
  });

  await t.test('JsTsScanner integration: verifyNeuroSmtReachability', () => {
    const scanner = new JsTsScanner();
    const cleanSource = 'function ping(host) { const safe = sanitizeHost(host); exec(safe); }';
    const receipt = scanner.verifyNeuroSmtReachability(cleanSource, { targetSink: 'exec' });

    assert.equal(receipt.status, 'UNSAT');
    assert.equal(receipt.isReachable, false);
    assert.equal(receipt.verify(), true);
  });
});
