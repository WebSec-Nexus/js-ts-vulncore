// Role: Post-Quantum Lattice zk-SNARK Bridge Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LatticeSnarkParams,
  LatticePoly,
  LatticeR1csCircuit,
  LatticeSnarkProver,
  LatticeSnarkVerifier,
  LatticeSnarkReceipt,
  LatticeZkVerificationBridge,
  computeSha256,
  mod
} from '../src/lattice_zk/lattice_snark_bridge.mjs';

test('Post-Quantum Lattice zk-SNARK Bridge Suite', async (t) => {
  await t.test('LatticePoly basic arithmetic and negacyclic multiplication in R_q', () => {
    const p1 = new LatticePoly([1, 2, 3], 8, 17);
    const p2 = new LatticePoly([4, 5, 6], 8, 17);

    const sum = p1.add(p2);
    assert.deepEqual(sum.toArray().slice(0, 3), [5, 7, 9]);

    const diff = sum.sub(p2);
    assert.deepEqual(diff.toArray().slice(0, 3), [1, 2, 3]);

    const scaled = p1.scale(2);
    assert.deepEqual(scaled.toArray().slice(0, 3), [2, 4, 6]);

    // Negacyclic multiplication test: (1 + X)(1 + X) = 1 + 2X + X^2
    const polyA = new LatticePoly([1, 1], 4, 17);
    const polyB = new LatticePoly([1, 1], 4, 17);
    const prod = polyA.mul(polyB);
    assert.deepEqual(prod.toArray(), [1, 2, 1, 0]);

    // Modulo (X^4 + 1): X^3 * X = X^4 = -1 = 16 mod 17
    const polyX3 = new LatticePoly([0, 0, 0, 1], 4, 17);
    const polyX = new LatticePoly([0, 1, 0, 0], 4, 17);
    const prodNegacyclic = polyX3.mul(polyX);
    assert.equal(prodNegacyclic.coeffs[0], 16); // -1 mod 17 = 16
  });

  await t.test('LatticePoly infinity norm and small noise sampling', () => {
    const p = new LatticePoly([0, 5, 8380417 - 10], 8, 8380417);
    // Centered coefficients: 0, 5, -10. Max absolute value is 10.
    assert.equal(p.infinityNorm(), 10);

    const noise = LatticePoly.sampleSmall(5, 64, 8380417);
    assert.ok(noise.infinityNorm() <= 5);
  });

  await t.test('LatticeR1csCircuit evaluates and verifies constraints', () => {
    const circuit = new LatticeR1csCircuit();
    const x = circuit.allocVariable('x');
    const y = circuit.allocVariable('y');
    const z = circuit.allocVariable('z');

    // Constraint: x * y = z
    circuit.addConstraint({ [x]: 1 }, { [y]: 1 }, { [z]: 1 }, 'MULT');

    // Valid witness: [1, 3, 5, 15]
    const validWitness = [1, 3, 5, 15];
    assert.equal(circuit.verifyWitness(validWitness).satisfied, true);

    // Invalid witness: [1, 3, 5, 16]
    const invalidWitness = [1, 3, 5, 16];
    assert.equal(circuit.verifyWitness(invalidWitness).satisfied, false);
  });

  await t.test('LatticeSnarkProver and Verifier end-to-end proof generation and verification', () => {
    const circuit = new LatticeR1csCircuit();
    const a = circuit.allocVariable('a');
    const b = circuit.allocVariable('b');
    circuit.addConstraint({ [a]: 1 }, { 0: 1 }, { [b]: 1 }, 'IDENTITY'); // a * 1 = b

    const witness = [1, 42, 42];
    const prover = new LatticeSnarkProver(circuit, { n: 64 });
    const verifier = new LatticeSnarkVerifier(circuit, { n: 64 });

    const proof = prover.generateProof(witness);
    assert.ok(proof);
    assert.ok(proof.proofSizeBytes > 0);
    assert.ok(proof.normZ1 < LatticeSnarkParams.NORM_BOUND_B);

    const result = verifier.verifyProof(proof, witness.slice(0, 3));
    assert.equal(result.valid, true);
  });

  await t.test('LatticeSnarkVerifier rejects tampered challenge or tampered commitments', () => {
    const circuit = new LatticeR1csCircuit();
    const a = circuit.allocVariable('a');
    circuit.addConstraint({ [a]: 1 }, { 0: 1 }, { [a]: 1 });

    const witness = [1, 99];
    const prover = new LatticeSnarkProver(circuit, { n: 64 });
    const verifier = new LatticeSnarkVerifier(circuit, { n: 64 });

    const proof = prover.generateProof(witness);

    // Tamper with challenge
    const tamperedProof = { ...proof, challenge: proof.challenge + 1 };
    const res1 = verifier.verifyProof(tamperedProof, witness.slice(0, 2));
    assert.equal(res1.valid, false);
    assert.ok(res1.reason.includes('CHALLENGE_MISMATCH'));

    // Tamper with commitment
    const tamperedProof2 = { ...proof, commitmentA: '0'.repeat(64) };
    const res2 = verifier.verifyProof(tamperedProof2, witness.slice(0, 2));
    assert.equal(res2.valid, false);
  });

  await t.test('LatticeSnarkReceipt integrity verification and tampering detection', () => {
    const receipt = new LatticeSnarkReceipt({
      receiptId: 'latzk-test-01',
      proofId: computeSha256('proof-01'),
      ringDimension: 256,
      modulus: 8380417,
      constraintCount: 3,
      witnessSize: 5,
      proofSizeBytes: 1248,
      normZ1: 420,
      normZ2: 510,
      normBoundB: 524288,
      verified: true,
      patchId: 'PATCH-CVE-2026-9999'
    });

    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(receipt.toFormattedSummary().includes('VALID_CRYPTOGRAPHIC_SEAL'));

    // Tamper with receipt
    receipt.verified = false;
    assert.equal(receipt.verifyIntegrity(), false);
    assert.ok(receipt.toFormattedSummary().includes('TAMPERED_INVALID_SEAL'));
  });

  await t.test('LatticeZkVerificationBridge verifies AST Safe Patch end-to-end', () => {
    const validPatch = {
      patchId: 'PATCH-FIX-DOM-XSS',
      sinkTaint: 0,
      syntaxValid: 1,
      deltaMagnitude: 8
    };

    const resValid = LatticeZkVerificationBridge.verifySafePatchInvariant(validPatch);
    assert.equal(resValid.verified, true);
    assert.ok(resValid.proof);
    assert.ok(resValid.receipt);
    assert.equal(resValid.receipt.verified, true);
    assert.equal(resValid.receipt.verifyIntegrity(), true);

    // Unsafe patch with sink taint reachability = 1
    const unsafePatch = {
      patchId: 'PATCH-UNSAFE-INJECTION',
      sinkTaint: 1,
      syntaxValid: 1,
      deltaMagnitude: 5
    };

    const resUnsafe = LatticeZkVerificationBridge.verifySafePatchInvariant(unsafePatch);
    assert.equal(resUnsafe.verified, false);
    assert.equal(resUnsafe.receipt.verified, false);
  });
});
