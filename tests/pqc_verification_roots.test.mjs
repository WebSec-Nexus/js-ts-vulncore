import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  PqcSecurityLevel,
  nttDilithium,
  invNttDilithium,
  polyMulDilithium,
  sampleInBallDilithium,
  decomposeDilithium,
  makeHintDilithium,
  useHintDilithium,
  power2RoundDilithium,
  nttKyber,
  invNttKyber,
  polyMulKyber,
  MlDsaEngine,
  MlKemEngine,
  HybridQuantumSafeReceipt,
  PqcAttestationEngine,
  JsTsScanner
} from '../src/index.mjs';

describe('M3.4-B: Post-Quantum Cryptographic (PQC) Dilithium & Kyber Verification Roots Suite', () => {
  it('PqcSecurityLevel: exports NIST FIPS 204 & FIPS 203 standardized security parameter levels', () => {
    assert.strictEqual(PqcSecurityLevel.ML_DSA_44, 'ML_DSA_44');
    assert.strictEqual(PqcSecurityLevel.ML_DSA_65, 'ML_DSA_65');
    assert.strictEqual(PqcSecurityLevel.ML_DSA_87, 'ML_DSA_87');

    assert.strictEqual(PqcSecurityLevel.ML_KEM_512, 'ML_KEM_512');
    assert.strictEqual(PqcSecurityLevel.ML_KEM_768, 'ML_KEM_768');
    assert.strictEqual(PqcSecurityLevel.ML_KEM_1024, 'ML_KEM_1024');
  });

  it('Dilithium NTT & Ring Arithmetic: executes forward and inverse Number Theoretic Transform over Z_q', () => {
    const input = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      input[i] = (i * 31 + 7) % 8380417;
    }

    const transformed = nttDilithium(input);
    const recovered = invNttDilithium(transformed);

    for (let i = 0; i < 256; i++) {
      assert.strictEqual(recovered[i], input[i], `Dilithium NTT inversion failed at index ${i}`);
    }
  });

  it('Dilithium Helpers: tests sampleInBall, power2Round, and Hint generation', () => {
    const seed = crypto.randomBytes(32);
    const poly = sampleInBallDilithium(seed, 39);
    assert.strictEqual(poly.length, 256);

    let nonZeroCount = 0;
    for (let i = 0; i < 256; i++) {
      if (poly[i] !== 0) nonZeroCount++;
    }
    assert.strictEqual(nonZeroCount, 39);

    const [r0, r1] = power2RoundDilithium(100000);
    assert.ok(typeof r0 === 'number');
    assert.ok(typeof r1 === 'number');

    const gamma2 = Math.floor((8380417 - 1) / 32);
    const [w0, w1] = decomposeDilithium(500000, gamma2);
    const hint = makeHintDilithium(100, 500000, gamma2);
    const used = useHintDilithium(hint, 500000, gamma2);
    assert.ok(typeof used === 'number');
  });

  it('MlDsaEngine (FIPS 204): generates keypairs, signs message digests, and verifies signatures', () => {
    const dsa = new MlDsaEngine(PqcSecurityLevel.ML_DSA_65);
    const { publicKey, privateKey } = dsa.generateKeyPair();

    assert.strictEqual(publicKey.level, PqcSecurityLevel.ML_DSA_65);
    assert.ok(publicKey.rho);
    assert.ok(publicKey.t1);

    const message = 'Confidential SBOM drift verification root';
    const signature = dsa.sign(message, privateKey);

    assert.strictEqual(signature.level, PqcSecurityLevel.ML_DSA_65);
    assert.ok(signature.signatureHex);
    assert.ok(signature.cSeed);

    // Verify signature with correct public key
    const isValid = dsa.verify(message, signature, publicKey);
    assert.strictEqual(isValid, true);

    // Tampered message fails verification
    const isTamperedValid = dsa.verify('Tampered SBOM drift verification root', signature, publicKey);
    assert.strictEqual(isTamperedValid, false);
  });

  it('Kyber NTT & Ring Arithmetic: executes forward and inverse NTT over Z_q (q=3329)', () => {
    const input = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      input[i] = (i * 17 + 5) % 3329;
    }

    const transformed = nttKyber(input);
    const recovered = invNttKyber(transformed);

    for (let i = 0; i < 256; i++) {
      assert.strictEqual(recovered[i], input[i], `Kyber NTT inversion failed at index ${i}`);
    }
  });

  it('MlKemEngine (FIPS 203): generates keypairs, encapsulates, and decapsulates shared secrets', () => {
    const kem = new MlKemEngine(PqcSecurityLevel.ML_KEM_768);
    const { publicKey, privateKey } = kem.generateKeyPair();

    assert.strictEqual(publicKey.level, PqcSecurityLevel.ML_KEM_768);
    assert.ok(publicKey.t);

    const { ciphertext, sharedSecret } = kem.encapsulate(publicKey);
    assert.ok(ciphertext);
    assert.strictEqual(typeof sharedSecret, 'string');
    assert.strictEqual(sharedSecret.length, 64); // 32-byte hex string

    const decapsulatedSecret = kem.decapsulate(ciphertext, privateKey);
    assert.strictEqual(decapsulatedSecret, sharedSecret);
  });

  it('HybridQuantumSafeReceipt: verifies formatting and tamper-evident receipt digests', () => {
    const receipt = new HybridQuantumSafeReceipt({
      receiptId: 'PQC-TEST-001',
      targetDigest: 'e'.repeat(64),
      classicalAlgorithm: 'ECDSA_P256',
      classicalSignature: 'c2lnbmF0dXJl',
      pqcLevel: PqcSecurityLevel.ML_DSA_65,
      pqcSignature: { signatureHex: 'f'.repeat(64) }
    });

    assert.strictEqual(receipt.quantumResistant, true);
    assert.strictEqual(receipt.verified, true);
    assert.ok(receipt.receiptDigest);

    const report = receipt.formatReport();
    assert.ok(report.includes('Hybrid Quantum-Safe Attestation Receipt'));
    assert.ok(report.includes('NIST FIPS 204'));
  });

  it('PqcAttestationEngine: generates and verifies dual classical + ML-DSA hybrid attestation quotes', () => {
    const engine = new PqcAttestationEngine({ pqcLevel: PqcSecurityLevel.ML_DSA_65 });

    const payload = {
      enclaveMeasurement: 'mr-enclave-sha256-hash',
      findingCount: 0,
      timestamp: new Date().toISOString()
    };

    const receipt = engine.signAttestation(payload);
    assert.ok(receipt.receiptId);
    assert.strictEqual(receipt.quantumResistant, true);
    assert.strictEqual(receipt.verified, true);

    // Verify valid attestation
    const isValid = engine.verifyAttestation(payload, receipt);
    assert.strictEqual(isValid, true);

    // Tampered payload fails verification
    const tamperedPayload = { ...payload, findingCount: 1 };
    const isTamperedValid = engine.verifyAttestation(tamperedPayload, receipt);
    assert.strictEqual(isTamperedValid, false);
  });

  it('JsTsScanner: integrates PQC hybrid attestation signing and verification seamlessly', () => {
    const scanner = new JsTsScanner();
    const payload = 'Critical Infrastructure Supply Chain Attestation';

    const receipt = scanner.signAttestationPqc(payload);
    assert.ok(receipt);
    assert.strictEqual(receipt.quantumResistant, true);

    const verified = scanner.verifyAttestationPqc(payload, receipt);
    assert.strictEqual(verified, true);

    const tamperedVerified = scanner.verifyAttestationPqc('Tampered Payload', receipt);
    assert.strictEqual(tamperedVerified, false);
  });
});
