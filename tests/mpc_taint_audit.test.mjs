// Role: Test Suite for Multi-Party Computation (MPC) Differential Taint Audit Engine
import { describe, it } from 'node:test';
import assert from 'node:assert';
import crypto from 'node:crypto';
import {
  MpcTaintAuditor,
  MpcTaintShare,
  MpcBoundaryDescriptor,
  ShamirTaintSharing,
  GaloisFieldMath,
  TaintLevel,
  taintLevelToValue,
  valueToTaintLevel,
  JsTsScanner
} from '../src/index.mjs';

describe('Multi-Party Computation (MPC) Differential Taint Audit Suite', () => {
  it('GaloisFieldMath: executes modular arithmetic correctly over GF(65537)', () => {
    const p = 65537;
    assert.strictEqual(GaloisFieldMath.add(65530, 10, p), 3);
    assert.strictEqual(GaloisFieldMath.sub(5, 10, p), 65532);
    assert.strictEqual(GaloisFieldMath.mul(100, 200, p), (100 * 200) % p);

    // Inverse test: (a * inv(a)) mod p === 1
    const a = 12345;
    const invA = GaloisFieldMath.inv(a, p);
    assert.strictEqual(GaloisFieldMath.mul(a, invA, p), 1);

    // Division test: (a / b) * b mod p === a
    const b = 54321;
    const divRes = GaloisFieldMath.div(a, b, p);
    assert.strictEqual(GaloisFieldMath.mul(divRes, b, p), a);
  });

  it('ShamirTaintSharing: splits and reconstructs secret taint level using threshold shares', () => {
    const secretTaint = TaintLevel.CRITICAL_TAINT; // 3
    const threshold = 2;
    const totalShares = 3;

    const shares = ShamirTaintSharing.split(secretTaint, threshold, totalShares, 'userId');
    assert.strictEqual(shares.length, 3);

    // Each share must have valid cryptographic commitment
    for (const sh of shares) {
      assert.strictEqual(sh.verifyCommitment(), true);
    }

    // Reconstruct with threshold (shares 0 and 1)
    const rec1 = ShamirTaintSharing.reconstruct([shares[0], shares[1]]);
    assert.strictEqual(rec1, secretTaint);

    // Reconstruct with shares 1 and 2
    const rec2 = ShamirTaintSharing.reconstruct([shares[1], shares[2]]);
    assert.strictEqual(rec2, secretTaint);

    // Reconstruct with shares 0 and 2
    const rec3 = ShamirTaintSharing.reconstruct([shares[0], shares[2]]);
    assert.strictEqual(rec3, secretTaint);
  });

  it('ShamirTaintSharing: rejects tampered shares upon commitment check', () => {
    const shares = ShamirTaintSharing.split(TaintLevel.TAINTED, 2, 3, 'authKey');
    // Tamper shareValue
    shares[0].shareValue = (shares[0].shareValue + 1) % 65537;

    assert.throws(() => {
      ShamirTaintSharing.reconstruct([shares[0], shares[1]]);
    }, /Tampered or invalid share commitment/);
  });

  it('ShamirTaintSharing: performs homomorphic addition and scaling over shares', () => {
    const valA = 1; // CLEANSED
    const valB = 2; // TAINTED
    const sharesA = ShamirTaintSharing.split(valA, 2, 3, 'tagA');
    const sharesB = ShamirTaintSharing.split(valB, 2, 3, 'tagB');

    // Homomorphic addition: shares(A + B)
    const combinedShares = ShamirTaintSharing.homomorphicAdd(sharesA, sharesB);
    const recSum = ShamirTaintSharing.reconstruct([combinedShares[0], combinedShares[1]]);
    assert.strictEqual(recSum, valA + valB); // 3 (CRITICAL_TAINT)

    // Homomorphic scaling with zero factor (sanitizer cleansing)
    const sanitizedShares = ShamirTaintSharing.homomorphicScale(combinedShares, 0);
    const recSanitized = ShamirTaintSharing.reconstruct([sanitizedShares[0], sanitizedShares[1]]);
    assert.strictEqual(recSanitized, 0); // SAFE
  });

  it('MpcTaintAuditor: exports blinded boundary descriptor with verified HMAC signature', () => {
    const auditor = new MpcTaintAuditor();
    const descriptor = auditor.exportBoundary('auth-microservice', '/v1/login', {
      userToken: 'CRITICAL_TAINT',
      requestId: 'SAFE'
    });

    assert.strictEqual(descriptor.serviceId, 'auth-microservice');
    assert.strictEqual(descriptor.endpoint, '/v1/login');
    assert.strictEqual(typeof descriptor.signature, 'string');
    assert.strictEqual(descriptor.signature.length, 64);
    assert.strictEqual(Array.isArray(descriptor.paramShares.userToken), true);
  });

  it('MpcTaintAuditor: audits multi-service data flow and confirms critical taint reachability', () => {
    const auditor = new MpcTaintAuditor({ threshold: 2, totalShares: 3 });

    const authExport = auditor.exportBoundary('AuthService', '/api/transfer', {
      accountPayload: 'CRITICAL_TAINT'
    });
    const billingExport = auditor.exportBoundary('BillingService', '/api/transfer', {
      accountPayload: 'SAFE'
    });

    const receipt = auditor.auditFlow([authExport, billingExport], 'accountPayload');

    assert.strictEqual(typeof receipt.receiptId, 'string');
    assert.strictEqual(receipt.receiptId.startsWith('MPC-RECEIPT-'), true);
    assert.strictEqual(receipt.participatingServices.length, 2);
    assert.strictEqual(receipt.taintClassification, 'CRITICAL_TAINT');
    assert.strictEqual(receipt.reachabilityStatus, 'CRITICAL_VULNERABILITY_REACHABLE');
    assert.strictEqual(receipt.verified, true);
    assert.strictEqual(typeof receipt.merkleCommitmentRoot, 'string');
  });

  it('MpcTaintAuditor: confirms sanitized flow as SANITIZED_CLEAN_FLOW', () => {
    const auditor = new MpcTaintAuditor({ threshold: 2, totalShares: 3 });

    const authExport = auditor.exportBoundary('AuthService', '/api/profile', {
      queryInput: 'TAINTED'
    });

    const receipt = auditor.auditFlow([authExport], 'queryInput', { sanitize: true });

    assert.strictEqual(receipt.rawSecret, 0);
    assert.strictEqual(receipt.taintClassification, 'SAFE');
    assert.strictEqual(receipt.reachabilityStatus, 'SAFE_FLOW');
    assert.strictEqual(receipt.verified, true);
  });

  it('integrates with JsTsScanner.prototype.auditMpcTaint', () => {
    const scanner = new JsTsScanner();
    const auditor = new MpcTaintAuditor();
    const desc = auditor.exportBoundary('Gateway', '/search', { q: 'TAINTED' });

    const receipt = scanner.auditMpcTaint([desc], 'q');
    assert.strictEqual(receipt.verified, true);
    assert.strictEqual(receipt.taintClassification, 'TAINTED');
  });
});
