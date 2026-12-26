import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  EnclaveAttestationEngine,
  HardwareAttestationQuote,
  EnclaveType,
  AttestationStatus,
  computeReportData,
  computeCodebaseMeasurement
} from '../src/enclave/enclave_attestation.mjs';
import { JsTsScanner } from '../src/index.mjs';

describe('Intel SGX & AMD SEV-SNP Confidential Computing Attestation Suite', () => {
  it('computes deterministic REPORT_DATA binding findings count, hash, and commit', () => {
    const reportData1 = computeReportData({
      findingsCount: 3,
      findingsHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      commitSha: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
      nonce: 'freshness-nonce-001'
    });
    const reportData2 = computeReportData({
      findingsCount: 3,
      findingsHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      commitSha: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
      nonce: 'freshness-nonce-001'
    });

    assert.equal(typeof reportData1, 'string');
    assert.equal(reportData1.length, 128); // 64 bytes in hex
    assert.equal(reportData1, reportData2, 'Deterministic inputs must yield identical REPORT_DATA');

    const differentReportData = computeReportData({
      findingsCount: 4,
      findingsHash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      commitSha: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
      nonce: 'freshness-nonce-001'
    });
    assert.notEqual(reportData1, differentReportData);
  });

  it('measures codebase files deterministically producing MRENCLAVE', () => {
    const fileA = 'src/enclave/enclave_attestation.mjs';
    const measurement1 = computeCodebaseMeasurement([fileA]);
    const measurement2 = computeCodebaseMeasurement([fileA]);

    assert.equal(typeof measurement1, 'string');
    assert.equal(measurement1.length, 64);
    assert.equal(measurement1, measurement2);
  });

  it('generates and verifies Intel SGX DCAP hardware attestation quote', () => {
    const engine = new EnclaveAttestationEngine({
      enclaveType: EnclaveType.INTEL_SGX,
      allowDebug: true
    });

    const mockScan = {
      sastFindings: [
        { ruleId: 'JS-SEC-001', severity: 'HIGH', filename: 'app.js', line: 12 }
      ],
      scaFindings: []
    };

    const quote = engine.generateQuote(mockScan, {
      commitSha: '1111222233334444555566667777888899990000',
      nonce: 'test-nonce-123',
      debug: false
    });

    assert.equal(quote.enclaveType, EnclaveType.INTEL_SGX);
    assert.equal(quote.version, 3);
    assert.equal(quote.debug, false);
    assert.ok(quote.signature.length > 30);
    assert.ok(quote.signingCertChain.length > 0);

    const receipt = engine.verifyQuote(quote, {
      allowDebug: false
    });

    assert.equal(receipt.verified, true);
    assert.equal(receipt.status, AttestationStatus.VALID);
  });

  it('generates and verifies AMD SEV-SNP attestation quote', () => {
    const engine = new EnclaveAttestationEngine({
      enclaveType: EnclaveType.AMD_SEV_SNP,
      allowDebug: false
    });

    const mockScan = { sastFindings: [], scaFindings: [] };
    const quote = engine.generateQuote(mockScan, { debug: false });

    assert.equal(quote.enclaveType, EnclaveType.AMD_SEV_SNP);
    assert.equal(quote.version, 1);

    const receipt = engine.verifyQuote(quote);
    assert.equal(receipt.verified, true);
    assert.equal(receipt.status, AttestationStatus.VALID);
  });

  it('detects cryptographic signature tampering and rejects quote', () => {
    const engine = new EnclaveAttestationEngine();
    const quote = engine.generateQuote({ sastFindings: [] });

    // Tamper with signature
    quote.signature = quote.signature.slice(0, -4) + 'abcd';

    const receipt = engine.verifyQuote(quote);
    assert.equal(receipt.verified, false);
    assert.equal(receipt.status, AttestationStatus.INVALID_SIGNATURE);
  });

  it('rejects quote when MRENCLAVE measurement does not match expected baseline', () => {
    const engine = new EnclaveAttestationEngine();
    const quote = engine.generateQuote({ sastFindings: [] }, { mrEnclave: '1111111111111111111111111111111111111111111111111111111111111111' });

    const receipt = engine.verifyQuote(quote, {
      expectedMrEnclave: '2222222222222222222222222222222222222222222222222222222222222222'
    });
    assert.equal(receipt.verified, false);
    assert.equal(receipt.status, AttestationStatus.MEASUREMENT_MISMATCH);
  });

  it('rejects quote when debug enclave is disallowed in production', () => {
    const engine = new EnclaveAttestationEngine({ allowDebug: false });
    const quote = engine.generateQuote({ sastFindings: [] }, { debug: true });

    const receipt = engine.verifyQuote(quote, { allowDebug: false });
    assert.equal(receipt.verified, false);
    assert.equal(receipt.status, AttestationStatus.DEBUG_ENCLAVE_DISALLOWED);
  });

  it('rejects quote when MRSIGNER is untrusted', () => {
    const engine = new EnclaveAttestationEngine();
    const quote = engine.generateQuote({ sastFindings: [] });

    const receipt = engine.verifyQuote(quote, {
      expectedMrSigner: '0000000000000000000000000000000000000000000000000000000000000000'
    });
    assert.equal(receipt.verified, false);
    assert.equal(receipt.status, AttestationStatus.SIGNER_UNTRUSTED);
  });

  it('integrates seamlessly with JsTsScanner prototype methods', () => {
    const scanner = new JsTsScanner();
    const scanResult = { sastFindings: [], scaFindings: [] };

    const quote = scanner.generateEnclaveAttestation(scanResult, {
      commitSha: 'abcdef1234567890abcdef1234567890abcdef12',
      debug: false
    });
    assert.ok(quote instanceof HardwareAttestationQuote);

    const receipt = scanner.verifyEnclaveAttestation(quote);
    assert.equal(receipt.verified, true);
    assert.equal(receipt.status, AttestationStatus.VALID);
  });
});
