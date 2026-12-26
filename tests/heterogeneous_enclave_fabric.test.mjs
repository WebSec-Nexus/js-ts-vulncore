import test from 'node:test';
import assert from 'node:assert/strict';

import {
  EnclaveArchitecture,
  TeeAttestationStatus,
  IntelTdxReport,
  AmdSevSnpReport,
  ArmCcaReport,
  AppleSepReport,
  FabricAttestationReceipt,
  HeterogeneousEnclaveFabric,
  computeSha256
} from '../src/enclave/heterogeneous_enclave_fabric.mjs';

test('Subsystem 59: Heterogeneous Confidential Computing Hardware Enclave Fabric', async (t) => {
  await t.test('EnclaveArchitecture and TeeAttestationStatus enums', () => {
    assert.strictEqual(EnclaveArchitecture.INTEL_TDX, 'INTEL_TDX');
    assert.strictEqual(EnclaveArchitecture.AMD_SEV_SNP, 'AMD_SEV_SNP');
    assert.strictEqual(EnclaveArchitecture.ARM_CCA, 'ARM_CCA');
    assert.strictEqual(EnclaveArchitecture.APPLE_SILICON_SEP, 'APPLE_SILICON_SEP');

    assert.strictEqual(TeeAttestationStatus.VERIFIED, 'VERIFIED');
    assert.strictEqual(TeeAttestationStatus.POLICY_VIOLATION, 'POLICY_VIOLATION');
    assert.strictEqual(TeeAttestationStatus.MEASUREMENT_MISMATCH, 'MEASUREMENT_MISMATCH');
  });

  await t.test('IntelTdxReport creation and verification', () => {
    const report = new IntelTdxReport({
      mrtd: computeSha256('custom-mrtd'),
      reportData: computeSha256('finding-receipt-001'),
      debug: false
    });

    assert.ok(report.getCompositeMeasurement().length === 64);

    const fabric = new HeterogeneousEnclaveFabric();
    const result = fabric.verifyIntelTdxReport(report, {
      expectedMrtd: computeSha256('custom-mrtd'),
      expectedReportData: computeSha256('finding-receipt-001')
    });
    assert.strictEqual(result.status, TeeAttestationStatus.VERIFIED);

    // Debug policy violation
    const debugReport = new IntelTdxReport({ debug: true });
    const failResult = fabric.verifyIntelTdxReport(debugReport, { allowDebug: false });
    assert.strictEqual(failResult.status, TeeAttestationStatus.POLICY_VIOLATION);
  });

  await t.test('AmdSevSnpReport creation and verification', () => {
    const report = new AmdSevSnpReport({
      measurement: computeSha256('snp-measurement'),
      vmpl: 0,
      policy: 0x30000
    });

    assert.strictEqual(report.isDebugDisallowed(), true);

    const fabric = new HeterogeneousEnclaveFabric();
    const result = fabric.verifyAmdSevSnpReport(report, {
      expectedMeasurement: computeSha256('snp-measurement'),
      maxVmpl: 1
    });
    assert.strictEqual(result.status, TeeAttestationStatus.VERIFIED);

    // VMPL policy violation
    const highVmpl = new AmdSevSnpReport({ vmpl: 3 });
    const failResult = fabric.verifyAmdSevSnpReport(highVmpl, { maxVmpl: 1 });
    assert.strictEqual(failResult.status, TeeAttestationStatus.POLICY_VIOLATION);
  });

  await t.test('ArmCcaReport creation and verification', () => {
    const report = new ArmCcaReport({
      rim: computeSha256('arm-cca-rim-golden'),
      challenge: computeSha256('session-challenge-nonce')
    });

    assert.ok(report.getRealmDigest().length === 64);

    const fabric = new HeterogeneousEnclaveFabric();
    const result = fabric.verifyArmCcaReport(report, {
      expectedRim: computeSha256('arm-cca-rim-golden'),
      expectedChallenge: computeSha256('session-challenge-nonce')
    });
    assert.strictEqual(result.status, TeeAttestationStatus.VERIFIED);

    // Replay attack / challenge mismatch
    const replayResult = fabric.verifyArmCcaReport(report, {
      expectedChallenge: computeSha256('tampered-challenge-nonce')
    });
    assert.strictEqual(replayResult.status, TeeAttestationStatus.REPLAY_ATTACK);
  });

  await t.test('AppleSepReport GMAC tag authentication and verification', () => {
    const report = new AppleSepReport({
      chipId: 'Apple-M3-Max-SEP',
      uidKeyHash: computeSha256('hardware-uid-1234'),
      secureSeed: computeSha256('high-entropy-seed-5678')
    });

    assert.strictEqual(report.verifyAuthTag(), true);

    const fabric = new HeterogeneousEnclaveFabric();
    const result = fabric.verifyAppleSepReport(report);
    assert.strictEqual(result.status, TeeAttestationStatus.VERIFIED);

    // Tampered auth tag
    report.authTag = 'tampered-auth-tag-hex';
    assert.strictEqual(report.verifyAuthTag(), false);
    const failResult = fabric.verifyAppleSepReport(report);
    assert.strictEqual(failResult.status, TeeAttestationStatus.INVALID_SIGNATURE);
  });

  await t.test('FabricAttestationReceipt cryptographic integrity and tamper detection', () => {
    const receipt = new FabricAttestationReceipt({
      receiptId: 'receipt-fabric-01',
      attestedArchitectures: [
        EnclaveArchitecture.INTEL_TDX,
        EnclaveArchitecture.AMD_SEV_SNP,
        EnclaveArchitecture.ARM_CCA,
        EnclaveArchitecture.APPLE_SILICON_SEP
      ],
      totalNodes: 4,
      verifiedNodes: 4,
      quorumReached: true,
      normalizedSecurityScore: 1.0
    });

    assert.strictEqual(receipt.verify(), true);

    // Tamper test
    receipt.normalizedSecurityScore = 0.5;
    assert.strictEqual(receipt.verify(), false);
  });

  await t.test('HeterogeneousEnclaveFabric multi-node fleet attestation', () => {
    const fabric = new HeterogeneousEnclaveFabric({ quorumThreshold: 0.75 });

    // Fleet of all 4 architectures
    const receipt = fabric.attestHeterogeneousFleet();
    assert.ok(receipt instanceof FabricAttestationReceipt);
    assert.strictEqual(receipt.verify(), true);
    assert.strictEqual(receipt.totalNodes, 4);
    assert.strictEqual(receipt.verifiedNodes, 4);
    assert.strictEqual(receipt.quorumReached, true);
    assert.strictEqual(receipt.normalizedSecurityScore, 1.0);
    assert.strictEqual(receipt.attestedArchitectures.length, 4);
  });
});
