// Role: Unit & Integration Test Suite for Quantum Key Distribution (QKD) BB84 Telemetry Audit
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PhotonPolarizationBasis,
  PolarizationState,
  QkdStatus,
  TelemetrySecurityLevel,
  QuantumChannelSimulator,
  QkdProtocolSimulator,
  QkdTelemetryReceipt,
  QkdTelemetryAuditEngine,
  encodePhoton,
  measurePhoton,
  generateRandomBits,
  generateRandomBases,
  computeSha256
} from '../src/qkd/qkd_telemetry_audit.mjs';

test('Quantum Key Distribution (BB84) SAST Telemetry Audit Suite', async (t) => {
  await t.test('Photon encoding and measurement physical mechanics', () => {
    // Rectilinear basis: 0 -> H, 1 -> V
    assert.equal(encodePhoton(0, PhotonPolarizationBasis.RECTILINEAR), PolarizationState.HORIZONTAL);
    assert.equal(encodePhoton(1, PhotonPolarizationBasis.RECTILINEAR), PolarizationState.VERTICAL);

    // Diagonal basis: 0 -> D_PLUS, 1 -> D_MINUS
    assert.equal(encodePhoton(0, PhotonPolarizationBasis.DIAGONAL), PolarizationState.DIAGONAL_PLUS);
    assert.equal(encodePhoton(1, PhotonPolarizationBasis.DIAGONAL), PolarizationState.DIAGONAL_MINUS);

    // Matching basis measurement should be deterministic with 0 noise
    const bit0 = measurePhoton(PolarizationState.HORIZONTAL, PhotonPolarizationBasis.RECTILINEAR, 0);
    assert.equal(bit0, 0);
    const bit1 = measurePhoton(PolarizationState.VERTICAL, PhotonPolarizationBasis.RECTILINEAR, 0);
    assert.equal(bit1, 1);
    const diag0 = measurePhoton(PolarizationState.DIAGONAL_PLUS, PhotonPolarizationBasis.DIAGONAL, 0);
    assert.equal(diag0, 0);
    const diag1 = measurePhoton(PolarizationState.DIAGONAL_MINUS, PhotonPolarizationBasis.DIAGONAL, 0);
    assert.equal(diag1, 1);
  });

  await t.test('BB84 protocol simulator successfully distills 256-bit key in clean channel', () => {
    const simulator = new QkdProtocolSimulator({ qberThreshold: 0.11, sampleFraction: 0.20 });
    const result = simulator.runKeyExchange(256, { noiseRate: 0.005, eveInterceptionRate: 0.0 });

    assert.equal(result.status, QkdStatus.SECURE_KEY_DISTRIBUTED);
    assert.equal(result.eveDetected, false);
    assert.ok(result.qber < 0.11);
    assert.equal(result.finalKeyLengthBits, 256);
    assert.ok(result.aliceDistilledKey instanceof Buffer);
    assert.ok(result.bobDistilledKey instanceof Buffer);
    assert.equal(result.aliceDistilledKey.toString('hex'), result.bobDistilledKey.toString('hex'));
  });

  await t.test('BB84 protocol detects eavesdropper (Eve) intercept-resend attack and aborts', () => {
    const simulator = new QkdProtocolSimulator({ qberThreshold: 0.11 });
    // Active Eve intercepting 80% of pulses introduces ~20% error into sifted key
    const result = simulator.runKeyExchange(256, { noiseRate: 0.0, eveInterceptionRate: 0.8 });

    assert.equal(result.status, QkdStatus.EAVESDROPPER_DETECTED);
    assert.equal(result.eveDetected, true);
    assert.ok(result.qber >= 0.11);
    assert.equal(result.aliceDistilledKey, null);
    assert.equal(result.bobDistilledKey, null);
  });

  await t.test('QkdTelemetryAuditEngine encrypts and decrypts SAST telemetry with AES-GCM-256', () => {
    const engine = new QkdTelemetryAuditEngine({ qberThreshold: 0.11, pulseCount: 256 });
    const sampleTelemetry = {
      scanTarget: 'js-ts-vulncore',
      criticalFindings: 0,
      taintSinksChecked: 42,
      timestamp: '2026-11-11T12:00:00.000Z'
    };

    const { receipt, distilledKey, decryptedTelemetry } = engine.distillKeyAndEncryptTelemetry(
      sampleTelemetry,
      { noiseRate: 0.005, securityLevel: TelemetrySecurityLevel.AUTHENTICATED_AES_GCM }
    );

    assert.ok(receipt);
    assert.equal(receipt.status, QkdStatus.SECURE_KEY_DISTRIBUTED);
    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(distilledKey instanceof Buffer);
    assert.ok(receipt.encryptedPayloadHex);

    const recoveredPlaintext = engine.decryptTelemetryWithKey(
      receipt.encryptedPayloadHex,
      distilledKey,
      TelemetrySecurityLevel.AUTHENTICATED_AES_GCM
    );
    const recoveredObj = JSON.parse(recoveredPlaintext);
    assert.equal(recoveredObj.scanTarget, sampleTelemetry.scanTarget);
    assert.equal(recoveredObj.taintSinksChecked, 42);
  });

  await t.test('QkdTelemetryAuditEngine supports Unconditional One-Time Pad (OTP) encryption', () => {
    const engine = new QkdTelemetryAuditEngine({ pulseCount: 256 });
    const telemetryMsg = 'TOP_SECRET_SAST_ZERO_DAY_RECEIPT';

    const { receipt, distilledKey } = engine.distillKeyAndEncryptTelemetry(
      telemetryMsg,
      { noiseRate: 0.0, securityLevel: TelemetrySecurityLevel.UNCONDITIONAL_OTP }
    );

    assert.equal(receipt.status, QkdStatus.SECURE_KEY_DISTRIBUTED);
    assert.equal(receipt.securityLevel, TelemetrySecurityLevel.UNCONDITIONAL_OTP);
    assert.equal(receipt.verifyIntegrity(), true);

    const decrypted = engine.decryptTelemetryWithKey(
      receipt.encryptedPayloadHex,
      distilledKey,
      TelemetrySecurityLevel.UNCONDITIONAL_OTP
    );
    assert.equal(decrypted, telemetryMsg);
  });

  await t.test('Receipt formatting and tamper resistance', () => {
    const receipt = new QkdTelemetryReceipt({
      pulseCount: 256,
      siftedKeyLength: 128,
      finalKeyLengthBits: 256,
      qber: 0.02,
      qberThreshold: 0.11,
      eveDetected: false,
      status: QkdStatus.SECURE_KEY_DISTRIBUTED,
      telemetryPayloadDigest: computeSha256('test-payload'),
      sharedKeyDigest: computeSha256('test-key')
    });

    assert.equal(receipt.verifyIntegrity(), true);
    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('Quantum Key Distribution (BB84)'));
    assert.ok(summary.includes('Observed QBER:    2.00%'));

    // Tamper test
    receipt.qber = 0.50; // Modified without updating seal
    assert.equal(receipt.verifyIntegrity(), false);
  });
});
