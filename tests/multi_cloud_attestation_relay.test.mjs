import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  EnclavePlatformType,
  ZK_RELAY_PRIME,
  modPow,
  modAdd,
  modMul,
  hashToBigInt,
  EnclaveEvidence,
  ZeroKnowledgeAttestationProof,
  MultiCloudRelayReceipt,
  CrossCloudAttestationRelay
} from '../src/relay/multi_cloud_attestation_relay.mjs';

test('Zero-Knowledge Multi-Cloud Confidential Attestation Relay Suite', async (t) => {
  await t.test('Modular arithmetic and hashToBigInt helpers', () => {
    const base = 5n;
    const exp = 3n;
    const mod = 13n;
    assert.equal(modPow(base, exp, mod), 8n); // 125 % 13 = 8

    assert.equal(modAdd(7n, 8n, 10n), 5n);
    assert.equal(modMul(6n, 7n, 10n), 2n);

    const bi = hashToBigInt('test_measurement_str');
    assert.ok(bi > 0n);
    assert.ok(bi < ZK_RELAY_PRIME);
  });

  await t.test('EnclaveEvidence computes deterministic digest', () => {
    const ev1 = new EnclaveEvidence({
      evidenceId: 'ev-test-1',
      platform: EnclavePlatformType.AWS_NITRO,
      measurement: 'a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0',
      userData: 'sast_finding_digest_123',
      quoteSignature: 'sig-hardware-456'
    });

    const d1 = ev1.computeEvidenceDigest();
    const d2 = ev1.computeEvidenceDigest();
    assert.equal(d1, d2);
    assert.equal(d1.length, 64);
  });

  await t.test('CrossCloudAttestationRelay generates and verifies valid ZK proof', () => {
    const relay = new CrossCloudAttestationRelay();
    const nitroMeasurement = 'a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0';

    const evidence = new EnclaveEvidence({
      platform: EnclavePlatformType.AWS_NITRO,
      measurement: nitroMeasurement,
      userData: 'sast_scan_report_hash_999'
    });

    const proof = relay.generateZkProof(evidence, 'fixed_salt_for_test');
    assert.ok(proof instanceof ZeroKnowledgeAttestationProof);
    assert.equal(proof.platform, EnclavePlatformType.AWS_NITRO);

    const verified = relay.verifyZkProof(proof, nitroMeasurement);
    assert.equal(verified, true);

    // Verify rejection if measurement does not match
    const tamperedMeasurement = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff';
    const fakeVerified = relay.verifyZkProof(proof, tamperedMeasurement);
    assert.equal(fakeVerified, false);
  });

  await t.test('Cross-cloud relay executes attestation across AWS, GCP, and Azure with quorum receipt', () => {
    const relay = new CrossCloudAttestationRelay();
    const sevMeasurement = 'b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef01a';

    const evidence = new EnclaveEvidence({
      platform: EnclavePlatformType.GCP_CONFIDENTIAL_VM_SEV,
      measurement: sevMeasurement,
      userData: 'codebase_drift_sbom_hash_777'
    });

    const receipt = relay.relayAttestation(
      evidence,
      EnclavePlatformType.GCP_CONFIDENTIAL_VM_SEV,
      EnclavePlatformType.AWS_NITRO
    );

    assert.ok(receipt instanceof MultiCloudRelayReceipt);
    assert.equal(receipt.sourceCloud, EnclavePlatformType.GCP_CONFIDENTIAL_VM_SEV);
    assert.equal(receipt.targetCloud, EnclavePlatformType.AWS_NITRO);
    assert.equal(receipt.goldenMatched, true);
    assert.ok(receipt.validatorQuorumSize >= 3);
    assert.ok(receipt.verify());
  });

  await t.test('MultiCloudRelayReceipt detects tampering', () => {
    const receipt = new MultiCloudRelayReceipt({
      sourceCloud: 'AWS_NITRO',
      targetCloud: 'AZURE_DCAP_SGX_TDX',
      evidenceDigest: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
      zkProofHash: 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899',
      goldenMatched: true,
      validatorQuorumSize: 3,
      validatorSignatures: [
        { validatorId: 'v1', cloud: 'AWS', signature: 's1' },
        { validatorId: 'v2', cloud: 'GCP', signature: 's2' }
      ]
    });

    assert.ok(receipt.verify());

    // Tampering test
    receipt.targetCloud = 'COMPROMISED_CLOUD';
    assert.equal(receipt.verify(), false);
  });
});
