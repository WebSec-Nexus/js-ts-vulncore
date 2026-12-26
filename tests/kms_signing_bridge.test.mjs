import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  KmsProviderType,
  HardwareSecurityLevel,
  KmsAlgorithm,
  computeCrc32c,
  sha256Hex,
  KmsKeyDescriptor,
  KmsSignatureReceipt,
  MockHsmProvider,
  Pkcs11TokenProvider,
  AwsKmsProvider,
  GcpKmsProvider,
  AzureKeyVaultProvider,
  KmsSigningBridge,
  JsTsScanner
} from '../src/index.mjs';

describe('M3.4-A: Hardware Security Module (PKCS#11) & Multi-Cloud KMS Unified Signing Bridge', () => {
  it('KmsProviderType & KmsAlgorithm: exports immutable provider types and algorithm enums', () => {
    assert.strictEqual(KmsProviderType.PKCS11, 'PKCS11');
    assert.strictEqual(KmsProviderType.AWS_KMS, 'AWS_KMS');
    assert.strictEqual(KmsProviderType.GCP_KMS, 'GCP_KMS');
    assert.strictEqual(KmsProviderType.AZURE_KEYVAULT, 'AZURE_KEYVAULT');
    assert.strictEqual(KmsProviderType.MOCK_HSM, 'MOCK_HSM');

    assert.strictEqual(HardwareSecurityLevel.FIPS_140_2_L3, 'FIPS_140_2_L3');
    assert.strictEqual(HardwareSecurityLevel.FIPS_140_3_L3, 'FIPS_140_3_L3');

    assert.strictEqual(KmsAlgorithm.ECDSA_P256_SHA256, 'ECDSA_P256_SHA256');
    assert.strictEqual(KmsAlgorithm.RSASSA_PSS_SHA_256, 'RSASSA_PSS_SHA_256');
    assert.strictEqual(KmsAlgorithm.ED25519, 'ED25519');
  });

  it('computeCrc32c & sha256Hex: computes exact Castagnoli CRC32C and SHA-256 digests', () => {
    // Standard CRC32C test vector for "123456789" is 0xe3069283
    const crc = computeCrc32c('123456789');
    assert.strictEqual(crc, 0xe3069283);

    const emptyCrc = computeCrc32c(Buffer.alloc(0));
    assert.strictEqual(emptyCrc, 0);

    const hash = sha256Hex('test-payload');
    const expected = crypto.createHash('sha256').update('test-payload').digest('hex');
    assert.strictEqual(hash, expected);
  });

  it('KmsKeyDescriptor & KmsSignatureReceipt: verifies metadata serialization and reports', () => {
    const desc = new KmsKeyDescriptor({
      keyId: 'key-test-01',
      provider: KmsProviderType.PKCS11,
      algorithm: KmsAlgorithm.ECDSA_P256_SHA256,
      label: 'Signing Root',
      hardwareBacked: true,
      protectionLevel: HardwareSecurityLevel.FIPS_140_2_L3
    });

    const json = desc.toJSON();
    assert.strictEqual(json.keyId, 'key-test-01');
    assert.strictEqual(json.provider, KmsProviderType.PKCS11);
    assert.strictEqual(json.hardwareBacked, true);

    const receipt = new KmsSignatureReceipt({
      receiptId: 'receipt-01',
      provider: KmsProviderType.AWS_KMS,
      keyId: 'key-test-01',
      keyArn: 'arn:aws:kms:us-east-1:123456789012:key/key-test-01',
      algorithm: KmsAlgorithm.ECDSA_P256_SHA256,
      digest: 'a'.repeat(64),
      signatureHex: 'deadbeef'
    });

    assert.strictEqual(receipt.verified, true);
    assert.ok(receipt.receiptDigest);
    const report = receipt.formatReport();
    assert.ok(report.includes('KMS Cryptographic Signature Receipt'));
    assert.ok(report.includes('AWS_KMS'));
  });

  it('MockHsmProvider: generates keys, signs digests, and verifies signatures with tamper resistance', async () => {
    const provider = new MockHsmProvider();
    const key = provider.createKey('mock-ec-key-01', KmsAlgorithm.ECDSA_P256_SHA256);

    assert.strictEqual(key.keyId, 'mock-ec-key-01');
    assert.strictEqual(key.hardwareBacked, true);

    const payload = 'Confidential scan finding attestation quote';
    const digest = sha256Hex(payload);

    const receipt = await provider.sign('mock-ec-key-01', digest);
    assert.strictEqual(receipt.keyId, 'mock-ec-key-01');
    assert.strictEqual(receipt.digest, digest);
    assert.strictEqual(receipt.verified, true);

    // Verify valid signature
    const isValid = await provider.verify('mock-ec-key-01', digest, receipt.signatureHex);
    assert.strictEqual(isValid, true);

    // Tampered digest fails verification
    const tamperedDigest = sha256Hex('Tampered finding payload');
    const isTamperedValid = await provider.verify('mock-ec-key-01', tamperedDigest, receipt.signatureHex);
    assert.strictEqual(isTamperedValid, false);
  });

  it('Pkcs11TokenProvider: manages slots, sessions, PIN authentication, and hardware keypairs', async () => {
    const pkcs11 = new Pkcs11TokenProvider({ pinSalt: 'test-salt' });
    const keys = await pkcs11.listKeys();
    assert.ok(keys.length > 0);
    assert.strictEqual(keys[0].provider, KmsProviderType.PKCS11);

    // Session management and PIN authentication
    const sessionId = pkcs11.openSession(0);
    assert.ok(sessionId.startsWith('pkcs11-sess-'));

    // Bad PIN fails and decrements retry count
    assert.throws(() => {
      pkcs11.login(sessionId, 'USER', 'wrong-pin');
    }, /PKCS#11 Login failed/);

    // Correct PIN succeeds
    const loggedIn = pkcs11.login(sessionId, 'USER', '123456');
    assert.strictEqual(loggedIn, true);

    pkcs11.closeSession(sessionId);

    // Generate RSA PSS Keypair
    const rsaKey = pkcs11.generateKeyPair(0, {
      keyId: 'yubikey-rsa-01',
      algorithm: KmsAlgorithm.RSASSA_PSS_SHA_256,
      pin: '123456'
    });
    assert.strictEqual(rsaKey.algorithm, KmsAlgorithm.RSASSA_PSS_SHA_256);

    const digest = sha256Hex('Attestation Report Data');
    const rsaReceipt = await pkcs11.sign('yubikey-rsa-01', digest, { slotId: 0, pin: '123456' });
    assert.strictEqual(rsaReceipt.verified, true);

    const rsaVerified = await pkcs11.verify('yubikey-rsa-01', digest, rsaReceipt.signatureHex);
    assert.strictEqual(rsaVerified, true);
  });

  it('Cloud KMS Providers: AwsKmsProvider, GcpKmsProvider, and AzureKeyVaultProvider', async () => {
    // AWS KMS
    const aws = new AwsKmsProvider({ region: 'us-west-2' });
    const awsKey = aws.createKey({ keyId: 'aws-key-01' });
    const digest = sha256Hex('AWS attestation digest');
    const awsReceipt = await aws.sign('aws-key-01', digest);
    assert.strictEqual(awsReceipt.provider, KmsProviderType.AWS_KMS);
    const awsValid = await aws.verify('aws-key-01', digest, awsReceipt.signatureHex);
    assert.strictEqual(awsValid, true);

    // GCP Cloud KMS (validates CRC32C in receipt)
    const gcp = new GcpKmsProvider({ location: 'global', keyRing: 'vulncore-ring' });
    const gcpKey = gcp.createCryptoKey('gcp-key-01');
    const gcpReceipt = await gcp.sign('gcp-key-01', digest);
    assert.strictEqual(gcpReceipt.provider, KmsProviderType.GCP_KMS);
    assert.ok(gcpReceipt.provenance.digestCrc32c);
    assert.strictEqual(gcpReceipt.provenance.cloudHsmVerified, true);
    const gcpValid = await gcp.verify('gcp-key-01', digest, gcpReceipt.signatureHex);
    assert.strictEqual(gcpValid, true);

    // Azure Key Vault
    const azure = new AzureKeyVaultProvider({ vaultName: 'vulncore-vault' });
    const azureKey = azure.createKey('azure-key-01');
    const azureReceipt = await azure.sign('azure-key-01', digest);
    assert.strictEqual(azureReceipt.provider, KmsProviderType.AZURE_KEYVAULT);
    const azureValid = await azure.verify('azure-key-01', digest, azureReceipt.signatureHex);
    assert.strictEqual(azureValid, true);
  });

  it('KmsSigningBridge: orchestrates multi-provider key lookup, signing, receipt verification, and provenance audit', async () => {
    const bridge = new KmsSigningBridge();

    const allKeys = await bridge.listKeys();
    assert.ok(allKeys.length >= 2);

    const payload = {
      scanId: 'scan-12345',
      findingCount: 0,
      timestamp: new Date().toISOString()
    };

    // Sign with Mock HSM (default)
    const receipt = await bridge.signPayload(payload);
    assert.ok(receipt.receiptId);
    assert.strictEqual(receipt.verified, true);

    // Verify valid receipt
    const valid = await bridge.verifyReceipt(payload, receipt);
    assert.strictEqual(valid, true);

    // Tampered payload fails verification
    const tamperedPayload = { ...payload, findingCount: 99 };
    const tamperedValid = await bridge.verifyReceipt(tamperedPayload, receipt);
    assert.strictEqual(tamperedValid, false);

    // Audit key provenance
    const audit = await bridge.auditKeyProvenance(receipt.keyId);
    assert.strictEqual(audit.found, true);
    assert.strictEqual(audit.compliant, true);
    const auditReport = bridge.formatProvenanceReport(audit);
    assert.ok(auditReport.includes('Key Hardware Provenance Audit'));
    assert.ok(auditReport.includes('COMPLIANT'));
  });

  it('JsTsScanner: integrates KMS signing, verification, and key provenance audit', async () => {
    const scanner = new JsTsScanner();
    const payload = {
      measurement: 'mrenclave-measurement-01',
      clean: true
    };

    const receipt = await scanner.signAttestationKms(payload);
    assert.ok(receipt);
    assert.strictEqual(receipt.verified, true);

    const verified = await scanner.verifyAttestationKms(payload, receipt);
    assert.strictEqual(verified, true);

    const audit = await scanner.auditKmsKeyProvenance(receipt.keyId);
    assert.strictEqual(audit.compliant, true);
  });
});
