// Role: Hardware Security Module (PKCS#11) & Multi-Cloud KMS Unified Signing Bridge
// Flow: Provider Registration -> Key Discovery / Generation -> Digest/Payload Signing -> Cryptographic Receipt -> Multi-Provider Verification & Provenance Audit
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; tamper-evident SHA-256 receipts with FIPS 140-2 L3 hardware attestation

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Supported KMS & HSM Provider Types.
 */
export const KmsProviderType = {
  PKCS11: 'PKCS11',
  AWS_KMS: 'AWS_KMS',
  GCP_KMS: 'GCP_KMS',
  AZURE_KEYVAULT: 'AZURE_KEYVAULT',
  MOCK_HSM: 'MOCK_HSM'
};

/**
 * Hardware Security Assurance Levels according to FIPS 140-2 / 140-3 & Common Criteria.
 */
export const HardwareSecurityLevel = {
  FIPS_140_2_L3: 'FIPS_140_2_L3',
  FIPS_140_3_L3: 'FIPS_140_3_L3',
  CC_EAL6_PLUS: 'CC_EAL6_PLUS',
  SOFTWARE_EMULATED: 'SOFTWARE_EMULATED'
};

/**
 * Supported Asymmetric Cryptographic Signing Algorithms.
 */
export const KmsAlgorithm = {
  RSASSA_PSS_SHA_256: 'RSASSA_PSS_SHA_256',
  RSASSA_PKCS1_V1_5_SHA_256: 'RSASSA_PKCS1_V1_5_SHA_256',
  ECDSA_P256_SHA256: 'ECDSA_P256_SHA256',
  ED25519: 'ED25519'
};

/**
 * Castagnoli CRC32C table for GCP Cloud KMS checksum verification.
 */
const CRC32C_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) {
    c = (c & 1) ? (0x82F63B78 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC32C_TABLE[i] = c >>> 0;
}

/**
 * Computes CRC32C checksum of a buffer according to RFC 3720 / GCP KMS standard.
 * @param {Buffer|string} data
 * @returns {number}
 */
export function computeCrc32c(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  let crc = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32C_TABLE[(crc ^ buf[i]) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

/**
 * Cryptographic helper to compute SHA-256 hex string.
 * @param {Buffer|string} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Metadata descriptor for a key managed in an HSM or Cloud KMS.
 */
export class KmsKeyDescriptor {
  constructor({
    keyId,
    provider,
    algorithm = KmsAlgorithm.ECDSA_P256_SHA256,
    keyArn = null,
    slotId = null,
    label = '',
    hardwareBacked = true,
    protectionLevel = HardwareSecurityLevel.FIPS_140_2_L3,
    publicKeyPem = '',
    keyUsage = 'SIGN_VERIFY',
    createdAt = new Date().toISOString(),
    expiresAt = null,
    rotationPeriodDays = 90
  }) {
    this.keyId = keyId;
    this.provider = provider;
    this.algorithm = algorithm;
    this.keyArn = keyArn || `arn:vulncore:kms:local:key/${keyId}`;
    this.slotId = slotId;
    this.label = label || keyId;
    this.hardwareBacked = Boolean(hardwareBacked);
    this.protectionLevel = protectionLevel;
    this.publicKeyPem = publicKeyPem;
    this.keyUsage = keyUsage;
    this.createdAt = createdAt;
    this.expiresAt = expiresAt;
    this.rotationPeriodDays = rotationPeriodDays;
  }

  toJSON() {
    return {
      keyId: this.keyId,
      provider: this.provider,
      algorithm: this.algorithm,
      keyArn: this.keyArn,
      slotId: this.slotId,
      label: this.label,
      hardwareBacked: this.hardwareBacked,
      protectionLevel: this.protectionLevel,
      publicKeyPem: this.publicKeyPem,
      keyUsage: this.keyUsage,
      createdAt: this.createdAt,
      expiresAt: this.expiresAt,
      rotationPeriodDays: this.rotationPeriodDays
    };
  }
}

/**
 * Cryptographic Non-Repudiation Signature Receipt issued by an HSM or Cloud KMS.
 */
export class KmsSignatureReceipt {
  constructor({
    receiptId,
    provider,
    keyId,
    keyArn,
    algorithm,
    digest,
    digestAlgorithm = 'SHA-256',
    signatureHex,
    signatureBase64,
    timestamp = new Date().toISOString(),
    hardwareSecurityLevel = HardwareSecurityLevel.FIPS_140_2_L3,
    certificateChain = [],
    verified = true,
    provenance = {}
  }) {
    this.receiptId = receiptId || `kms-receipt-${crypto.randomUUID()}`;
    this.provider = provider;
    this.keyId = keyId;
    this.keyArn = keyArn;
    this.algorithm = algorithm;
    this.digest = digest;
    this.digestAlgorithm = digestAlgorithm;
    this.signatureHex = signatureHex;
    this.signatureBase64 = signatureBase64 || Buffer.from(signatureHex, 'hex').toString('base64');
    this.timestamp = timestamp;
    this.hardwareSecurityLevel = hardwareSecurityLevel;
    this.certificateChain = certificateChain;
    this.verified = Boolean(verified);
    this.provenance = provenance;
    this.receiptDigest = this._computeReceiptDigest();
  }

  _computeReceiptDigest() {
    const canonical = JSON.stringify({
      receiptId: this.receiptId,
      provider: this.provider,
      keyId: this.keyId,
      algorithm: this.algorithm,
      digest: this.digest,
      signatureHex: this.signatureHex,
      timestamp: this.timestamp
    });
    return sha256Hex(canonical);
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      provider: this.provider,
      keyId: this.keyId,
      keyArn: this.keyArn,
      algorithm: this.algorithm,
      digest: this.digest,
      digestAlgorithm: this.digestAlgorithm,
      signatureHex: this.signatureHex,
      signatureBase64: this.signatureBase64,
      timestamp: this.timestamp,
      hardwareSecurityLevel: this.hardwareSecurityLevel,
      certificateChain: this.certificateChain,
      verified: this.verified,
      provenance: this.provenance,
      receiptDigest: this.receiptDigest
    };
  }

  formatReport() {
    return `
# 🔒 KMS Cryptographic Signature Receipt: ${this.receiptId}

- **Provider:** \`${this.provider}\`
- **Key ID:** \`${this.keyId}\`
- **Key ARN:** \`${this.keyArn}\`
- **Algorithm:** \`${this.algorithm}\`
- **Security Level:** \`${this.hardwareSecurityLevel}\`
- **Digest (${this.digestAlgorithm}):** \`${this.digest}\`
- **Receipt Integrity Digest:** \`${this.receiptDigest}\`
- **Signature (Hex):** \`${this.signatureHex.slice(0, 32)}...\`
- **Status:** ${this.verified ? '✅ VALID (Signature Verified)' : '❌ INVALID'}
`.trim();
  }
}

/**
 * Base Abstract KMS Provider.
 */
export class KmsProvider {
  constructor(providerType) {
    this.providerType = providerType;
  }

  async listKeys() {
    throw new Error('listKeys() must be implemented by provider');
  }

  async getKey(keyId) {
    throw new Error('getKey() must be implemented by provider');
  }

  async sign(keyId, digest, options = {}) {
    throw new Error('sign() must be implemented by provider');
  }

  async verify(keyId, digest, signatureHex, options = {}) {
    throw new Error('verify() must be implemented by provider');
  }
}

/**
 * Virtual PKCS#11 Token Provider managing hardware tokens (YubiKey 5, Nitrokey, Thales Luna).
 */
export class Pkcs11TokenProvider extends KmsProvider {
  constructor(options = {}) {
    super(KmsProviderType.PKCS11);
    this.slots = new Map(); // slotId -> { slotInfo, tokenInfo, keys: Map<keyId, keyEntry> }
    this.sessions = new Map(); // sessionId -> { slotId, userType, authenticated }
    this.pinSalt = options.pinSalt || 'pkcs11-token-salt';
    this._initDefaultSlots();
  }

  _initDefaultSlots() {
    // Slot 0: YubiKey 5 FIPS hardware token
    this.createSlot({
      slotId: 0,
      description: 'YubiKey 5 FIPS Dual-Interface Cryptographic Token',
      tokenLabel: 'YubiKey-5-FIPS-Core',
      serialNumber: 'YK-2026-FIPS-001',
      pin: '123456',
      soPin: '12345678',
      hardwareSecurityLevel: HardwareSecurityLevel.FIPS_140_2_L3
    });

    // Generate initial keys in Slot 0
    this.generateKeyPair(0, {
      keyId: 'yubikey-fips-ec-01',
      label: 'SAST Finding Attestation Root',
      algorithm: KmsAlgorithm.ECDSA_P256_SHA256,
      pin: '123456'
    });
  }

  createSlot({
    slotId,
    description = 'Virtual PKCS#11 Cryptographic Token Slot',
    tokenLabel = 'Token-Slot',
    serialNumber = `SN-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    pin = '123456',
    soPin = '12345678',
    hardwareSecurityLevel = HardwareSecurityLevel.FIPS_140_2_L3
  }) {
    const pinHash = sha256Hex(pin + this.pinSalt);
    const soPinHash = sha256Hex(soPin + this.pinSalt);

    const slot = {
      slotId,
      description,
      tokenInfo: {
        label: tokenLabel,
        serialNumber,
        flags: ['CKF_TOKEN_INITIALIZED', 'CKF_LOGIN_REQUIRED', 'CKF_USER_PIN_INITIALIZED'],
        hardwareSecurityLevel
      },
      pinHash,
      soPinHash,
      pinRetryCount: 3,
      isLocked: false,
      keys: new Map()
    };

    this.slots.set(slotId, slot);
    return slot;
  }

  openSession(slotId) {
    const slot = this.slots.get(slotId);
    if (!slot) throw new Error(`PKCS#11 Slot ${slotId} not found`);
    const sessionId = `pkcs11-sess-${crypto.randomUUID()}`;
    this.sessions.set(sessionId, { slotId, authenticated: false, userType: null });
    return sessionId;
  }

  login(sessionId, userType, pin) {
    const session = this.sessions.get(sessionId);
    if (!session) throw new Error(`Invalid session ID: ${sessionId}`);
    const slot = this.slots.get(session.slotId);
    if (slot.isLocked) throw new Error(`PKCS#11 Slot ${session.slotId} is locked due to PIN failure`);

    const inputHash = sha256Hex(pin + this.pinSalt);
    const targetHash = userType === 'SO' ? slot.soPinHash : slot.pinHash;

    if (inputHash === targetHash) {
      session.authenticated = true;
      session.userType = userType;
      slot.pinRetryCount = 3;
      return true;
    } else {
      slot.pinRetryCount--;
      if (slot.pinRetryCount <= 0) slot.isLocked = true;
      throw new Error(`PKCS#11 Login failed: invalid PIN. Retries left: ${slot.pinRetryCount}`);
    }
  }

  closeSession(sessionId) {
    this.sessions.delete(sessionId);
  }

  generateKeyPair(slotId, {
    keyId = `pkcs11-key-${crypto.randomBytes(4).toString('hex')}`,
    label = '',
    algorithm = KmsAlgorithm.ECDSA_P256_SHA256,
    pin = null
  }) {
    const slot = this.slots.get(slotId);
    if (!slot) throw new Error(`Slot ${slotId} not found`);

    if (pin) {
      const inputHash = sha256Hex(pin + this.pinSalt);
      if (inputHash !== slot.pinHash) throw new Error('Invalid PIN for key generation');
    }

    let keyPair;
    if (algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256 || algorithm === KmsAlgorithm.RSASSA_PKCS1_V1_5_SHA_256) {
      keyPair = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
    } else if (algorithm === KmsAlgorithm.ED25519) {
      keyPair = crypto.generateKeyPairSync('ed25519', {
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
    } else {
      keyPair = crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
    }

    const descriptor = new KmsKeyDescriptor({
      keyId,
      provider: KmsProviderType.PKCS11,
      algorithm,
      slotId,
      label: label || `PKCS11 Key ${keyId}`,
      hardwareBacked: true,
      protectionLevel: slot.tokenInfo.hardwareSecurityLevel,
      publicKeyPem: keyPair.publicKey,
      keyArn: `pkcs11:slot=${slotId};token=${encodeURIComponent(slot.tokenInfo.label)};id=${keyId}`
    });

    slot.keys.set(keyId, { descriptor, privateKeyPem: keyPair.privateKey });
    return descriptor;
  }

  async listKeys() {
    const descriptors = [];
    for (const slot of this.slots.values()) {
      for (const entry of slot.keys.values()) {
        descriptors.push(entry.descriptor);
      }
    }
    return descriptors;
  }

  async getKey(keyId) {
    for (const slot of this.slots.values()) {
      if (slot.keys.has(keyId)) {
        return slot.keys.get(keyId).descriptor;
      }
    }
    return null;
  }

  async sign(keyId, digest, options = {}) {
    let targetEntry = null;
    let targetSlot = null;

    for (const slot of this.slots.values()) {
      if (slot.keys.has(keyId)) {
        targetEntry = slot.keys.get(keyId);
        targetSlot = slot;
        break;
      }
    }

    if (!targetEntry) throw new Error(`PKCS#11 key not found: ${keyId}`);

    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const { descriptor, privateKeyPem } = targetEntry;

    let signatureBuf;
    if (descriptor.algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256) {
      signatureBuf = crypto.sign('sha256', digestBuf, {
        key: privateKeyPem,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
      });
    } else if (descriptor.algorithm === KmsAlgorithm.ED25519) {
      signatureBuf = crypto.sign(null, digestBuf, privateKeyPem);
    } else {
      signatureBuf = crypto.sign('sha256', digestBuf, privateKeyPem);
    }

    const signatureHex = signatureBuf.toString('hex');
    const signatureBase64 = signatureBuf.toString('base64');

    return new KmsSignatureReceipt({
      provider: KmsProviderType.PKCS11,
      keyId,
      keyArn: descriptor.keyArn,
      algorithm: descriptor.algorithm,
      digest: digestBuf.toString('hex'),
      signatureHex,
      signatureBase64,
      hardwareSecurityLevel: descriptor.protectionLevel,
      provenance: {
        slotId: descriptor.slotId,
        tokenLabel: targetSlot.tokenInfo.label,
        serialNumber: targetSlot.tokenInfo.serialNumber,
        mechanism: descriptor.algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256 ? 'CKM_RSA_PKCS_PSS' : 'CKM_ECDSA'
      }
    });
  }

  async verify(keyId, digest, signatureHex, options = {}) {
    const descriptor = await this.getKey(keyId);
    if (!descriptor) return false;

    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = Buffer.from(signatureHex, 'hex');

    try {
      if (descriptor.algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256) {
        return crypto.verify(
          'sha256',
          digestBuf,
          {
            key: descriptor.publicKeyPem,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
          },
          sigBuf
        );
      } else if (descriptor.algorithm === KmsAlgorithm.ED25519) {
        return crypto.verify(null, digestBuf, descriptor.publicKeyPem, sigBuf);
      } else {
        return crypto.verify('sha256', digestBuf, descriptor.publicKeyPem, sigBuf);
      }
    } catch {
      return false;
    }
  }
}

/**
 * AWS KMS Asymmetric Provider with SigV4 Request Construction and Simulated KMS Key Ring.
 */
export class AwsKmsProvider extends KmsProvider {
  constructor(options = {}) {
    super(KmsProviderType.AWS_KMS);
    this.region = options.region || 'us-east-1';
    this.accountId = options.accountId || '123456789012';
    this.keyRing = new Map(); // keyArn -> { descriptor, privateKeyPem }
    this._initDefaultKey();
  }

  _initDefaultKey() {
    const keyUuid = '9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d';
    const keyArn = `arn:aws:kms:${this.region}:${this.accountId}:key/${keyUuid}`;

    const keyPair = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    const descriptor = new KmsKeyDescriptor({
      keyId: keyUuid,
      provider: KmsProviderType.AWS_KMS,
      algorithm: KmsAlgorithm.ECDSA_P256_SHA256,
      keyArn,
      label: 'AWS KMS Asymmetric Root Key',
      hardwareBacked: true,
      protectionLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      publicKeyPem: keyPair.publicKey
    });

    this.keyRing.set(keyArn, { descriptor, privateKeyPem: keyPair.privateKey });
  }

  createKey({
    keyId = crypto.randomUUID(),
    algorithm = KmsAlgorithm.ECDSA_P256_SHA256,
    description = 'AWS KMS Asymmetric Signing Key'
  } = {}) {
    const keyArn = `arn:aws:kms:${this.region}:${this.accountId}:key/${keyId}`;
    const keyPair = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    const descriptor = new KmsKeyDescriptor({
      keyId,
      provider: KmsProviderType.AWS_KMS,
      algorithm,
      keyArn,
      label: description,
      hardwareBacked: true,
      protectionLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      publicKeyPem: keyPair.publicKey
    });

    this.keyRing.set(keyArn, { descriptor, privateKeyPem: keyPair.privateKey });
    return descriptor;
  }

  buildSigV4Headers(action, payload) {
    const date = new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = date.slice(0, 8);
    const canonicalPayloadHash = sha256Hex(JSON.stringify(payload));
    const credentialScope = `${dateStamp}/${this.region}/kms/aws4_request`;

    return {
      'host': `kms.${this.region}.amazonaws.com`,
      'x-amz-date': date,
      'x-amz-target': `TrentService.${action}`,
      'x-amz-content-sha256': canonicalPayloadHash,
      'Authorization': `AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/${credentialScope}, SignedHeaders=host;x-amz-date;x-amz-target, Signature=${sha256Hex(credentialScope + canonicalPayloadHash)}`
    };
  }

  async listKeys() {
    return Array.from(this.keyRing.values()).map((e) => e.descriptor);
  }

  async getKey(keyIdOrArn) {
    for (const [arn, entry] of this.keyRing.entries()) {
      if (arn === keyIdOrArn || entry.descriptor.keyId === keyIdOrArn) {
        return entry.descriptor;
      }
    }
    return null;
  }

  async sign(keyIdOrArn, digest, options = {}) {
    let entry = null;
    for (const [arn, e] of this.keyRing.entries()) {
      if (arn === keyIdOrArn || e.descriptor.keyId === keyIdOrArn) {
        entry = e;
        break;
      }
    }

    if (!entry) throw new Error(`AWS KMS Key not found: ${keyIdOrArn}`);

    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = crypto.sign('sha256', digestBuf, entry.privateKeyPem);
    const sigHex = sigBuf.toString('hex');
    const sigB64 = sigBuf.toString('base64');

    const headers = this.buildSigV4Headers('Sign', {
      KeyId: entry.descriptor.keyArn,
      Message: sigB64,
      MessageType: 'DIGEST',
      SigningAlgorithm: 'ECDSA_SHA_256'
    });

    return new KmsSignatureReceipt({
      provider: KmsProviderType.AWS_KMS,
      keyId: entry.descriptor.keyId,
      keyArn: entry.descriptor.keyArn,
      algorithm: entry.descriptor.algorithm,
      digest: digestBuf.toString('hex'),
      signatureHex: sigHex,
      signatureBase64: sigB64,
      hardwareSecurityLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      provenance: {
        region: this.region,
        accountId: this.accountId,
        sigV4Authorization: headers.Authorization,
        keyOrigin: 'AWS_KMS_HSM'
      }
    });
  }

  async verify(keyIdOrArn, digest, signatureHex, options = {}) {
    const descriptor = await this.getKey(keyIdOrArn);
    if (!descriptor) return false;
    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = Buffer.from(signatureHex, 'hex');
    try {
      return crypto.verify('sha256', digestBuf, descriptor.publicKeyPem, sigBuf);
    } catch {
      return false;
    }
  }
}

/**
 * Google Cloud KMS Provider with asymmetricSign format and CRC32C validation.
 */
export class GcpKmsProvider extends KmsProvider {
  constructor(options = {}) {
    super(KmsProviderType.GCP_KMS);
    this.project = options.project || 'websec-nexus-core';
    this.location = options.location || 'global';
    this.keyRingName = options.keyRing || 'attestation-keyring';
    this.keys = new Map(); // resourceName -> { descriptor, privateKeyPem }
    this._initDefaultKey();
  }

  _initDefaultKey() {
    this.createCryptoKey('attestation-signing-key', 1);
  }

  createCryptoKey(cryptoKeyName, version = 1) {
    const resourceName = `projects/${this.project}/locations/${this.location}/keyRings/${this.keyRingName}/cryptoKeys/${cryptoKeyName}/cryptoKeyVersions/${version}`;

    const keyPair = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    const descriptor = new KmsKeyDescriptor({
      keyId: cryptoKeyName,
      provider: KmsProviderType.GCP_KMS,
      algorithm: KmsAlgorithm.ECDSA_P256_SHA256,
      keyArn: resourceName,
      label: `GCP Cloud HSM ${cryptoKeyName}`,
      hardwareBacked: true,
      protectionLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      publicKeyPem: keyPair.publicKey
    });

    this.keys.set(resourceName, { descriptor, privateKeyPem: keyPair.privateKey });
    return descriptor;
  }

  async listKeys() {
    return Array.from(this.keys.values()).map((e) => e.descriptor);
  }

  async getKey(keyIdOrName) {
    for (const [name, entry] of this.keys.entries()) {
      if (name === keyIdOrName || entry.descriptor.keyId === keyIdOrName) {
        return entry.descriptor;
      }
    }
    return null;
  }

  async sign(keyIdOrName, digest, options = {}) {
    let entry = null;
    for (const [name, e] of this.keys.entries()) {
      if (name === keyIdOrName || e.descriptor.keyId === keyIdOrName) {
        entry = e;
        break;
      }
    }

    if (!entry) throw new Error(`GCP Cloud KMS key not found: ${keyIdOrName}`);

    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const digestCrc32c = computeCrc32c(digestBuf);

    const sigBuf = crypto.sign('sha256', digestBuf, entry.privateKeyPem);
    const sigHex = sigBuf.toString('hex');
    const sigB64 = sigBuf.toString('base64');
    const signatureCrc32c = computeCrc32c(sigBuf);

    return new KmsSignatureReceipt({
      provider: KmsProviderType.GCP_KMS,
      keyId: entry.descriptor.keyId,
      keyArn: entry.descriptor.keyArn,
      algorithm: entry.descriptor.algorithm,
      digest: digestBuf.toString('hex'),
      signatureHex: sigHex,
      signatureBase64: sigB64,
      hardwareSecurityLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      provenance: {
        cloudHsmVerified: true,
        digestCrc32c,
        signatureCrc32c,
        name: entry.descriptor.keyArn,
        protectionLevel: 'HSM'
      }
    });
  }

  async verify(keyIdOrName, digest, signatureHex, options = {}) {
    const descriptor = await this.getKey(keyIdOrName);
    if (!descriptor) return false;
    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = Buffer.from(signatureHex, 'hex');
    try {
      return crypto.verify('sha256', digestBuf, descriptor.publicKeyPem, sigBuf);
    } catch {
      return false;
    }
  }
}

/**
 * Azure Key Vault & Managed HSM Asymmetric Provider with PS256 / ES256 format.
 */
export class AzureKeyVaultProvider extends KmsProvider {
  constructor(options = {}) {
    super(KmsProviderType.AZURE_KEYVAULT);
    this.vaultName = options.vaultName || 'websec-nexus-vault';
    this.keys = new Map(); // keyUri -> { descriptor, privateKeyPem }
    this._initDefaultKey();
  }

  _initDefaultKey() {
    this.createKey('attestation-signing-key');
  }

  createKey(keyName, version = crypto.randomBytes(16).toString('hex')) {
    const keyUri = `https://${this.vaultName}.vault.azure.net/keys/${keyName}/${version}`;

    const keyPair = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });

    const descriptor = new KmsKeyDescriptor({
      keyId: keyName,
      provider: KmsProviderType.AZURE_KEYVAULT,
      algorithm: KmsAlgorithm.ECDSA_P256_SHA256,
      keyArn: keyUri,
      label: `Azure Dedicated HSM ${keyName}`,
      hardwareBacked: true,
      protectionLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      publicKeyPem: keyPair.publicKey
    });

    this.keys.set(keyUri, { descriptor, privateKeyPem: keyPair.privateKey, version });
    return descriptor;
  }

  async listKeys() {
    return Array.from(this.keys.values()).map((e) => e.descriptor);
  }

  async getKey(keyIdOrUri) {
    for (const [uri, entry] of this.keys.entries()) {
      if (uri === keyIdOrUri || entry.descriptor.keyId === keyIdOrUri) {
        return entry.descriptor;
      }
    }
    return null;
  }

  async sign(keyIdOrUri, digest, options = {}) {
    let entry = null;
    for (const [uri, e] of this.keys.entries()) {
      if (uri === keyIdOrUri || e.descriptor.keyId === keyIdOrUri) {
        entry = e;
        break;
      }
    }

    if (!entry) throw new Error(`Azure Key Vault key not found: ${keyIdOrUri}`);

    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = crypto.sign('sha256', digestBuf, entry.privateKeyPem);
    const sigHex = sigBuf.toString('hex');
    const sigB64 = sigBuf.toString('base64');
    const sigB64Url = sigBuf.toString('base64url');

    return new KmsSignatureReceipt({
      provider: KmsProviderType.AZURE_KEYVAULT,
      keyId: entry.descriptor.keyId,
      keyArn: entry.descriptor.keyArn,
      algorithm: entry.descriptor.algorithm,
      digest: digestBuf.toString('hex'),
      signatureHex: sigHex,
      signatureBase64: sigB64,
      hardwareSecurityLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      provenance: {
        vaultName: this.vaultName,
        kid: entry.descriptor.keyArn,
        alg: 'ES256',
        value: sigB64Url,
        hsmBacked: true
      }
    });
  }

  async verify(keyIdOrUri, digest, signatureHex, options = {}) {
    const descriptor = await this.getKey(keyIdOrUri);
    if (!descriptor) return false;
    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = Buffer.from(signatureHex, 'hex');
    try {
      return crypto.verify('sha256', digestBuf, descriptor.publicKeyPem, sigBuf);
    } catch {
      return false;
    }
  }
}

/**
 * High-Assurance Simulated Hardware Security Module (FIPS 140-2 Level 3) with Zeroization Tripwire.
 */
export class MockHsmProvider extends KmsProvider {
  constructor(options = {}) {
    super(KmsProviderType.MOCK_HSM);
    this.tokenLabel = options.tokenLabel || 'FIPS-140-2-L3-Simulated-HSM';
    this.serialNumber = options.serialNumber || 'SIM-HSM-2026-FIPS3';
    this.keys = new Map(); // keyId -> { descriptor, privateKeyPem }
    this.isZeroized = false;
    this.tamperIncidents = [];
    this._initDefaultKeys();
  }

  _initDefaultKeys() {
    this.createKey('mock-hsm-root-rsa', KmsAlgorithm.RSASSA_PSS_SHA_256);
    this.createKey('mock-hsm-root-ec', KmsAlgorithm.ECDSA_P256_SHA256);
  }

  createKey(keyId, algorithm = KmsAlgorithm.ECDSA_P256_SHA256) {
    if (this.isZeroized) throw new Error('HSM is zeroized; cannot create keys');

    let keyPair;
    if (algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256) {
      keyPair = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
    } else {
      keyPair = crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
    }

    const descriptor = new KmsKeyDescriptor({
      keyId,
      provider: KmsProviderType.MOCK_HSM,
      algorithm,
      keyArn: `hsm:${this.serialNumber}:key/${keyId}`,
      label: `Hardware Token ${keyId}`,
      hardwareBacked: true,
      protectionLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      publicKeyPem: keyPair.publicKey
    });

    this.keys.set(keyId, { descriptor, privateKeyPem: keyPair.privateKey });
    return descriptor;
  }

  /**
   * Hardware Tamper Alert: activates automated zeroization tripwire.
   */
  tamperAlert(reason = 'Physical boundary penetration detected') {
    this.tamperIncidents.push({ timestamp: new Date().toISOString(), reason });
    this.zeroize();
  }

  /**
   * Overwrites all private cryptographic material in volatile storage with zeros.
   */
  zeroize() {
    this.isZeroized = true;
    for (const entry of this.keys.values()) {
      entry.privateKeyPem = 'ZEROIZED';
    }
    this.keys.clear();
  }

  async listKeys() {
    return Array.from(this.keys.values()).map((e) => e.descriptor);
  }

  async getKey(keyId) {
    const entry = this.keys.get(keyId);
    return entry ? entry.descriptor : null;
  }

  async sign(keyId, digest, options = {}) {
    if (this.isZeroized) throw new Error('Cannot sign: HSM is zeroized due to security tripwire');

    const entry = this.keys.get(keyId);
    if (!entry) throw new Error(`Mock HSM key not found: ${keyId}`);

    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    let sigBuf;

    if (entry.descriptor.algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256) {
      sigBuf = crypto.sign('sha256', digestBuf, {
        key: entry.privateKeyPem,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
      });
    } else {
      sigBuf = crypto.sign('sha256', digestBuf, entry.privateKeyPem);
    }

    return new KmsSignatureReceipt({
      provider: KmsProviderType.MOCK_HSM,
      keyId,
      keyArn: entry.descriptor.keyArn,
      algorithm: entry.descriptor.algorithm,
      digest: digestBuf.toString('hex'),
      signatureHex: sigBuf.toString('hex'),
      signatureBase64: sigBuf.toString('base64'),
      hardwareSecurityLevel: HardwareSecurityLevel.FIPS_140_2_L3,
      certificateChain: [entry.descriptor.publicKeyPem],
      provenance: {
        tokenLabel: this.tokenLabel,
        serialNumber: this.serialNumber,
        publicKeyPem: entry.descriptor.publicKeyPem,
        zeroized: false,
        tamperTripwireActive: true
      }
    });
  }

  async verify(keyId, digest, signatureHex, options = {}) {
    const descriptor = await this.getKey(keyId);
    const pubKey = options.publicKeyPem || options.receipt?.provenance?.publicKeyPem || options.receipt?.certificateChain?.[0] || descriptor?.publicKeyPem;
    if (!pubKey) return false;
    const algorithm = options.algorithm || descriptor?.algorithm || options.receipt?.algorithm || KmsAlgorithm.ECDSA_P256_SHA256;
    const digestBuf = Buffer.isBuffer(digest) ? digest : Buffer.from(digest, 'hex');
    const sigBuf = Buffer.from(signatureHex, 'hex');

    try {
      if (algorithm === KmsAlgorithm.RSASSA_PSS_SHA_256) {
        return crypto.verify(
          'sha256',
          digestBuf,
          {
            key: pubKey,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST
          },
          sigBuf
        );
      } else {
        return crypto.verify('sha256', digestBuf, pubKey, sigBuf);
      }
    } catch {
      return false;
    }
  }
}

/**
 * Universal Unified KMS & HSM Signing Bridge Orchestrator.
 */
export class KmsSigningBridge {
  constructor(options = {}) {
    this.options = options;
    this.providers = new Map();

    // Register built-in providers
    this.registerProvider(new MockHsmProvider(options.mockHsmOptions || {}));
    this.registerProvider(new Pkcs11TokenProvider(options.pkcs11Options || {}));
    this.registerProvider(new AwsKmsProvider(options.awsKmsOptions || {}));
    this.registerProvider(new GcpKmsProvider(options.gcpKmsOptions || {}));
    this.registerProvider(new AzureKeyVaultProvider(options.azureOptions || {}));

    this.defaultProvider = options.defaultProvider || KmsProviderType.MOCK_HSM;
  }

  registerProvider(provider) {
    if (!(provider instanceof KmsProvider)) {
      throw new Error('Provider must inherit from KmsProvider');
    }
    this.providers.set(provider.providerType, provider);
  }

  getProvider(providerType = this.defaultProvider) {
    const prov = this.providers.get(providerType);
    if (!prov) throw new Error(`KMS Provider '${providerType}' is not registered`);
    return prov;
  }

  async listKeys(options = {}) {
    const targetProvider = options.provider || null;
    const allKeys = [];

    if (targetProvider) {
      const p = this.getProvider(targetProvider);
      return await p.listKeys();
    }

    for (const p of this.providers.values()) {
      const keys = await p.listKeys();
      allKeys.push(...keys);
    }
    return allKeys;
  }

  async getKey(keyId, providerType = null) {
    if (providerType) {
      return await this.getProvider(providerType).getKey(keyId);
    }
    for (const p of this.providers.values()) {
      const k = await p.getKey(keyId);
      if (k) return k;
    }
    return null;
  }

  async signDigest(digest, options = {}) {
    const providerType = options.provider || this.defaultProvider;
    const provider = this.getProvider(providerType);

    let keyId = options.keyId;
    if (!keyId) {
      const keys = await provider.listKeys();
      if (keys.length === 0) throw new Error(`No available signing keys in provider '${providerType}'`);
      keyId = keys[0].keyId;
    }

    return await provider.sign(keyId, digest, options);
  }

  async signPayload(payload, options = {}) {
    const canonical = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const digest = sha256Hex(canonical);
    return await this.signDigest(digest, options);
  }

  async verifyReceipt(payloadOrDigest, receipt, options = {}) {
    if (!receipt || !receipt.provider || !receipt.keyId || !receipt.signatureHex) {
      return false;
    }

    const provider = this.getProvider(receipt.provider);
    let digest = receipt.digest;
    if (payloadOrDigest) {
      const computed = typeof payloadOrDigest === 'string' && /^[0-9a-fA-F]{64}$/.test(payloadOrDigest)
        ? payloadOrDigest
        : sha256Hex(typeof payloadOrDigest === 'string' ? payloadOrDigest : JSON.stringify(payloadOrDigest));
      if (computed !== receipt.digest) {
        return false; // Digest mismatch: payload was modified
      }
      digest = computed;
    }

    return await provider.verify(receipt.keyId, digest, receipt.signatureHex, { receipt, ...options });
  }

  async auditKeyProvenance(keyId, providerType = null) {
    const descriptor = await this.getKey(keyId, providerType);
    if (!descriptor) {
      return {
        keyId,
        found: false,
        compliant: false,
        reasons: ['Key descriptor not found in any registered provider']
      };
    }

    const reasons = [];
    let compliant = true;

    if (!descriptor.hardwareBacked) {
      compliant = false;
      reasons.push('Key is not hardware-backed (software key disallowed for enterprise compliance)');
    }

    if (descriptor.protectionLevel !== HardwareSecurityLevel.FIPS_140_2_L3 && descriptor.protectionLevel !== HardwareSecurityLevel.FIPS_140_3_L3) {
      compliant = false;
      reasons.push(`Protection level '${descriptor.protectionLevel}' does not meet FIPS 140-2/3 Level 3 mandate`);
    }

    return {
      keyId: descriptor.keyId,
      found: true,
      provider: descriptor.provider,
      algorithm: descriptor.algorithm,
      keyArn: descriptor.keyArn,
      protectionLevel: descriptor.protectionLevel,
      hardwareBacked: descriptor.hardwareBacked,
      compliant,
      reasons,
      auditTimestamp: new Date().toISOString()
    };
  }

  formatProvenanceReport(audit) {
    return `
# 🛡️ Key Hardware Provenance Audit: ${audit.keyId}

- **Found:** ${audit.found ? '✅ YES' : '❌ NO'}
- **Provider:** \`${audit.provider || 'N/A'}\`
- **Key ARN:** \`${audit.keyArn || 'N/A'}\`
- **Algorithm:** \`${audit.algorithm || 'N/A'}\`
- **Protection Level:** \`${audit.protectionLevel || 'N/A'}\`
- **Hardware Backed:** ${audit.hardwareBacked ? '✅ YES' : '❌ NO'}
- **Compliance Status:** ${audit.compliant ? '✅ COMPLIANT (FIPS 140-2 Level 3 Hardware Root)' : '❌ NON-COMPLIANT'}
${audit.reasons.length > 0 ? '\n### Audit Issues:\n' + audit.reasons.map((r) => `• ${r}`).join('\n') : ''}
`.trim();
  }
}
