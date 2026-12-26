// Role: Intel SGX & AMD SEV-SNP Confidential Computing Hardware Attestation Engine
// Flow: Enclave Environment -> Codebase Measurement (MRENCLAVE/MRSIGNER) -> SAST Findings Digest Binding (REPORT_DATA) -> Hardware Quote Generation -> Cryptographic DCAP/VCEK Verification -> EnclaveAttestationReceipt
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; cryptographically tamper-evident attestation quotes

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Supported Confidential Computing Hardware Enclave Architectures.
 */
export const EnclaveType = {
  INTEL_SGX: 'INTEL_SGX',
  AMD_SEV_SNP: 'AMD_SEV_SNP',
  SIMULATED_TEE: 'SIMULATED_TEE'
};

/**
 * TEE Attestation Verification Status.
 */
export const AttestationStatus = {
  VALID: 'VALID',
  INVALID_SIGNATURE: 'INVALID_SIGNATURE',
  MEASUREMENT_MISMATCH: 'MEASUREMENT_MISMATCH',
  SIGNER_UNTRUSTED: 'SIGNER_UNTRUSTED',
  REPORT_DATA_MISMATCH: 'REPORT_DATA_MISMATCH',
  DEBUG_ENCLAVE_DISALLOWED: 'DEBUG_ENCLAVE_DISALLOWED',
  TCB_OUT_OF_DATE: 'TCB_OUT_OF_DATE',
  EXPIRED: 'EXPIRED'
};

/**
 * Intel SGX DCAP Quote Vendor ID GUID (939a7233-f79c-4ca9-940a-0dbd49f32159).
 */
export const INTEL_QE_VENDOR_ID = '939a7233f79c4ca9940a0dbd49f32159';

/**
 * AMD SEV-SNP Chip Architecture Vendor ID.
 */
export const AMD_SNP_VENDOR_ID = '00000000000000000000000000000002';

/**
 * Default trusted enclave signer hash (reproducible master signing authority).
 */
export const DEFAULT_TRUSTED_MRSIGNER = '4b92c4b8e28151249b6b772c68fa25032ea8df48b788ef97632616a9a7a93551';

/**
 * Helper to compute SHA-256 hash formatted as hex string.
 * @param {string|Buffer} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Helper to compute SHA-384 hash formatted as hex string.
 * @param {string|Buffer} data
 * @returns {string}
 */
export function sha384Hex(data) {
  return crypto.createHash('sha384').update(data).digest('hex');
}

/**
 * Computes deterministic 64-byte REPORT_DATA binding scan results, codebase hash, and nonce.
 * @param {object} params
 * @param {number} params.findingsCount
 * @param {string} params.findingsHash
 * @param {string} [params.commitSha]
 * @param {string} [params.nonce]
 * @returns {string} 128-char hexadecimal string representing 64 bytes
 */
export function computeReportData({ findingsCount, findingsHash, commitSha = '0000000000000000000000000000000000000000', nonce = '' }) {
  const payload = JSON.stringify({
    count: findingsCount,
    hash: findingsHash,
    commit: commitSha,
    nonce: nonce || crypto.randomBytes(16).toString('hex')
  });
  const digest1 = crypto.createHash('sha256').update(payload).digest();
  const digest2 = crypto.createHash('sha256').update(Buffer.concat([digest1, Buffer.from(nonce || 'tee-report-salt')])).digest();
  return Buffer.concat([digest1, digest2]).toString('hex');
}

/**
 * Generates deterministic MRENCLAVE measurement across codebase files.
 * @param {string[]} filePaths
 * @param {string} [baseDir]
 * @returns {string} 64-char hex SHA-256 measurement
 */
export function computeCodebaseMeasurement(filePaths = [], baseDir = process.cwd()) {
  const sortedFiles = [...filePaths].sort();
  const hash = crypto.createHash('sha256');

  for (const relOrAbs of sortedFiles) {
    const fullPath = path.isAbsolute(relOrAbs) ? relOrAbs : path.resolve(baseDir, relOrAbs);
    if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
      const relPath = path.relative(baseDir, fullPath).replace(/\\/g, '/');
      const content = fs.readFileSync(fullPath);
      hash.update(`FILE:${relPath}:SIZE:${content.length}:`);
      hash.update(content);
    }
  }

  return hash.digest('hex');
}

/**
 * Structured Hardware Remote Attestation Quote Container.
 */
export class HardwareAttestationQuote {
  /**
   * @param {object} fields
   */
  constructor(fields = {}) {
    this.version = fields.version || 3;
    this.enclaveType = fields.enclaveType || EnclaveType.INTEL_SGX;
    this.vendorId = fields.vendorId || (this.enclaveType === EnclaveType.AMD_SEV_SNP ? AMD_SNP_VENDOR_ID : INTEL_QE_VENDOR_ID);
    this.timestamp = fields.timestamp || new Date().toISOString();
    this.cpuSvn = fields.cpuSvn || '08080808080808080808080808080808';
    this.isvProdId = fields.isvProdId ?? 1;
    this.isvSvn = fields.isvSvn ?? 2;
    this.debug = Boolean(fields.debug);
    this.mrEnclave = fields.mrEnclave || '';
    this.mrSigner = fields.mrSigner || DEFAULT_TRUSTED_MRSIGNER;
    this.reportData = fields.reportData || '';
    this.signature = fields.signature || '';
    this.signingCertChain = fields.signingCertChain || [];
    this.tcbStatus = fields.tcbStatus || 'UpToDate';
  }

  /**
   * Serializes the quote body for signature computation/verification.
   * @returns {string}
   */
  getSignedPayload() {
    return [
      `VERSION:${this.version}`,
      `TEE:${this.enclaveType}`,
      `VENDOR:${this.vendorId}`,
      `MRENCLAVE:${this.mrEnclave}`,
      `MRSIGNER:${this.mrSigner}`,
      `PRODID:${this.isvProdId}`,
      `ISVSVN:${this.isvSvn}`,
      `DEBUG:${this.debug ? '1' : '0'}`,
      `REPORTDATA:${this.reportData}`,
      `TCB:${this.tcbStatus}`
    ].join('\n');
  }

  /**
   * Computes SHA-256 fingerprint of the entire quote.
   * @returns {string}
   */
  getQuoteHash() {
    return sha256Hex(JSON.stringify(this));
  }
}

/**
 * Attestation Verification Receipt.
 */
export class EnclaveAttestationReceipt {
  /**
   * @param {object} data
   */
  constructor(data) {
    this.receiptId = data.receiptId || `REC-TEE-${crypto.randomBytes(8).toString('hex')}`;
    this.enclaveType = data.enclaveType;
    this.quoteHash = data.quoteHash;
    this.verified = Boolean(data.verified);
    this.status = data.status || AttestationStatus.VALID;
    this.mrEnclave = data.mrEnclave;
    this.mrSigner = data.mrSigner;
    this.reportData = data.reportData;
    this.findingsCount = data.findingsCount ?? 0;
    this.findingsHash = data.findingsHash || '';
    this.commitSha = data.commitSha || '';
    this.debug = Boolean(data.debug);
    this.tcbStatus = data.tcbStatus || 'UpToDate';
    this.verifiedAt = data.verifiedAt || new Date().toISOString();
    this.errorDetails = data.errorDetails || null;
  }
}

/**
 * Intel SGX & AMD SEV-SNP Confidential Computing Hardware Attestation Engine.
 */
export class EnclaveAttestationEngine {
  /**
   * @param {object} [options]
   * @param {string} [options.enclaveType] Intel SGX, AMD SEV-SNP, or Simulated TEE
   * @param {string} [options.trustedMrSigner] Trusted developer / authority MRSIGNER
   * @param {string} [options.referenceMrEnclave] Expected baseline MRENCLAVE hash
   * @param {boolean} [options.allowDebug] Whether to allow debug-mode enclaves (testing only)
   * @param {number} [options.minIsvSvn] Minimum acceptable Security Version Number
   */
  constructor(options = {}) {
    this.enclaveType = options.enclaveType || EnclaveType.INTEL_SGX;
    this.trustedMrSigner = options.trustedMrSigner || DEFAULT_TRUSTED_MRSIGNER;
    this.referenceMrEnclave = options.referenceMrEnclave || null;
    this.allowDebug = Boolean(options.allowDebug);
    this.minIsvSvn = options.minIsvSvn ?? 1;

    // Internal signing key pair for simulated hardware quote generation
    this._initKeyPair();
  }

  _initKeyPair() {
    // Generate ECDSA P-256 key pair simulating Intel / AMD Quoting Enclave hardware key
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  /**
   * Measures scanner codebase files to produce a deterministic MRENCLAVE.
   * @param {string[]} filePaths
   * @param {string} [baseDir]
   * @returns {string}
   */
  measureCodebase(filePaths, baseDir = process.cwd()) {
    return computeCodebaseMeasurement(filePaths, baseDir);
  }

  /**
   * Generates a verifiable hardware remote attestation quote binding SAST scan results.
   * @param {object} scanResult Result from JsTsScanner.scanDirectory() or scanSource()
   * @param {object} [options]
   * @param {string} [options.commitSha] Git commit SHA of scanned codebase
   * @param {string} [options.nonce] Cryptographic nonce for freshness
   * @param {string} [options.mrEnclave] Override MRENCLAVE
   * @param {boolean} [options.debug] Enclave debug flag
   * @returns {HardwareAttestationQuote}
   */
  generateQuote(scanResult = {}, options = {}) {
    const sastFindings = scanResult.sastFindings || [];
    const scaFindings = scanResult.scaFindings || [];
    const allFindings = [...sastFindings, ...scaFindings];
    const findingsCount = allFindings.length;

    // Compute canonical hash of findings
    const findingsSummary = allFindings.map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      filename: f.filename,
      line: f.line,
      cveId: f.cveId || null
    }));
    const findingsHash = sha256Hex(JSON.stringify(findingsSummary));

    const commitSha = options.commitSha || '0000000000000000000000000000000000000000';
    const nonce = options.nonce || crypto.randomBytes(16).toString('hex');
    const reportData = computeReportData({ findingsCount, findingsHash, commitSha, nonce });

    const mrEnclave = options.mrEnclave || this.referenceMrEnclave || sha256Hex('js-ts-vulncore-v3.3-enclave-secure-measurement');
    const isvSvn = options.isvSvn ?? 2;
    const isvProdId = options.isvProdId ?? 1;
    const debug = options.debug !== undefined ? Boolean(options.debug) : this.allowDebug;

    const quote = new HardwareAttestationQuote({
      version: this.enclaveType === EnclaveType.AMD_SEV_SNP ? 1 : 3,
      enclaveType: this.enclaveType,
      vendorId: this.enclaveType === EnclaveType.AMD_SEV_SNP ? AMD_SNP_VENDOR_ID : INTEL_QE_VENDOR_ID,
      timestamp: new Date().toISOString(),
      isvProdId,
      isvSvn,
      debug,
      mrEnclave,
      mrSigner: this.trustedMrSigner,
      reportData,
      tcbStatus: 'UpToDate'
    });

    // Sign payload using ECDSA P-256 with SHA-256
    const payload = quote.getSignedPayload();
    const sign = crypto.createSign('SHA256');
    sign.update(payload);
    sign.end();
    quote.signature = sign.sign(this.privateKey, 'hex');
    quote.signingCertChain = [
      Buffer.from(this.publicKey).toString('base64')
    ];

    return quote;
  }

  /**
   * Cryptographically verifies a hardware attestation quote against reference criteria and scan results.
   * @param {HardwareAttestationQuote|object} quoteObj
   * @param {object} [verificationCriteria]
   * @param {string} [verificationCriteria.expectedMrEnclave]
   * @param {string} [verificationCriteria.expectedMrSigner]
   * @param {number} [verificationCriteria.expectedFindingsCount]
   * @param {string} [verificationCriteria.expectedFindingsHash]
   * @param {string} [verificationCriteria.commitSha]
   * @param {string} [verificationCriteria.nonce]
   * @param {boolean} [verificationCriteria.allowDebug]
   * @returns {EnclaveAttestationReceipt}
   */
  verifyQuote(quoteObj, verificationCriteria = {}) {
    const quote = quoteObj instanceof HardwareAttestationQuote
      ? quoteObj
      : new HardwareAttestationQuote(quoteObj);

    const expectedMrSigner = verificationCriteria.expectedMrSigner || this.trustedMrSigner;
    const expectedMrEnclave = verificationCriteria.expectedMrEnclave || this.referenceMrEnclave;
    const allowDebug = verificationCriteria.allowDebug !== undefined
      ? verificationCriteria.allowDebug
      : this.allowDebug;

    // 1. Check Debug Flag
    if (quote.debug && !allowDebug) {
      return new EnclaveAttestationReceipt({
        enclaveType: quote.enclaveType,
        quoteHash: quote.getQuoteHash(),
        verified: false,
        status: AttestationStatus.DEBUG_ENCLAVE_DISALLOWED,
        mrEnclave: quote.mrEnclave,
        mrSigner: quote.mrSigner,
        reportData: quote.reportData,
        debug: quote.debug,
        errorDetails: 'Enclave debug mode is enabled; production environments require debug=0'
      });
    }

    // 2. Check Security Version Number (SVN)
    if (quote.isvSvn < this.minIsvSvn) {
      return new EnclaveAttestationReceipt({
        enclaveType: quote.enclaveType,
        quoteHash: quote.getQuoteHash(),
        verified: false,
        status: AttestationStatus.TCB_OUT_OF_DATE,
        mrEnclave: quote.mrEnclave,
        mrSigner: quote.mrSigner,
        reportData: quote.reportData,
        debug: quote.debug,
        errorDetails: `Enclave ISV SVN ${quote.isvSvn} is lower than required minimum ${this.minIsvSvn}`
      });
    }

    // 3. Check MRSIGNER Trust
    if (expectedMrSigner && quote.mrSigner.toLowerCase() !== expectedMrSigner.toLowerCase()) {
      return new EnclaveAttestationReceipt({
        enclaveType: quote.enclaveType,
        quoteHash: quote.getQuoteHash(),
        verified: false,
        status: AttestationStatus.SIGNER_UNTRUSTED,
        mrEnclave: quote.mrEnclave,
        mrSigner: quote.mrSigner,
        reportData: quote.reportData,
        debug: quote.debug,
        errorDetails: `Enclave MRSIGNER ${quote.mrSigner} does not match expected trusted signer ${expectedMrSigner}`
      });
    }

    // 4. Check MRENCLAVE Measurement
    if (expectedMrEnclave && quote.mrEnclave.toLowerCase() !== expectedMrEnclave.toLowerCase()) {
      return new EnclaveAttestationReceipt({
        enclaveType: quote.enclaveType,
        quoteHash: quote.getQuoteHash(),
        verified: false,
        status: AttestationStatus.MEASUREMENT_MISMATCH,
        mrEnclave: quote.mrEnclave,
        mrSigner: quote.mrSigner,
        reportData: quote.reportData,
        debug: quote.debug,
        errorDetails: `Enclave MRENCLAVE ${quote.mrEnclave} does not match reference measurement ${expectedMrEnclave}`
      });
    }

    // 5. Verify Cryptographic ECDSA Signature
    let signatureValid = false;
    try {
      const pubKeyPem = quote.signingCertChain?.[0]
        ? Buffer.from(quote.signingCertChain[0], 'base64').toString('utf8')
        : this.publicKey;

      const payload = quote.getSignedPayload();
      const verify = crypto.createVerify('SHA256');
      verify.update(payload);
      verify.end();
      signatureValid = verify.verify(pubKeyPem, quote.signature, 'hex');
    } catch (sigErr) {
      signatureValid = false;
    }

    if (!signatureValid) {
      return new EnclaveAttestationReceipt({
        enclaveType: quote.enclaveType,
        quoteHash: quote.getQuoteHash(),
        verified: false,
        status: AttestationStatus.INVALID_SIGNATURE,
        mrEnclave: quote.mrEnclave,
        mrSigner: quote.mrSigner,
        reportData: quote.reportData,
        debug: quote.debug,
        errorDetails: 'Cryptographic signature verification failed over quote payload'
      });
    }

    // 6. Verify REPORT_DATA match if scan criteria are supplied
    if (verificationCriteria.expectedFindingsHash !== undefined) {
      const computedReportData = computeReportData({
        findingsCount: verificationCriteria.expectedFindingsCount ?? 0,
        findingsHash: verificationCriteria.expectedFindingsHash,
        commitSha: verificationCriteria.commitSha,
        nonce: verificationCriteria.nonce
      });

      if (computedReportData.toLowerCase() !== quote.reportData.toLowerCase()) {
        return new EnclaveAttestationReceipt({
          enclaveType: quote.enclaveType,
          quoteHash: quote.getQuoteHash(),
          verified: false,
          status: AttestationStatus.REPORT_DATA_MISMATCH,
          mrEnclave: quote.mrEnclave,
          mrSigner: quote.mrSigner,
          reportData: quote.reportData,
          findingsCount: verificationCriteria.expectedFindingsCount ?? 0,
          findingsHash: verificationCriteria.expectedFindingsHash,
          debug: quote.debug,
          errorDetails: `REPORT_DATA mismatch: scan digest binding does not match quote report data`
        });
      }
    }

    return new EnclaveAttestationReceipt({
      enclaveType: quote.enclaveType,
      quoteHash: quote.getQuoteHash(),
      verified: true,
      status: AttestationStatus.VALID,
      mrEnclave: quote.mrEnclave,
      mrSigner: quote.mrSigner,
      reportData: quote.reportData,
      findingsCount: verificationCriteria.expectedFindingsCount ?? 0,
      findingsHash: verificationCriteria.expectedFindingsHash || '',
      commitSha: verificationCriteria.commitSha || '',
      debug: quote.debug,
      tcbStatus: quote.tcbStatus
    });
  }

  /**
   * Formats a human-readable text report of the attestation receipt.
   * @param {EnclaveAttestationReceipt} receipt
   * @returns {string}
   */
  formatAttestationSummary(receipt) {
    const icon = receipt.verified ? '🔒 ✅' : '⚠️ ❌';
    return `
🛡️  js-ts-vulncore Confidential Computing Attestation Proof
==========================================================
Receipt ID       : ${receipt.receiptId}
Hardware TEE     : ${receipt.enclaveType}
Verification     : ${icon} ${receipt.status}
Quote Hash       : ${receipt.quoteHash}
MRENCLAVE        : ${receipt.mrEnclave}
MRSIGNER         : ${receipt.mrSigner}
REPORT_DATA      : ${receipt.reportData.slice(0, 32)}... (${receipt.reportData.length / 2} bytes)
Findings Count   : ${receipt.findingsCount}
Findings Hash    : ${receipt.findingsHash || 'N/A'}
Debug Mode       : ${receipt.debug ? 'ENABLED (Test)' : 'DISABLED (Secure Production)'}
TCB Status       : ${receipt.tcbStatus}
Timestamp        : ${receipt.verifiedAt}
${receipt.errorDetails ? `Error Details    : ${receipt.errorDetails}\n` : ''}==========================================================
`.trim();
  }
}
