// Role: Privacy-Preserving Multi-Party Computation (MPC) Differential Taint Audit Engine
// Flow: Segregated Microservices -> Shamir Secret Sharing of Taint Vectors -> Homomorphic Boundary Propagation -> Threshold Reconstruction & Merkle Proof -> MpcTaintReceipt
// Invariant: Zero raw source code or AST leakage; pure ESM; zero external dependencies; Node.js >= 18.0.0; mathematically verifiable secret sharing

import crypto from 'node:crypto';

/**
 * Prime field modulus for Shamir polynomial arithmetic (Fermat prime 65537).
 */
export const MPC_FIELD_PRIME = 65537;

/**
 * Taint Security Classification Levels.
 */
export const TaintLevel = {
  SAFE: 0,
  CLEANSED: 1,
  TAINTED: 2,
  CRITICAL_TAINT: 3
};

/**
 * Converts level string to numeric value.
 */
export function taintLevelToValue(level) {
  if (typeof level === 'number') return level % MPC_FIELD_PRIME;
  const s = String(level).toUpperCase();
  if (s === 'CRITICAL_TAINT' || s === 'CRITICAL') return TaintLevel.CRITICAL_TAINT;
  if (s === 'TAINTED' || s === 'HIGH' || s === 'MEDIUM') return TaintLevel.TAINTED;
  if (s === 'CLEANSED' || s === 'SANITIZED') return TaintLevel.CLEANSED;
  return TaintLevel.SAFE;
}

/**
 * Converts numeric value back to classification.
 */
export function valueToTaintLevel(val) {
  const normalized = ((val % MPC_FIELD_PRIME) + MPC_FIELD_PRIME) % MPC_FIELD_PRIME;
  if (normalized >= 3) return 'CRITICAL_TAINT';
  if (normalized === 2) return 'TAINTED';
  if (normalized === 1) return 'CLEANSED';
  return 'SAFE';
}

/**
 * Modular arithmetic helpers over GF(p).
 */
export class GaloisFieldMath {
  static mod(n, p = MPC_FIELD_PRIME) {
    return ((n % p) + p) % p;
  }

  static add(a, b, p = MPC_FIELD_PRIME) {
    return GaloisFieldMath.mod(a + b, p);
  }

  static sub(a, b, p = MPC_FIELD_PRIME) {
    return GaloisFieldMath.mod(a - b, p);
  }

  static mul(a, b, p = MPC_FIELD_PRIME) {
    return GaloisFieldMath.mod(a * b, p);
  }

  /**
   * Modular inverse using Extended Euclidean Algorithm.
   */
  static inv(a, p = MPC_FIELD_PRIME) {
    let [t, newT] = [0, 1];
    let [r, newR] = [p, GaloisFieldMath.mod(a, p)];

    while (newR !== 0) {
      const q = Math.floor(r / newR);
      [t, newT] = [newT, t - q * newT];
      [r, newR] = [newR, r - q * newR];
    }

    if (r > 1) throw new Error(`${a} is not invertible modulo ${p}`);
    if (t < 0) t += p;
    return t;
  }

  static div(a, b, p = MPC_FIELD_PRIME) {
    return GaloisFieldMath.mul(a, GaloisFieldMath.inv(b, p), p);
  }
}

/**
 * A single secret share of a taint value.
 */
export class MpcTaintShare {
  constructor({ shareId, shareValue, commitment, salt, paramTag }) {
    this.shareId = shareId;
    this.shareValue = shareValue;
    this.commitment = commitment;
    this.salt = salt;
    this.paramTag = paramTag || 'anonymous';
  }

  /**
   * Verifies the cryptographic commitment of this share.
   * @returns {boolean}
   */
  verifyCommitment() {
    const computed = crypto
      .createHash('sha256')
      .update(`${this.shareId}:${this.shareValue}:${this.salt}`)
      .digest('hex');
    return computed === this.commitment;
  }
}

/**
 * Shamir Secret Sharing Engine for taint vectors.
 */
export class ShamirTaintSharing {
  /**
   * Splits a secret taint value into N shares with threshold T.
   * @param {number} secret
   * @param {number} [threshold=2]
   * @param {number} [totalShares=3]
   * @param {string} [paramTag='param']
   * @returns {Array<MpcTaintShare>}
   */
  static split(secret, threshold = 2, totalShares = 3, paramTag = 'param') {
    if (threshold > totalShares) {
      throw new Error('Threshold cannot exceed total shares');
    }
    const p = MPC_FIELD_PRIME;
    const s = GaloisFieldMath.mod(secret, p);

    // Random polynomial coefficients: f(x) = s + a1*x + a2*x^2 + ...
    const coeffs = [s];
    for (let i = 1; i < threshold; i++) {
      const randBytes = crypto.randomBytes(2);
      coeffs.push(GaloisFieldMath.mod(randBytes.readUInt16BE(0), p));
    }

    // Evaluate f(x) for x = 1, 2, ..., totalShares
    const shares = [];
    for (let x = 1; x <= totalShares; x++) {
      let y = 0;
      let xPower = 1;
      for (let i = 0; i < coeffs.length; i++) {
        y = GaloisFieldMath.add(y, GaloisFieldMath.mul(coeffs[i], xPower, p), p);
        xPower = GaloisFieldMath.mul(xPower, x, p);
      }

      const salt = crypto.randomBytes(16).toString('hex');
      const commitment = crypto
        .createHash('sha256')
        .update(`${x}:${y}:${salt}`)
        .digest('hex');

      shares.push(
        new MpcTaintShare({
          shareId: x,
          shareValue: y,
          commitment,
          salt,
          paramTag
        })
      );
    }

    return shares;
  }

  /**
   * Reconstructs the original secret from T or more valid shares using Lagrange interpolation.
   * @param {Array<MpcTaintShare>} shares
   * @returns {number} Reconstructed secret
   */
  static reconstruct(shares) {
    if (!Array.isArray(shares) || shares.length === 0) {
      throw new Error('At least one share required for reconstruction');
    }
    const p = MPC_FIELD_PRIME;

    // Verify all commitments
    for (const sh of shares) {
      if (!sh.verifyCommitment()) {
        throw new Error(`Tampered or invalid share commitment for shareId ${sh.shareId}`);
      }
    }

    // Lagrange interpolation at x = 0: L_i(0) = \prod_{j != i} (-x_j) / (x_i - x_j)
    let secret = 0;
    const k = shares.length;

    for (let i = 0; i < k; i++) {
      const xi = shares[i].shareId;
      const yi = shares[i].shareValue;

      let num = 1;
      let den = 1;

      for (let j = 0; j < k; j++) {
        if (i === j) continue;
        const xj = shares[j].shareId;
        num = GaloisFieldMath.mul(num, GaloisFieldMath.mod(-xj, p), p);
        den = GaloisFieldMath.mul(den, GaloisFieldMath.sub(xi, xj, p), p);
      }

      const lagrange = GaloisFieldMath.div(num, den, p);
      secret = GaloisFieldMath.add(secret, GaloisFieldMath.mul(yi, lagrange, p), p);
    }

    return secret;
  }

  /**
   * Homomorphically adds two sets of shares: (f_A(x) + f_B(x)) mod p.
   * @param {Array<MpcTaintShare>} sharesA
   * @param {Array<MpcTaintShare>} sharesB
   * @returns {Array<MpcTaintShare>} Combined shares
   */
  static homomorphicAdd(sharesA, sharesB) {
    const p = MPC_FIELD_PRIME;
    const combined = [];
    const mapB = new Map(sharesB.map((s) => [s.shareId, s]));

    for (const a of sharesA) {
      const b = mapB.get(a.shareId);
      if (!b) continue;

      const sumVal = GaloisFieldMath.add(a.shareValue, b.shareValue, p);
      const salt = crypto.randomBytes(16).toString('hex');
      const commitment = crypto
        .createHash('sha256')
        .update(`${a.shareId}:${sumVal}:${salt}`)
        .digest('hex');

      combined.push(
        new MpcTaintShare({
          shareId: a.shareId,
          shareValue: sumVal,
          commitment,
          salt,
          paramTag: `${a.paramTag}+${b.paramTag}`
        })
      );
    }

    return combined;
  }

  /**
   * Homomorphically scales shares by a factor (e.g. 0 to sanitize, or 1 to preserve).
   * @param {Array<MpcTaintShare>} shares
   * @param {number} factor
   * @returns {Array<MpcTaintShare>} Scaled shares
   */
  static homomorphicScale(shares, factor) {
    const p = MPC_FIELD_PRIME;
    const scaled = [];

    for (const s of shares) {
      const newVal = GaloisFieldMath.mul(s.shareValue, GaloisFieldMath.mod(factor, p), p);
      const salt = crypto.randomBytes(16).toString('hex');
      const commitment = crypto
        .createHash('sha256')
        .update(`${s.shareId}:${newVal}:${salt}`)
        .digest('hex');

      scaled.push(
        new MpcTaintShare({
          shareId: s.shareId,
          shareValue: newVal,
          commitment,
          salt,
          paramTag: factor === 0 ? `${s.paramTag}:sanitized` : s.paramTag
        })
      );
    }

    return scaled;
  }
}

/**
 * Microservice boundary export manifest containing blinded taint shares.
 */
export class MpcBoundaryDescriptor {
  constructor({ serviceId, endpoint, timestamp, paramShares = {}, signature }) {
    this.serviceId = serviceId;
    this.endpoint = endpoint;
    this.timestamp = timestamp || new Date().toISOString();
    this.paramShares = paramShares;
    this.signature = signature;
  }
}

/**
 * Cryptographic MPC Differential Taint Receipt.
 */
export class MpcTaintReceipt {
  constructor({
    receiptId,
    participatingServices,
    endpoint,
    threshold,
    rawSecret,
    taintClassification,
    reachabilityStatus,
    merkleCommitmentRoot,
    timestamp,
    verified
  }) {
    this.receiptId = receiptId;
    this.participatingServices = participatingServices;
    this.endpoint = endpoint;
    this.threshold = threshold;
    this.rawSecret = rawSecret;
    this.taintClassification = taintClassification;
    this.reachabilityStatus = reachabilityStatus;
    this.merkleCommitmentRoot = merkleCommitmentRoot;
    this.timestamp = timestamp || new Date().toISOString();
    this.verified = verified;
  }
}

/**
 * Multi-Party Computation Differential Taint Auditor.
 */
export class MpcTaintAuditor {
  constructor(options = {}) {
    this.threshold = options.threshold || 2;
    this.totalShares = options.totalShares || 3;
    this.signingSecret = options.signingSecret || 'vulncore-mpc-zero-leak-secret';
  }

  /**
   * Creates a boundary export from a service with blinded taint shares.
   * @param {string} serviceId
   * @param {string} endpoint
   * @param {object} paramTaintMap - e.g. { username: 'TAINTED', token: 'CRITICAL_TAINT', id: 'SAFE' }
   * @returns {MpcBoundaryDescriptor}
   */
  exportBoundary(serviceId, endpoint, paramTaintMap = {}) {
    const paramShares = {};

    for (const [param, level] of Object.entries(paramTaintMap)) {
      const numericVal = taintLevelToValue(level);
      const shares = ShamirTaintSharing.split(numericVal, this.threshold, this.totalShares, param);
      paramShares[param] = shares;
    }

    const payloadStr = JSON.stringify({ serviceId, endpoint, paramShares });
    const signature = crypto
      .createHmac('sha256', this.signingSecret)
      .update(payloadStr)
      .digest('hex');

    return new MpcBoundaryDescriptor({
      serviceId,
      endpoint,
      paramShares,
      signature
    });
  }

  /**
   * Computes a binary Merkle root over share commitments.
   * @param {Array<string>} commitments
   * @returns {string} Root hash
   */
  computeMerkleRoot(commitments) {
    if (!commitments || commitments.length === 0) {
      return crypto.createHash('sha256').update('EMPTY_MPC_TREE').digest('hex');
    }

    let layer = commitments.map((c) => crypto.createHash('sha256').update(c).digest('hex'));
    while (layer.length > 1) {
      const nextLayer = [];
      for (let i = 0; i < layer.length; i += 2) {
        const left = layer[i];
        const right = i + 1 < layer.length ? layer[i + 1] : left;
        const combined = crypto.createHash('sha256').update(left + right).digest('hex');
        nextLayer.push(combined);
      }
      layer = nextLayer;
    }
    return layer[0];
  }

  /**
   * Reconstructs and audits a cross-service data flow at a sink boundary.
   * @param {Array<MpcBoundaryDescriptor>} serviceDescriptors
   * @param {string} targetParam
   * @param {object} [options={}]
   * @returns {MpcTaintReceipt}
   */
  auditFlow(serviceDescriptors, targetParam, options = {}) {
    const services = serviceDescriptors.map((s) => s.serviceId);
    const endpoint = serviceDescriptors[0]?.endpoint || '/';

    // Collect shares for targetParam from descriptors
    let combinedShares = null;
    const allCommitments = [];

    for (const desc of serviceDescriptors) {
      const shares = desc.paramShares[targetParam];
      if (shares && Array.isArray(shares)) {
        for (const s of shares) allCommitments.push(s.commitment);

        if (!combinedShares) {
          combinedShares = shares;
        } else {
          // Homomorphically combine across boundary
          combinedShares = ShamirTaintSharing.homomorphicAdd(combinedShares, shares);
        }
      }
    }

    if (!combinedShares || combinedShares.length === 0) {
      throw new Error(`Target parameter '${targetParam}' has no MPC shares in boundary descriptors`);
    }

    // If options.sanitize is true, apply homomorphic zero factor
    if (options.sanitize) {
      combinedShares = ShamirTaintSharing.homomorphicScale(combinedShares, 0);
    }

    // Reconstruct secret using threshold shares
    const subsetShares = combinedShares.slice(0, this.threshold);
    let rawSecret = 0;
    let verified = false;

    try {
      rawSecret = ShamirTaintSharing.reconstruct(subsetShares);
      verified = true;
    } catch {
      verified = false;
    }

    const taintClassification = valueToTaintLevel(rawSecret);
    let reachabilityStatus = 'SAFE_FLOW';
    if (taintClassification === 'CRITICAL_TAINT') {
      reachabilityStatus = 'CRITICAL_VULNERABILITY_REACHABLE';
    } else if (taintClassification === 'TAINTED') {
      reachabilityStatus = 'TAINTED_DATA_REACHABLE';
    } else if (taintClassification === 'CLEANSED') {
      reachabilityStatus = 'SANITIZED_CLEAN_FLOW';
    }

    const merkleCommitmentRoot = this.computeMerkleRoot(allCommitments);
    const receiptId = `MPC-RECEIPT-${merkleCommitmentRoot.slice(0, 16).toUpperCase()}`;

    return new MpcTaintReceipt({
      receiptId,
      participatingServices: services,
      endpoint,
      threshold: this.threshold,
      rawSecret,
      taintClassification,
      reachabilityStatus,
      merkleCommitmentRoot,
      verified
    });
  }
}
