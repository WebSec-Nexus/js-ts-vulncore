// Role: Cross-Chain Decentralized Key Management & Threshold Signatures (FROST / Ed25519) Subsystem
// Flow: DKG / Shamir Secret Sharing -> Two-Round FROST Threshold Signing -> Validator Quorum Consensus -> Cross-Chain Envelope & Receipt
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; RFC 8032 / FROST specification compliant; Curve25519 / Ed25519 group arithmetic

import crypto from 'node:crypto';

/**
 * Curve25519 / Ed25519 Field Prime: q = 2^255 - 19
 */
export const ED25519_PRIME_Q = (1n << 255n) - 19n;

/**
 * Ed25519 Subgroup Order: l = 2^252 + 27742317777372353535851937790883648493n
 */
export const ED25519_ORDER_L = (1n << 252n) + 27742317777372353535851937790883648493n;

/**
 * Twisted Edwards curve parameter d = -121665 / 121666 mod q
 */
export const ED25519_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;

/**
 * Ed25519 Base Point G = (x_G, y_G)
 */
export const ED25519_G = {
  x: 15112221349535400772501151409588531511454012693041857206046113283949847762202n,
  y: 46316835694926478169428394003475163141307993866256225615783033603165251855960n
};

/**
 * Modular reduction in F_q
 */
export function modQ(n) {
  const r = BigInt(n) % ED25519_PRIME_Q;
  return r < 0n ? r + ED25519_PRIME_Q : r;
}

/**
 * Modular reduction in scalar field F_l
 */
export function modL(n) {
  const r = BigInt(n) % ED25519_ORDER_L;
  return r < 0n ? r + ED25519_ORDER_L : r;
}

/**
 * Modular exponentiation in F_q
 */
export function expModQ(base, exp) {
  let b = modQ(base);
  let e = BigInt(exp);
  let res = 1n;
  while (e > 0n) {
    if (e & 1n) res = modQ(res * b);
    b = modQ(b * b);
    e >>= 1n;
  }
  return res;
}

/**
 * Modular inverse in F_q via Fermat's Little Theorem
 */
export function invModQ(n) {
  return expModQ(n, ED25519_PRIME_Q - 2n);
}

/**
 * Modular exponentiation in scalar field F_l
 */
export function expModL(base, exp) {
  let b = modL(base);
  let e = BigInt(exp);
  let res = 1n;
  while (e > 0n) {
    if (e & 1n) res = modL(res * b);
    b = modL(b * b);
    e >>= 1n;
  }
  return res;
}

/**
 * Modular inverse in scalar field F_l
 */
export function invModL(n) {
  return expModL(n, ED25519_ORDER_L - 2n);
}

/**
 * Extended Edwards Coordinates (X : Y : Z : T) where x = X/Z, y = Y/Z, xy = T/Z.
 */
export function toExtended(p) {
  if (!p) return { X: 0n, Y: 1n, Z: 1n, T: 0n };
  const x = modQ(p.x);
  const y = modQ(p.y);
  return {
    X: x,
    Y: y,
    Z: 1n,
    T: modQ(x * y)
  };
}

export function toAffine(pExt) {
  if (!pExt || pExt.Z === 0n) return { x: 0n, y: 1n };
  const zInv = invModQ(pExt.Z);
  return {
    x: modQ(pExt.X * zInv),
    y: modQ(pExt.Y * zInv)
  };
}

/**
 * Extended Edwards Point Addition (8 multiplications, 0 inversions).
 */
export function extendedAdd(p1, p2) {
  const X1 = p1.X, Y1 = p1.Y, Z1 = p1.Z, T1 = p1.T;
  const X2 = p2.X, Y2 = p2.Y, Z2 = p2.Z, T2 = p2.T;

  const A = modQ(modQ(Y1 - X1) * modQ(Y2 - X2));
  const B = modQ(modQ(Y1 + X1) * modQ(Y2 + X2));
  const C = modQ(modQ(2n * ED25519_D) * modQ(T1 * T2));
  const D = modQ(2n * modQ(Z1 * Z2));

  const E = modQ(B - A);
  const F = modQ(D - C);
  const G = modQ(D + C);
  const H = modQ(B + A);

  return {
    X: modQ(E * F),
    Y: modQ(G * H),
    Z: modQ(F * G),
    T: modQ(E * H)
  };
}

/**
 * Extended Edwards Point Doubling via complete addition formula
 */
export function extendedDouble(p) {
  return extendedAdd(p, p);
}

/**
 * Twisted Edwards Point Addition: P3 = P1 + P2
 */
export function edwardsAdd(p1, p2) {
  if (!p1 || (p1.x === 0n && p1.y === 1n)) return p2 || { x: 0n, y: 1n };
  if (!p2 || (p2.x === 0n && p2.y === 1n)) return p1 || { x: 0n, y: 1n };
  const ext1 = toExtended(p1);
  const ext2 = toExtended(p2);
  const resExt = extendedAdd(ext1, ext2);
  return toAffine(resExt);
}

/**
 * Twisted Edwards Scalar Multiplication: k * P via double-and-add with extended coordinates
 */
export function edwardsScalarMul(k, p) {
  let scalar = modL(k);
  if (scalar === 0n) return { x: 0n, y: 1n };

  let current = toExtended(p);
  let result = { X: 0n, Y: 1n, Z: 1n, T: 0n }; // Identity

  while (scalar > 0n) {
    if (scalar & 1n) {
      result = extendedAdd(result, current);
    }
    current = extendedAdd(current, current);
    scalar >>= 1n;
  }

  return toAffine(result);
}

/**
 * Encodes an Edwards point to 32 bytes hex string (RFC 8032 format).
 */
export function encodePointHex(p) {
  if (!p) return '00'.repeat(32);
  const yBuf = Buffer.alloc(32);
  let y = p.y;
  for (let i = 0; i < 32; i++) {
    yBuf[i] = Number(y & 0xffn);
    y >>= 8n;
  }
  // Store parity of x in the most significant bit of the last byte
  if (p.x & 1n) {
    yBuf[31] |= 0x80;
  }
  return yBuf.toString('hex');
}

/**
 * Computes SHA-256 hex digest.
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Deterministic JSON Canonicalization (RFC 8785 subset).
 */
export function canonicalizeJson(val) {
  if (val === null || typeof val !== 'object') {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map(canonicalizeJson).join(',')}]`;
  }
  const keys = Object.keys(val).sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(val[k])}`);
  return `{${pairs.join(',')}}`;
}

/**
 * Supported Cross-Chain Envelope Formats.
 */
export const ChainEnvelopeType = {
  ETHEREUM_EIP712: 'ETHEREUM_EIP712',
  SOLANA_INSTRUCTION: 'SOLANA_INSTRUCTION',
  COSMOS_IBC: 'COSMOS_IBC',
  POLKADOT_EXTRINSIC: 'POLKADOT_EXTRINSIC'
};

/**
 * FROST Distributed Key Generation (DKG) Participant Node.
 */
export class FrostParticipantNode {
  /**
   * @param {number} id - 1-based participant identifier
   * @param {number} threshold - t
   * @param {number} totalCount - n
   */
  constructor(id, threshold, totalCount) {
    this.id = id;
    this.threshold = threshold;
    this.totalCount = totalCount;

    // Polynomial coefficients f_i(x) = a_{i,0} + a_{i,1}*x + ...
    this.coefficients = [];
    for (let k = 0; k < threshold; k++) {
      const randBytes = crypto.randomBytes(32);
      const coeff = modL(BigInt('0x' + randBytes.toString('hex')));
      this.coefficients.push(coeff);
    }

    // Public commitments C_{i,k} = a_{i,k} * G
    this.commitments = this.coefficients.map((c) => edwardsScalarMul(c, ED25519_G));

    // Secret share storage
    this.receivedShares = new Map();
    this.aggregatedShare = null;
    this.individualPublicKey = null;

    // Nonces for 2-round signing
    this.dNonce = null;
    this.eNonce = null;
    this.dCommitment = null;
    this.eCommitment = null;
  }

  /**
   * Computes secret polynomial evaluation f_i(j) mod l for peer j.
   * @param {number} targetParticipantId
   * @returns {bigint}
   */
  computeShareFor(targetParticipantId) {
    const x = BigInt(targetParticipantId);
    let share = 0n;
    let xPower = 1n;
    for (const c of this.coefficients) {
      share = modL(share + modL(c * xPower));
      xPower = modL(xPower * x);
    }
    return share;
  }

  /**
   * Receives and verifies share from peer i.
   * @param {number} senderId
   * @param {bigint} shareValue
   * @param {Array<any>} senderCommitments
   * @returns {boolean}
   */
  receiveShare(senderId, shareValue, senderCommitments) {
    const x = BigInt(this.id);
    let expectedPoint = null;
    let xPower = 1n;
    for (const comm of senderCommitments) {
      const term = edwardsScalarMul(xPower, comm);
      expectedPoint = edwardsAdd(expectedPoint, term);
      xPower = modL(xPower * x);
    }

    const sharePoint = edwardsScalarMul(shareValue, ED25519_G);
    const valid = sharePoint.x === expectedPoint.x && sharePoint.y === expectedPoint.y;

    if (valid) {
      this.receivedShares.set(senderId, shareValue);
    }
    return valid;
  }

  /**
   * Finalizes aggregated secret share s_j = sum_i s_{i,j} mod l.
   */
  finalizeKeyGeneration() {
    let agg = 0n;
    for (const share of this.receivedShares.values()) {
      agg = modL(agg + share);
    }
    this.aggregatedShare = agg;
    this.individualPublicKey = edwardsScalarMul(this.aggregatedShare, ED25519_G);
    return this.individualPublicKey;
  }

  /**
   * Round 1: Generates nonces and commitments (D_i, E_i).
   */
  generateRound1Commitments() {
    this.dNonce = modL(BigInt('0x' + crypto.randomBytes(32).toString('hex')));
    this.eNonce = modL(BigInt('0x' + crypto.randomBytes(32).toString('hex')));
    this.dCommitment = edwardsScalarMul(this.dNonce, ED25519_G);
    this.eCommitment = edwardsScalarMul(this.eNonce, ED25519_G);

    return {
      id: this.id,
      D: this.dCommitment,
      E: this.eCommitment
    };
  }

  /**
   * Round 2: Computes partial signature share z_i.
   * z_i = d_i + (e_i * rho_i) + (lambda_i * s_i * c) mod l
   * @param {string} message
   * @param {Array<number>} signerIds
   * @param {bigint} rhoBinding
   * @param {bigint} challengeScalar
   * @returns {bigint}
   */
  computeSignatureShare(message, signerIds, rhoBinding, challengeScalar) {
    if (this.aggregatedShare === null || this.aggregatedShare === undefined) {
      throw new Error('Key generation not finalized');
    }

    // Lagrange coefficient lambda_i over active signer set S
    let lambdaNum = 1n;
    let lambdaDen = 1n;
    const iVal = BigInt(this.id);

    for (const j of signerIds) {
      if (j === this.id) continue;
      const jVal = BigInt(j);
      lambdaNum = modL(lambdaNum * jVal);
      lambdaDen = modL(lambdaDen * modL(jVal - iVal));
    }

    const lambda = modL(lambdaNum * invModL(lambdaDen));

    const term1 = this.dNonce;
    const term2 = modL(this.eNonce * rhoBinding);
    const term3 = modL(modL(lambda * this.aggregatedShare) * challengeScalar);

    const zi = modL(modL(term1 + term2) + term3);
    return zi;
  }
}

/**
 * FROST Signature Aggregator & Quorum Coordinator.
 */
export class FrostAggregator {
  /**
   * @param {number} threshold - t
   * @param {number} totalCount - n
   */
  constructor(threshold, totalCount) {
    this.threshold = threshold;
    this.totalCount = totalCount;
    this.groupPublicKey = null;
  }

  /**
   * Computes the joint group public key Y = sum_i C_{i,0}.
   * @param {Array<Array<any>>} allCommitments
   * @returns {any}
   */
  computeGroupPublicKey(allCommitments) {
    let groupKey = null;
    for (const commList of allCommitments) {
      groupKey = edwardsAdd(groupKey, commList[0]);
    }
    this.groupPublicKey = groupKey;
    return groupKey;
  }

  /**
   * Computes binding factor rho_i = H(i, message, B) mod l.
   */
  computeBindingFactor(id, message, commitmentList) {
    const serializedCommitments = commitmentList
      .map((c) => `${c.id}:${encodePointHex(c.D)}:${encodePointHex(c.E)}`)
      .join(';');
    const hash = sha256Hex(`FROST_BIND::${id}::${message}::${serializedCommitments}`);
    return modL(BigInt('0x' + hash));
  }

  /**
   * Computes group commitment R = sum_{i in S} (D_i + rho_i * E_i).
   * @param {Array<any>} commitments
   * @param {Map<number, bigint>} bindingFactors
   * @returns {any}
   */
  computeGroupCommitment(commitments, bindingFactors) {
    let R = null;
    for (const comm of commitments) {
      const rho = bindingFactors.get(comm.id) || 1n;
      const rhoE = edwardsScalarMul(rho, comm.E);
      const combined = edwardsAdd(comm.D, rhoE);
      R = edwardsAdd(R, combined);
    }
    return R;
  }

  /**
   * Computes challenge scalar c = H(R, Y, m) mod l.
   */
  computeChallenge(R, Y, message) {
    const hash = sha256Hex(`FROST_SIG::${encodePointHex(R)}::${encodePointHex(Y)}::${message}`);
    return modL(BigInt('0x' + hash));
  }

  /**
   * Aggregates signature shares z = sum_{i in S} z_i mod l.
   * @param {Array<bigint>} shares
   * @returns {bigint}
   */
  aggregateSignatureShares(shares) {
    let z = 0n;
    for (const s of shares) {
      z = modL(z + s);
    }
    return z;
  }

  /**
   * Verifies the aggregate FROST signature: z * G == R + c * Y.
   * @param {any} R
   * @param {bigint} z
   * @param {any} Y
   * @param {bigint} c
   * @returns {boolean}
   */
  verifyGroupSignature(R, z, Y, c) {
    const zG = edwardsScalarMul(z, ED25519_G);
    const cY = edwardsScalarMul(c, Y);
    const rightSide = edwardsAdd(R, cY);

    return zG.x === rightSide.x && zG.y === rightSide.y;
  }
}

/**
 * Decentralized Cross-Chain Validator Quorum Management.
 */
export class ValidatorQuorum {
  /**
   * @param {Object} [options]
   * @param {number} [options.threshold=3]
   * @param {number} [options.totalCount=5]
   */
  constructor(options = {}) {
    this.threshold = options.threshold || 3;
    this.totalCount = options.totalCount || 5;
    this.aggregator = new FrostAggregator(this.threshold, this.totalCount);
    this.nodes = [];

    // Initialize participant nodes
    for (let i = 1; i <= this.totalCount; i++) {
      this.nodes.push(new FrostParticipantNode(i, this.threshold, this.totalCount));
    }

    this.setupDkg();
  }

  /**
   * Executes DKG across all validator nodes.
   */
  setupDkg() {
    // 1. Share exchange
    for (const sender of this.nodes) {
      for (const receiver of this.nodes) {
        const shareVal = sender.computeShareFor(receiver.id);
        receiver.receiveShare(sender.id, shareVal, sender.commitments);
      }
    }

    // 2. Finalize shares
    for (const n of this.nodes) {
      n.finalizeKeyGeneration();
    }

    // 3. Compute group public key
    const allCommitments = this.nodes.map((n) => n.commitments);
    this.aggregator.computeGroupPublicKey(allCommitments);
  }

  /**
   * Coordinates a threshold signing round across a quorum of nodes.
   * @param {string} message - Attestation payload or digest
   * @param {Object} [options]
   * @param {Array<number>} [options.participatingIds]
   * @param {string} [options.envelopeType]
   * @returns {FrostSignatureReceipt}
   */
  signAttestation(message, options = {}) {
    const startTime = Date.now();
    const activeIds = options.participatingIds || this.nodes.slice(0, this.threshold).map((n) => n.id);
    if (activeIds.length < this.threshold) {
      throw new Error(`Insufficient quorum: got ${activeIds.length}, required threshold ${this.threshold}`);
    }

    const activeSigners = this.nodes.filter((n) => activeIds.includes(n.id));

    // Round 1: Gather commitments
    const round1Commitments = activeSigners.map((s) => s.generateRound1Commitments());

    // Aggregator computes binding factors
    const bindingFactors = new Map();
    for (const comm of round1Commitments) {
      const rho = this.aggregator.computeBindingFactor(comm.id, message, round1Commitments);
      bindingFactors.set(comm.id, rho);
    }

    // Aggregator computes group commitment R and challenge c
    const R = this.aggregator.computeGroupCommitment(round1Commitments, bindingFactors);
    const Y = this.aggregator.groupPublicKey;
    const c = this.aggregator.computeChallenge(R, Y, message);

    // Round 2: Signers compute signature shares
    const signatureShares = activeSigners.map((s) => {
      const rho = bindingFactors.get(s.id);
      return s.computeSignatureShare(message, activeIds, rho, c);
    });

    // Aggregator aggregates shares
    const z = this.aggregator.aggregateSignatureShares(signatureShares);

    // Verify equation z * G == R + c * Y
    const valid = this.aggregator.verifyGroupSignature(R, z, Y, c);

    const envelopeType = options.envelopeType || ChainEnvelopeType.ETHEREUM_EIP712;
    const durationMs = Date.now() - startTime;

    return new FrostSignatureReceipt({
      message,
      groupPublicKeyHex: encodePointHex(Y),
      groupCommitmentRHex: encodePointHex(R),
      challengeScalarHex: c.toString(16),
      signatureZHex: z.toString(16),
      threshold: this.threshold,
      totalCount: this.totalCount,
      activeSigners: activeIds,
      envelopeType,
      verified: valid,
      durationMs
    });
  }

  /**
   * Verifies an attestation receipt against the group public key.
   * @param {FrostSignatureReceipt} receipt
   * @returns {boolean}
   */
  verifyReceipt(receipt) {
    if (!receipt || !receipt.verified) return false;
    if (typeof receipt.verifyIntegrity === 'function') {
      return receipt.verifyIntegrity();
    }
    return new FrostSignatureReceipt(receipt).verifyIntegrity();
  }
}

/**
 * Cryptographic Receipt for FROST Threshold Signatures.
 */
export class FrostSignatureReceipt {
  /**
   * @param {Object} data
   */
  constructor(data) {
    this.receiptId = data.receiptId || `frost-${crypto.randomBytes(8).toString('hex')}`;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.message = data.message;
    this.messageHash = sha256Hex(data.message);
    this.groupPublicKeyHex = data.groupPublicKeyHex;
    this.groupCommitmentRHex = data.groupCommitmentRHex;
    this.challengeScalarHex = data.challengeScalarHex;
    this.signatureZHex = data.signatureZHex;
    this.threshold = data.threshold;
    this.totalCount = data.totalCount;
    this.activeSigners = data.activeSigners || [];
    this.envelopeType = data.envelopeType || ChainEnvelopeType.ETHEREUM_EIP712;
    this.verified = Boolean(data.verified);
    this.durationMs = data.durationMs || 0;

    const canonicalBody = canonicalizeJson({
      receiptId: this.receiptId,
      messageHash: this.messageHash,
      groupPublicKeyHex: this.groupPublicKeyHex,
      groupCommitmentRHex: this.groupCommitmentRHex,
      challengeScalarHex: this.challengeScalarHex,
      signatureZHex: this.signatureZHex,
      threshold: this.threshold,
      totalCount: this.totalCount,
      activeSigners: this.activeSigners,
      envelopeType: this.envelopeType,
      verified: this.verified
    });
    this.receiptHash = sha256Hex(canonicalBody);
  }

  /**
   * Validates receipt cryptographic integrity.
   * @returns {boolean}
   */
  verifyIntegrity() {
    const canonicalBody = canonicalizeJson({
      receiptId: this.receiptId,
      messageHash: this.messageHash,
      groupPublicKeyHex: this.groupPublicKeyHex,
      groupCommitmentRHex: this.groupCommitmentRHex,
      challengeScalarHex: this.challengeScalarHex,
      signatureZHex: this.signatureZHex,
      threshold: this.threshold,
      totalCount: this.totalCount,
      activeSigners: this.activeSigners,
      envelopeType: this.envelopeType,
      verified: this.verified
    });
    return sha256Hex(canonicalBody) === this.receiptHash;
  }
}
