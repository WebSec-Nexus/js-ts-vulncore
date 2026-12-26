// Role: Asynchronous Byzantine Fault-Tolerant Dynamic Codebase Consensus Subsystem
// Flow: Codebase AST Mutation -> Merkle State Transition Calculation -> Multi-Validator Propose/Prepare/Precommit -> Byzantine Fault & Equivocation Detection -> Slashing -> Block Commit & Sealed Receipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0
// Invariant: Quorum Q = 2f + 1 where N >= 3f + 1; zero tolerance for double-signing (equivocation); sealed tamper-proof Merkle receipts

import crypto from 'node:crypto';

/** Lifecycle phases of a Byzantine codebase consensus round. */
export const ConsensusPhase = Object.freeze({
  PROPOSE: 'PROPOSE',
  PREPARE: 'PREPARE',
  PRECOMMIT: 'PRECOMMIT',
  COMMIT: 'COMMIT',
  VIEW_CHANGE: 'VIEW_CHANGE'
});

/** Operational role and behavioral integrity of a consensus validator node. */
export const ValidatorRole = Object.freeze({
  HONEST: 'HONEST',
  LEADER: 'LEADER',
  BYZANTINE_FAULTY: 'BYZANTINE_FAULTY',     // Offline, network drop, non-responsive timeout
  BYZANTINE_MALICIOUS: 'BYZANTINE_MALICIOUS' // Equivocating (double-signing), invalid state proposer
});

/**
 * Computes deterministic SHA-256 hex digest.
 * @param {string|Buffer|object} data
 * @returns {string} 64-character lowercase hex string
 */
export function computeSha256(data) {
  const payload = typeof data === 'string'
    ? data
    : Buffer.isBuffer(data)
      ? data
      : JSON.stringify(data);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Computes RFC 6962 compliant Merkle leaf hash with domain separation prefix.
 * @param {object} item - Codebase AST mutation or patch item
 * @returns {string} 64-character hex hash
 */
export function computeLeafHash(item) {
  if (!item || typeof item !== 'object') {
    throw new TypeError('Leaf item must be a non-null object');
  }
  const canonical = JSON.stringify({
    astType: String(item.astType || 'UnknownNode'),
    filePath: String(item.filePath || ''),
    newAstHash: String(item.newAstHash || computeSha256(item.patchDiff || '')),
    nodeIndex: Number.isInteger(item.nodeIndex) ? item.nodeIndex : 0,
    oldAstHash: String(item.oldAstHash || '0'.repeat(64)),
    patchDiff: String(item.patchDiff || '')
  });
  return computeSha256(`LEAF:${canonical}`);
}

/**
 * Computes RFC 6962 compliant Merkle internal node hash with domain separation prefix.
 * @param {string} leftHash - Left child SHA-256 hex hash
 * @param {string} rightHash - Right child SHA-256 hex hash
 * @returns {string} 64-character hex hash
 */
export function computeParentHash(leftHash, rightHash) {
  if (typeof leftHash !== 'string' || typeof rightHash !== 'string') {
    throw new TypeError('Both leftHash and rightHash must be strings');
  }
  return computeSha256(`NODE:${leftHash}:${rightHash}`);
}

/**
 * Node within the binary Merkle State Tree representing an AST mutation leaf or internal branch.
 */
export class MerkleStateNode {
  constructor({ hash, left = null, right = null, leafData = null, isLeaf = false, index = 0 }) {
    if (!hash || typeof hash !== 'string' || hash.length !== 64) {
      throw new Error(`Invalid MerkleStateNode hash: expected 64-char hex string, got ${hash}`);
    }
    this.hash = hash;
    this.left = left;
    this.right = right;
    this.leafData = leafData ? Object.freeze({ ...leafData }) : null;
    this.isLeaf = Boolean(isLeaf);
    this.index = index;
  }
}

/**
 * Tracks a cryptographically verified state transition over codebase AST mutations.
 */
export class MerkleStateTransition {
  constructor({
    transitionId,
    previousStateRoot,
    newStateRoot,
    mutationBatch,
    merkleTree,
    transitionProof = {},
    timestamp = Date.now(),
    isInvalidProposal = false
  }) {
    if (!transitionId || typeof transitionId !== 'string') {
      throw new Error('MerkleStateTransition requires non-empty transitionId');
    }
    if (!previousStateRoot || typeof previousStateRoot !== 'string') {
      throw new Error('MerkleStateTransition requires previousStateRoot');
    }
    if (!newStateRoot || typeof newStateRoot !== 'string') {
      throw new Error('MerkleStateTransition requires newStateRoot');
    }
    if (!Array.isArray(mutationBatch) || mutationBatch.length === 0) {
      throw new Error('MerkleStateTransition requires non-empty mutationBatch array');
    }
    if (!merkleTree || !(merkleTree instanceof MerkleStateNode)) {
      throw new Error('MerkleStateTransition requires a valid MerkleStateNode root');
    }

    this.transitionId = transitionId;
    this.previousStateRoot = previousStateRoot;
    this.newStateRoot = newStateRoot;
    this.mutationBatch = mutationBatch.map(item => Object.freeze({ ...item }));
    this.merkleTree = merkleTree;
    this.transitionProof = Object.freeze({ ...transitionProof });
    this.timestamp = timestamp;
    this.isInvalidProposal = Boolean(isInvalidProposal);
  }

  /**
   * Factory method to construct a MerkleStateTransition from a mutation batch.
   */
  static create({ transitionId = null, previousStateRoot, mutationBatch, tamperWithRoot = false }) {
    if (!Array.isArray(mutationBatch) || mutationBatch.length === 0) {
      throw new Error('Cannot create MerkleStateTransition from empty mutationBatch');
    }
    const tid = transitionId || `mst_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`;
    const tree = MerkleStateTransition.buildTree(mutationBatch);
    const computedRoot = tree.hash;

    if (tamperWithRoot) {
      const corrupted = 'ffff' + computedRoot.slice(4);
      return new MerkleStateTransition({
        transitionId: tid,
        previousStateRoot,
        newStateRoot: corrupted,
        mutationBatch,
        merkleTree: tree,
        transitionProof: { leafCount: mutationBatch.length, auditHash: computeSha256(computedRoot), tampered: true },
        isInvalidProposal: true
      });
    }

    return new MerkleStateTransition({
      transitionId: tid,
      previousStateRoot,
      newStateRoot: computedRoot,
      mutationBatch,
      merkleTree: tree,
      transitionProof: { leafCount: mutationBatch.length, auditHash: computeSha256(computedRoot), tampered: false },
      isInvalidProposal: false
    });
  }

  /**
   * Builds a balanced binary Merkle tree from mutation items.
   * @param {Array<object>} items
   * @returns {MerkleStateNode} Root node
   */
  static buildTree(items) {
    if (!items || items.length === 0) {
      return new MerkleStateNode({ hash: computeSha256('EMPTY_MERKLE_TREE'), isLeaf: true });
    }

    let currentLevel = items.map((item, idx) => new MerkleStateNode({
      hash: computeLeafHash(item),
      leafData: item,
      isLeaf: true,
      index: idx
    }));

    while (currentLevel.length > 1) {
      const nextLevel = [];
      for (let i = 0; i < currentLevel.length; i += 2) {
        const left = currentLevel[i];
        const right = (i + 1 < currentLevel.length) ? currentLevel[i + 1] : left;
        const parentHash = computeParentHash(left.hash, right.hash);
        nextLevel.push(new MerkleStateNode({
          hash: parentHash,
          left,
          right,
          isLeaf: false,
          index: Math.floor(i / 2)
        }));
      }
      currentLevel = nextLevel;
    }

    return currentLevel[0];
  }

  /**
   * Generates a Merkle inclusion proof for the leaf at specified index.
   * @param {number} leafIndex
   * @returns {Array<{position: string, hash: string}>}
   */
  generateInclusionProof(leafIndex) {
    if (leafIndex < 0 || leafIndex >= this.mutationBatch.length) {
      throw new RangeError(`Leaf index ${leafIndex} out of bounds (0-${this.mutationBatch.length - 1})`);
    }

    const proof = [];
    let index = leafIndex;
    let level = this.mutationBatch.map((item, idx) => ({ hash: computeLeafHash(item), index: idx }));

    while (level.length > 1) {
      const nextLevel = [];
      for (let i = 0; i < level.length; i += 2) {
        const left = level[i];
        const right = (i + 1 < level.length) ? level[i + 1] : left;

        if (i === index || (i + 1 === index && i + 1 < level.length)) {
          proof.push(index % 2 === 0
            ? { position: 'right', hash: right.hash }
            : { position: 'left', hash: left.hash });
        }

        nextLevel.push({ hash: computeParentHash(left.hash, right.hash), index: Math.floor(i / 2) });
      }
      index = Math.floor(index / 2);
      level = nextLevel;
    }

    return proof;
  }

  /**
   * Verifies an inclusion proof against this transition's newStateRoot.
   */
  verifyInclusionProof(leafItem, proof) {
    if (!leafItem || !Array.isArray(proof)) return false;
    let currentHash = computeLeafHash(leafItem);

    for (const step of proof) {
      if (step.position === 'left') {
        currentHash = computeParentHash(step.hash, currentHash);
      } else if (step.position === 'right') {
        currentHash = computeParentHash(currentHash, step.hash);
      } else {
        return false;
      }
    }

    return currentHash === this.merkleTree.hash;
  }

  /**
   * Validates AST and cryptographic invariants of the state transition.
   */
  verifyInvariant() {
    if (this.isInvalidProposal) {
      return { valid: false, reason: 'PROPOSAL_EXPLICITLY_MARKED_INVALID' };
    }

    const recomputedTree = MerkleStateTransition.buildTree(this.mutationBatch);
    if (recomputedTree.hash !== this.newStateRoot) {
      return {
        valid: false,
        reason: `MERKLE_ROOT_MISMATCH: expected ${recomputedTree.hash}, got ${this.newStateRoot}`
      };
    }

    for (let i = 0; i < this.mutationBatch.length; i++) {
      const item = this.mutationBatch[i];
      if (item.tampered === true) {
        return { valid: false, reason: `TAMPERED_MUTATION_DETECTED at index ${i}` };
      }
      if (!item.filePath || typeof item.filePath !== 'string') {
        return { valid: false, reason: `INVALID_FILE_PATH at index ${i}` };
      }
      if (!item.astType || typeof item.astType !== 'string') {
        return { valid: false, reason: `INVALID_AST_TYPE at index ${i}` };
      }
    }

    return { valid: true };
  }
}

/**
 * Cryptographically signed Byzantine vote message across consensus phases.
 */
export class ByzantineVoteMessage {
  constructor({
    epoch,
    round,
    phase,
    blockHeight,
    proposedStateRoot,
    validatorId,
    signature,
    timestamp = Date.now()
  }) {
    if (typeof epoch !== 'number' || epoch < 0) throw new Error(`Invalid epoch: ${epoch}`);
    if (typeof round !== 'number' || round < 0) throw new Error(`Invalid round: ${round}`);
    if (!Object.values(ConsensusPhase).includes(phase)) throw new Error(`Invalid consensus phase: ${phase}`);
    if (typeof blockHeight !== 'number' || blockHeight < 1) throw new Error(`Invalid blockHeight: ${blockHeight}`);
    if (!proposedStateRoot || typeof proposedStateRoot !== 'string') throw new Error(`Invalid proposedStateRoot`);
    if (!validatorId || typeof validatorId !== 'string') throw new Error(`Invalid validatorId`);
    if (!signature || typeof signature !== 'string') throw new Error(`Invalid signature`);

    this.epoch = epoch;
    this.round = round;
    this.phase = phase;
    this.blockHeight = blockHeight;
    this.proposedStateRoot = proposedStateRoot;
    this.validatorId = validatorId;
    this.signature = signature;
    this.timestamp = timestamp;
  }

  /**
   * Deterministic signable payload string for Ed25519 signature verification.
   */
  getSignablePayload() {
    return JSON.stringify({
      blockHeight: this.blockHeight,
      epoch: this.epoch,
      phase: this.phase,
      proposedStateRoot: this.proposedStateRoot,
      round: this.round,
      validatorId: this.validatorId
    });
  }

  /**
   * Cryptographically verifies vote signature using validator's SPKI DER public key.
   */
  verify(publicKeyDer) {
    try {
      const keyBuffer = Buffer.isBuffer(publicKeyDer) ? publicKeyDer : Buffer.from(publicKeyDer, 'hex');
      const pubKey = crypto.createPublicKey({ key: keyBuffer, format: 'der', type: 'spki' });
      const payload = Buffer.from(this.getSignablePayload(), 'utf8');
      const sigBuffer = Buffer.from(this.signature, 'hex');
      return crypto.verify(null, payload, pubKey, sigBuffer);
    } catch {
      return false;
    }
  }

  toJSON() {
    return {
      epoch: this.epoch,
      round: this.round,
      phase: this.phase,
      blockHeight: this.blockHeight,
      proposedStateRoot: this.proposedStateRoot,
      validatorId: this.validatorId,
      signature: this.signature,
      timestamp: this.timestamp
    };
  }
}

/**
 * Participant node in the Byzantine consensus network.
 */
export class ByzantineValidatorNode {
  constructor({ validatorId, role = ValidatorRole.HONEST, stake = 100, privateKey = null, publicKey = null }) {
    if (!validatorId || typeof validatorId !== 'string') {
      throw new Error('ByzantineValidatorNode requires valid validatorId');
    }

    this.validatorId = validatorId;
    this.role = role;
    this.stake = Number(stake) || 100;
    this.reputation = this.stake;
    this.isSlashed = false;
    this.slashReason = null;
    this.slashedAt = null;

    if (privateKey && publicKey) {
      this._privateKey = privateKey;
      this._publicKey = publicKey;
    } else {
      const keys = crypto.generateKeyPairSync('ed25519');
      this._privateKey = keys.privateKey;
      this._publicKey = keys.publicKey;
    }

    this.publicKeyHex = this._publicKey.export({ type: 'spki', format: 'der' }).toString('hex');
    this.signedVotes = new Map();
  }

  /**
   * Signs a consensus vote message. Returns null if node is offline/faulty.
   */
  signVote({ epoch, round, phase, blockHeight, proposedStateRoot, forceCorruptSignature = false }) {
    if (this.isSlashed) {
      throw new Error(`Slashed validator ${this.validatorId} cannot sign votes`);
    }
    if (this.role === ValidatorRole.BYZANTINE_FAULTY) {
      return null;
    }

    const canonical = JSON.stringify({
      blockHeight,
      epoch,
      phase,
      proposedStateRoot,
      round,
      validatorId: this.validatorId
    });

    const payload = Buffer.from(canonical, 'utf8');
    const sigBuffer = crypto.sign(null, payload, this._privateKey);
    if (forceCorruptSignature) {
      sigBuffer[0] ^= 0xff;
    }

    const vote = new ByzantineVoteMessage({
      epoch,
      round,
      phase,
      blockHeight,
      proposedStateRoot,
      validatorId: this.validatorId,
      signature: sigBuffer.toString('hex'),
      timestamp: Date.now()
    });

    const key = `${epoch}:${round}:${phase}:${blockHeight}`;
    if (!this.signedVotes.has(key)) {
      this.signedVotes.set(key, []);
    }
    this.signedVotes.get(key).push(vote);

    return vote;
  }

  /**
   * Simulates an equivocation attack: signs a conflicting state root for the same round and phase.
   */
  equivocateVote({ epoch, round, phase, blockHeight, conflictingStateRoot }) {
    if (this.isSlashed) {
      throw new Error(`Slashed validator ${this.validatorId} cannot equivocate`);
    }

    const canonical = JSON.stringify({
      blockHeight,
      epoch,
      phase,
      proposedStateRoot: conflictingStateRoot,
      round,
      validatorId: this.validatorId
    });

    const payload = Buffer.from(canonical, 'utf8');
    const sigBuffer = crypto.sign(null, payload, this._privateKey);

    return new ByzantineVoteMessage({
      epoch,
      round,
      phase,
      blockHeight,
      proposedStateRoot: conflictingStateRoot,
      validatorId: this.validatorId,
      signature: sigBuffer.toString('hex'),
      timestamp: Date.now()
    });
  }

  /**
   * Verifies an incoming proposal against known codebase state and AST invariants.
   */
  verifyProposal(transition, expectedPreviousRoot) {
    if (this.role === ValidatorRole.BYZANTINE_FAULTY) {
      return { valid: false, reason: 'NODE_OFFLINE' };
    }
    if (transition.previousStateRoot !== expectedPreviousRoot) {
      return {
        valid: false,
        reason: `PREVIOUS_ROOT_MISMATCH: expected ${expectedPreviousRoot}, received ${transition.previousStateRoot}`
      };
    }
    const invariant = transition.verifyInvariant();
    if (!invariant.valid) {
      return { valid: false, reason: `INVARIANT_VIOLATION: ${invariant.reason}` };
    }
    return { valid: true };
  }

  /**
   * Detects whether two vote messages constitute an equivocation (double-signing conflicting roots).
   */
  static detectEquivocation(voteA, voteB, publicKeyDer) {
    if (!voteA || !voteB || voteA.validatorId !== voteB.validatorId) {
      return { isEquivocation: false };
    }

    const isSameContext = (
      voteA.epoch === voteB.epoch &&
      voteA.round === voteB.round &&
      voteA.phase === voteB.phase &&
      voteA.blockHeight === voteB.blockHeight
    );

    if (isSameContext && voteA.proposedStateRoot !== voteB.proposedStateRoot) {
      const validA = voteA.verify(publicKeyDer);
      const validB = voteB.verify(publicKeyDer);
      if (validA && validB) {
        return {
          isEquivocation: true,
          reason: `VALIDATOR_DOUBLE_SIGNED: ${voteA.validatorId} signed roots ${voteA.proposedStateRoot} and ${voteB.proposedStateRoot} in height ${voteA.blockHeight} round ${voteA.round}`
        };
      }
    }

    return { isEquivocation: false };
  }

  /** Slashes validator's stake and reputation to 0. */
  slash(reason) {
    this.isSlashed = true;
    this.stake = 0;
    this.reputation = 0;
    this.slashReason = reason;
    this.slashedAt = Date.now();
  }
}

/**
 * Cryptographic receipt permanently recording a finalized consensus commit.
 */
export class ByzantineConsensusReceipt {
  constructor({
    receiptId,
    epoch,
    blockHeight,
    previousStateRoot,
    newStateRoot,
    validatorCount,
    honestCount,
    byzantineCount,
    quorumSize,
    participatingValidators,
    signatures,
    slashedValidators,
    consensusDurationMs,
    timestamp = Date.now(),
    signatureDigest = null
  }) {
    this.receiptId = receiptId;
    this.epoch = epoch;
    this.blockHeight = blockHeight;
    this.previousStateRoot = previousStateRoot;
    this.newStateRoot = newStateRoot;
    this.validatorCount = validatorCount;
    this.honestCount = honestCount;
    this.byzantineCount = byzantineCount;
    this.quorumSize = quorumSize;
    this.participatingValidators = Object.freeze([...participatingValidators]);
    this.signatures = Object.freeze([...signatures]);
    this.slashedValidators = Object.freeze([...slashedValidators]);
    this.consensusDurationMs = consensusDurationMs;
    this.timestamp = timestamp;
    this.signatureDigest = signatureDigest || this.computeSignatureDigest();
  }

  /**
   * Deterministic SHA-256 digest of receipt contents.
   */
  computeSignatureDigest() {
    const canonical = JSON.stringify({
      blockHeight: this.blockHeight,
      byzantineCount: this.byzantineCount,
      consensusDurationMs: this.consensusDurationMs,
      epoch: this.epoch,
      honestCount: this.honestCount,
      newStateRoot: this.newStateRoot,
      participatingValidators: [...this.participatingValidators].sort(),
      previousStateRoot: this.previousStateRoot,
      quorumSize: this.quorumSize,
      receiptId: this.receiptId,
      signatures: [...this.signatures].sort((a, b) => a.validatorId.localeCompare(b.validatorId)),
      slashedValidators: [...this.slashedValidators].sort(),
      timestamp: this.timestamp,
      validatorCount: this.validatorCount
    });
    return computeSha256(`RECEIPT:${canonical}`);
  }

  /** Validates receipt seal integrity against tampering. */
  verifyIntegrity() {
    return this.signatureDigest === this.computeSignatureDigest();
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      epoch: this.epoch,
      blockHeight: this.blockHeight,
      previousStateRoot: this.previousStateRoot,
      newStateRoot: this.newStateRoot,
      validatorCount: this.validatorCount,
      honestCount: this.honestCount,
      byzantineCount: this.byzantineCount,
      quorumSize: this.quorumSize,
      participatingValidators: this.participatingValidators,
      signatures: this.signatures,
      slashedValidators: this.slashedValidators,
      consensusDurationMs: this.consensusDurationMs,
      timestamp: this.timestamp,
      signatureDigest: this.signatureDigest
    };
  }

  toFormattedSummary() {
    const valid = this.verifyIntegrity();
    return [
      '========================================================================',
      '          BYZANTINE CODEBASE CONSENSUS FINALIZED RECEIPT                ',
      '========================================================================',
      ` Receipt ID:            ${this.receiptId}`,
      ` Epoch / Block Height:   ${this.epoch} / ${this.blockHeight}`,
      ` Previous State Root:    ${this.previousStateRoot}`,
      ` New State Root:         ${this.newStateRoot}`,
      ` Total Validators:       ${this.validatorCount} (Honest: ${this.honestCount}, Byzantine: ${this.byzantineCount})`,
      ` Quorum Size Required:   ${this.quorumSize} (Attested by: ${this.participatingValidators.length})`,
      ` Participating Nodes:    [${this.participatingValidators.join(', ')}]`,
      ` Slashed Nodes:          [${this.slashedValidators.join(', ') || 'None'}]`,
      ` Consensus Duration:     ${this.consensusDurationMs} ms`,
      ` Sealed Digest:          ${this.signatureDigest}`,
      ` Tamper Verification:    ${valid ? 'VERIFIED (PASS)' : 'CORRUPTED (FAIL)'}`,
      '========================================================================'
    ].join('\n');
  }
}

/**
 * Asynchronous Byzantine Fault-Tolerant Dynamic Codebase Consensus Engine.
 * Implements N >= 3f + 1 threshold consensus with Q = 2f + 1 quorum.
 */
export class ByzantineCodebaseConsensusEngine {
  constructor({
    epoch = 1,
    blockHeight = 1,
    initialStateRoot = null,
    timeoutMs = 5000
  } = {}) {
    this.epoch = epoch;
    this.blockHeight = blockHeight;
    this.currentRound = 0;
    this.timeoutMs = timeoutMs;
    this.currentStateRoot = initialStateRoot || computeSha256('CODEBASE_GENESIS_ROOT_V1');
    this.validators = new Map();
    this.slashedValidators = new Map();
    this.receiptHistory = [];
    this.viewChangeHistory = [];
  }

  /** Registers a validator in the consensus network. */
  registerValidator(validator) {
    if (!validator || !(validator instanceof ByzantineValidatorNode)) {
      throw new TypeError('Expected ByzantineValidatorNode instance');
    }
    if (this.validators.has(validator.validatorId)) {
      throw new Error(`Validator ${validator.validatorId} already registered`);
    }
    this.validators.set(validator.validatorId, validator);
  }

  /** Returns active unslashed validators. */
  getActiveValidators() {
    return Array.from(this.validators.values()).filter(v => !v.isSlashed);
  }

  /**
   * Computes Byzantine fault tolerance threshold and quorum.
   * For N nodes, maximum faulty nodes f = floor((N - 1) / 3), quorum Q = 2f + 1.
   */
  calculateFaultTolerance() {
    const active = this.getActiveValidators();
    const N = active.length;
    if (N === 0) return { N: 0, f: 0, quorum: 0 };
    const f = Math.floor((N - 1) / 3);
    const quorum = 2 * f + 1;
    return { N, f, quorum };
  }

  /** Determines current round leader via round-robin among active unslashed nodes. */
  getLeader(round = this.currentRound) {
    const active = this.getActiveValidators();
    if (active.length === 0) {
      throw new Error('Cannot determine leader: zero active validators in network');
    }
    const idx = round % active.length;
    return active[idx];
  }

  /** Slashes a misbehaving validator, zeroing stake/reputation. */
  slashValidator(validatorId, reason) {
    const node = this.validators.get(validatorId);
    if (node) {
      node.slash(reason);
    }
    this.slashedValidators.set(validatorId, {
      validatorId,
      reason,
      epoch: this.epoch,
      round: this.currentRound,
      height: this.blockHeight,
      timestamp: Date.now()
    });
  }

  /** Initiates a view change when leader fails, times out, or produces invalid proposals. */
  triggerViewChange(reason) {
    const activeBefore = this.getActiveValidators();
    const previousLeaderId = activeBefore.length > 0
      ? this.getLeader(this.currentRound).validatorId
      : 'none';

    this.currentRound += 1;

    const activeAfter = this.getActiveValidators();
    const newLeaderId = activeAfter.length > 0
      ? this.getLeader(this.currentRound).validatorId
      : 'none';

    const event = {
      round: this.currentRound,
      previousLeader: previousLeaderId,
      newLeader: newLeaderId,
      reason,
      timestamp: Date.now()
    };

    this.viewChangeHistory.push(event);
    return event;
  }

  /**
   * Executes a full Byzantine consensus round over a proposed MerkleStateTransition.
   * Follows: PROPOSE -> PREPARE -> PRECOMMIT -> COMMIT (or VIEW_CHANGE upon failure).
   */
  async executeConsensusRound(transition, options = {}) {
    const startTime = Date.now();
    const { N, quorum } = this.calculateFaultTolerance();

    if (N === 0 || quorum === 0) {
      return { success: false, phase: ConsensusPhase.VIEW_CHANGE, reason: 'INSUFFICIENT_ACTIVE_VALIDATORS' };
    }

    const leader = this.getLeader();

    // 1. PROPOSE Phase
    if (options.simulateLeaderTimeout || leader.role === ValidatorRole.BYZANTINE_FAULTY) {
      this.triggerViewChange('LEADER_TIMEOUT_OR_FAULTY');
      return { success: false, phase: ConsensusPhase.VIEW_CHANGE, reason: 'LEADER_TIMEOUT' };
    }

    let proposalRejected = false;
    let rejectionReason = '';

    for (const validator of this.getActiveValidators()) {
      if (validator.role === ValidatorRole.HONEST) {
        const check = validator.verifyProposal(transition, this.currentStateRoot);
        if (!check.valid) {
          proposalRejected = true;
          rejectionReason = check.reason || 'INVALID_PROPOSAL';
          break;
        }
      }
    }

    if (proposalRejected) {
      this.slashValidator(leader.validatorId, `PROPOSED_INVALID_STATE: ${rejectionReason}`);
      this.triggerViewChange('MALICIOUS_PROPOSAL_REJECTED');
      return {
        success: false,
        phase: ConsensusPhase.VIEW_CHANGE,
        reason: 'PROPOSED_INVALID_STATE',
        slashedLeader: leader.validatorId
      };
    }

    // 2. PREPARE Phase
    const prepareVotes = [];
    const receivedVotesByValidator = new Map();

    for (const validator of this.getActiveValidators()) {
      if (options.simulateDoubleSignValidatorId === validator.validatorId) {
        const rootA = transition.newStateRoot;
        const rootB = options.equivocatedRoot || computeSha256('EQUIVOCATED_CONFLICTING_ROOT');

        const voteA = validator.signVote({
          epoch: this.epoch,
          round: this.currentRound,
          phase: ConsensusPhase.PREPARE,
          blockHeight: this.blockHeight,
          proposedStateRoot: rootA
        });

        const voteB = validator.equivocateVote({
          epoch: this.epoch,
          round: this.currentRound,
          phase: ConsensusPhase.PREPARE,
          blockHeight: this.blockHeight,
          conflictingStateRoot: rootB
        });

        const checkEq = ByzantineValidatorNode.detectEquivocation(voteA, voteB, validator.publicKeyHex);
        if (checkEq.isEquivocation) {
          this.slashValidator(validator.validatorId, 'EQUIVOCATION_DOUBLE_SIGNING');
          continue;
        }
      }

      const vote = validator.signVote({
        epoch: this.epoch,
        round: this.currentRound,
        phase: ConsensusPhase.PREPARE,
        blockHeight: this.blockHeight,
        proposedStateRoot: transition.newStateRoot
      });

      if (!vote) continue;

      if (!vote.verify(validator.publicKeyHex)) {
        this.slashValidator(validator.validatorId, 'INVALID_VOTE_SIGNATURE');
        continue;
      }

      if (receivedVotesByValidator.has(validator.validatorId)) {
        const existingVote = receivedVotesByValidator.get(validator.validatorId);
        const checkEq = ByzantineValidatorNode.detectEquivocation(existingVote, vote, validator.publicKeyHex);
        if (checkEq.isEquivocation) {
          this.slashValidator(validator.validatorId, 'EQUIVOCATION_DOUBLE_SIGNING');
          continue;
        }
      }

      receivedVotesByValidator.set(validator.validatorId, vote);
      prepareVotes.push(vote);
    }

    if (prepareVotes.length < quorum) {
      this.triggerViewChange(`PREPARE_QUORUM_NOT_MET: got ${prepareVotes.length}, required ${quorum}`);
      return {
        success: false,
        phase: ConsensusPhase.PREPARE,
        reason: 'INSUFFICIENT_PREPARE_QUORUM',
        receivedVotes: prepareVotes.length,
        quorumRequired: quorum
      };
    }

    // 3. PRECOMMIT Phase
    const precommitVotes = [];

    for (const v of prepareVotes) {
      const validator = this.validators.get(v.validatorId);
      if (!validator || validator.isSlashed) continue;

      const precommitVote = validator.signVote({
        epoch: this.epoch,
        round: this.currentRound,
        phase: ConsensusPhase.PRECOMMIT,
        blockHeight: this.blockHeight,
        proposedStateRoot: transition.newStateRoot
      });

      if (!precommitVote) continue;

      if (!precommitVote.verify(validator.publicKeyHex)) {
        this.slashValidator(validator.validatorId, 'INVALID_PRECOMMIT_SIGNATURE');
        continue;
      }

      precommitVotes.push(precommitVote);
    }

    if (precommitVotes.length < quorum) {
      this.triggerViewChange(`PRECOMMIT_QUORUM_NOT_MET: got ${precommitVotes.length}, required ${quorum}`);
      return {
        success: false,
        phase: ConsensusPhase.PRECOMMIT,
        reason: 'INSUFFICIENT_PRECOMMIT_QUORUM',
        receivedVotes: precommitVotes.length,
        quorumRequired: quorum
      };
    }

    // 4. COMMIT Phase
    const previousRoot = this.currentStateRoot;
    this.currentStateRoot = transition.newStateRoot;
    const committedBlockHeight = this.blockHeight;
    this.blockHeight += 1;

    const participatingSignatures = precommitVotes.map(v => ({
      validatorId: v.validatorId,
      phase: v.phase,
      signature: v.signature
    }));

    const participatingIds = precommitVotes.map(v => v.validatorId);
    const activeNodes = this.getActiveValidators();
    const honestCount = activeNodes.filter(n => n.role === ValidatorRole.HONEST).length;
    const byzantineCount = Array.from(this.validators.values()).filter(
      n => n.role === ValidatorRole.BYZANTINE_FAULTY || n.role === ValidatorRole.BYZANTINE_MALICIOUS || n.isSlashed
    ).length;

    const duration = Date.now() - startTime;
    const receiptId = `rcpt_${committedBlockHeight}_${crypto.randomBytes(6).toString('hex')}`;

    const receipt = new ByzantineConsensusReceipt({
      receiptId,
      epoch: this.epoch,
      blockHeight: committedBlockHeight,
      previousStateRoot: previousRoot,
      newStateRoot: this.currentStateRoot,
      validatorCount: this.validators.size,
      honestCount,
      byzantineCount,
      quorumSize: quorum,
      participatingValidators: participatingIds,
      signatures: participatingSignatures,
      slashedValidators: Array.from(this.slashedValidators.keys()),
      consensusDurationMs: duration,
      timestamp: Date.now()
    });

    this.receiptHistory.push(receipt);

    return {
      success: true,
      phase: ConsensusPhase.COMMIT,
      receipt,
      blockHeight: committedBlockHeight
    };
  }
}
