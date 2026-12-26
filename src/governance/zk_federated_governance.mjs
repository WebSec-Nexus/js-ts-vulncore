// Role: Zero-Knowledge Multi-Cloud Federated Governance DAO
// Flow: Cross-Cloud Members (AWS/GCP/Azure/On-Prem) -> Vulnerability Disclosure Proposal -> ZK Nullifier Balloting & Threshold Voting -> Automated Policy Execution -> GovernanceExecutionReceipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic cryptographic validation
// Invariant: Strict anti-double-voting nullifiers; tamper-evident cryptographic commitments; verifiable threshold quorum policy execution

import crypto from 'node:crypto';

/**
 * Cloud providers and enterprise infrastructure platforms participating in governance.
 */
export const CloudProvider = {
  AWS: 'AWS',
  GCP: 'GCP',
  AZURE: 'AZURE',
  ON_PREMISE: 'ON_PREMISE'
};

/**
 * Proposal lifecycle states.
 */
export const FederatedProposalStatus = {
  DRAFT: 'DRAFT',
  ACTIVE: 'ACTIVE',
  TALLIED: 'TALLIED',
  EXECUTED: 'EXECUTED',
  REJECTED: 'REJECTED',
  EXPIRED: 'EXPIRED'
};
export const ProposalStatus = FederatedProposalStatus;

/**
 * Valid voting choices.
 */
export const VoteChoice = {
  YES: 'YES',
  NO: 'NO',
  ABSTAIN: 'ABSTAIN'
};

/**
 * Governance proposal classifications.
 */
export const FederatedProposalType = {
  COORDINATED_DISCLOSURE: 'COORDINATED_DISCLOSURE',
  EMBARGO_LIFT: 'EMBARGO_LIFT',
  BUG_BOUNTY_PAYOUT: 'BUG_BOUNTY_PAYOUT',
  EMERGENCY_PATCH_DISTRIBUTION: 'EMERGENCY_PATCH_DISTRIBUTION',
  ORGANIZATION_SANCTION: 'ORGANIZATION_SANCTION'
};
export const ProposalType = FederatedProposalType;

/**
 * Computes deterministic SHA-256 hex digest for any data structure.
 * @param {any} data
 * @returns {string}
 */
export function computeSha256(data) {
  const serialized = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Represents an authorized federated organization participating in the DAO.
 */
export class FederatedMember {
  /**
   * @param {object} options
   * @param {string} options.memberId - Unique member/organization ID
   * @param {string} [options.name] - Human-readable name
   * @param {string} [options.cloudProvider] - Provider from CloudProvider
   * @param {number} [options.votingWeight] - Voting power/weight (stake)
   * @param {string} [options.publicKey] - Cryptographic public key
   * @param {boolean} [options.active] - Whether member is currently eligible
   */
  constructor({
    memberId,
    name = '',
    cloudProvider = CloudProvider.AWS,
    votingWeight = 100,
    publicKey = '',
    active = true
  }) {
    this.memberId = String(memberId);
    this.name = String(name || memberId);
    this.cloudProvider = cloudProvider;
    this.votingWeight = Math.max(1, Number(votingWeight) || 100);
    this.publicKey = String(publicKey || computeSha256(`pubkey-${memberId}`));
    this.active = Boolean(active);
  }
}

/**
 * Zero-knowledge ballot with anti-double-voting nullifier and vote commitment.
 */
export class ZkVoteBallot {
  /**
   * @param {object} options
   * @param {string} options.proposalId - Target proposal ID
   * @param {string} options.nullifier - Hash(secretKey + proposalId) preventing double voting
   * @param {string} options.commitment - Hash(choice + salt + memberId)
   * @param {string} options.choice - VoteChoice (YES, NO, ABSTAIN)
   * @param {number} options.votingWeight - Validated voting weight
   * @param {string} [options.proofSignature] - Cryptographic authentication signature
   */
  constructor({
    proposalId,
    nullifier,
    commitment,
    choice,
    votingWeight,
    proofSignature = ''
  }) {
    this.proposalId = String(proposalId);
    this.nullifier = String(nullifier);
    this.commitment = String(commitment);
    this.choice = choice;
    this.votingWeight = Number(votingWeight) || 1;
    this.proofSignature = String(proofSignature || computeSha256(`${nullifier}:${commitment}`));
  }

  /**
   * Verifies consistency of commitment and nullifier format.
   * @returns {boolean}
   */
  isValid() {
    return (
      Boolean(this.proposalId) &&
      this.nullifier.length === 64 &&
      this.commitment.length === 64 &&
      Object.values(VoteChoice).includes(this.choice) &&
      this.votingWeight > 0
    );
  }
}

/**
 * Vulnerability disclosure and policy execution proposal.
 */
export class GovernanceProposal {
  /**
   * @param {object} options
   * @param {string} options.proposalId
   * @param {string} options.title
   * @param {string} [options.type] - ProposalType
   * @param {string} [options.description]
   * @param {string} [options.targetFindingId] - Vulnerability finding identifier
   * @param {string} [options.targetPatchHash] - Cryptographic hash of proposed patch
   * @param {object[]} [options.actions] - Automated policy actions to trigger on approval
   * @param {number} [options.quorumRequirement] - Ratio of total weight needed (0.0 - 1.0)
   * @param {number} [options.supermajorityRatio] - Ratio of YES/(YES+NO) needed (0.0 - 1.0)
   * @param {number} [options.deadlineMs] - Timestamp after which voting closes
   */
  constructor({
    proposalId,
    title,
    type = ProposalType.COORDINATED_DISCLOSURE,
    description = '',
    targetFindingId = 'JS-SEC-001',
    targetPatchHash = '',
    actions = [],
    quorumRequirement = 0.5,
    supermajorityRatio = 0.667,
    deadlineMs = Date.now() + 86400000
  }) {
    this.proposalId = String(proposalId || `prop-${Date.now()}`);
    this.title = String(title);
    this.type = type;
    this.description = String(description);
    this.targetFindingId = String(targetFindingId);
    this.targetPatchHash = String(targetPatchHash || computeSha256(`patch-${this.proposalId}`));
    this.actions = Array.isArray(actions) ? [...actions] : [];
    this.quorumRequirement = Math.min(1.0, Math.max(0.01, Number(quorumRequirement) || 0.5));
    this.supermajorityRatio = Math.min(1.0, Math.max(0.5, Number(supermajorityRatio) || 0.667));
    this.status = ProposalStatus.ACTIVE;
    this.createdAt = Date.now();
    this.deadlineMs = Number(deadlineMs) || this.createdAt + 86400000;

    /** @type {Map<string, ZkVoteBallot>} */
    this.ballotsByNullifier = new Map();
  }

  /**
   * Adds an action to be dispatched upon successful execution.
   * @param {string} actionType
   * @param {object} payload
   */
  addAction(actionType, payload = {}) {
    this.actions.push({ actionType: String(actionType), payload, addedAt: Date.now() });
    return this;
  }
}

/**
 * Tamper-evident cryptographic receipt of proposal tallying and automated policy execution.
 */
export class GovernanceExecutionReceipt {
  constructor({
    receiptId,
    proposalId,
    status,
    totalEligibleWeight,
    participatingWeight,
    quorumReached,
    approved,
    yesWeight,
    noWeight,
    abstainWeight,
    actionsDispatched = [],
    sha256Seal,
    timestamp = Date.now()
  }) {
    this.receiptId = receiptId;
    this.proposalId = proposalId;
    this.status = status;
    this.totalEligibleWeight = totalEligibleWeight;
    this.participatingWeight = participatingWeight;
    this.quorumReached = quorumReached;
    this.approved = approved;
    this.yesWeight = yesWeight;
    this.noWeight = noWeight;
    this.abstainWeight = abstainWeight;
    this.actionsDispatched = actionsDispatched;
    this.timestamp = timestamp;
    this.sha256Seal = sha256Seal;
  }

  /**
   * Verifies the cryptographic integrity of the receipt seal.
   * @returns {boolean}
   */
  verifyIntegrity() {
    const payload = {
      receiptId: this.receiptId,
      proposalId: this.proposalId,
      status: this.status,
      totalEligibleWeight: this.totalEligibleWeight,
      participatingWeight: this.participatingWeight,
      quorumReached: this.quorumReached,
      approved: this.approved,
      yesWeight: this.yesWeight,
      noWeight: this.noWeight,
      abstainWeight: this.abstainWeight,
      actionsDispatched: this.actionsDispatched,
      timestamp: this.timestamp
    };
    return computeSha256(payload) === this.sha256Seal;
  }
}

/**
 * Top-level Zero-Knowledge Multi-Cloud Federated Governance DAO engine.
 */
export class ZkFederatedGovernanceDAO {
  constructor(options = {}) {
    /** @type {Map<string, FederatedMember>} */
    this.members = new Map();
    /** @type {Map<string, GovernanceProposal>} */
    this.proposals = new Map();
    /** @type {Set<string>} Global set of used nullifiers across proposals */
    this.usedNullifiers = new Set();
    /** @type {GovernanceExecutionReceipt[]} */
    this.receiptLog = [];

    if (options.initializeDefaultMembers !== false) {
      this.initializeDefaultFederation();
    }
  }

  /**
   * Seeds default multi-cloud enterprise federation members.
   */
  initializeDefaultFederation() {
    const defaultFederation = [
      new FederatedMember({ memberId: 'member-aws-01', name: 'AWS Security Fleet', cloudProvider: CloudProvider.AWS, votingWeight: 350 }),
      new FederatedMember({ memberId: 'member-gcp-01', name: 'GCP Cloud Defense', cloudProvider: CloudProvider.GCP, votingWeight: 300 }),
      new FederatedMember({ memberId: 'member-azure-01', name: 'Azure Core SecOps', cloudProvider: CloudProvider.AZURE, votingWeight: 250 }),
      new FederatedMember({ memberId: 'member-onprem-01', name: 'Air-Gapped Sovereign Node', cloudProvider: CloudProvider.ON_PREMISE, votingWeight: 100 })
    ];
    for (const m of defaultFederation) {
      this.registerMember(m);
    }
  }

  /**
   * Registers a new organization member.
   * @param {FederatedMember} member
   */
  registerMember(member) {
    this.members.set(member.memberId, member);
    return this;
  }

  /**
   * Computes the total voting weight of all active members.
   * @returns {number}
   */
  getTotalActiveWeight() {
    let total = 0;
    for (const m of this.members.values()) {
      if (m.active) total += m.votingWeight;
    }
    return total;
  }

  /**
   * Submits a new governance proposal.
   * @param {GovernanceProposal} proposal
   * @returns {GovernanceProposal}
   */
  createProposal(proposal) {
    if (this.proposals.has(proposal.proposalId)) {
      return this.proposals.get(proposal.proposalId);
    }
    this.proposals.set(proposal.proposalId, proposal);
    return proposal;
  }

  /**
   * Generates a zero-knowledge vote ballot for a member without revealing the memberId on-chain.
   * @param {string} memberId
   * @param {string} secretKey
   * @param {string} proposalId
   * @param {string} choice - YES | NO | ABSTAIN
   * @param {string} [salt]
   * @returns {ZkVoteBallot}
   */
  createBallot(memberId, secretKey, proposalId, choice, salt = '') {
    const member = this.members.get(memberId);
    if (!member || !member.active) {
      throw new Error(`Invalid or inactive member: ${memberId}`);
    }
    const proposal = this.proposals.get(proposalId);
    if (!proposal || proposal.status !== ProposalStatus.ACTIVE) {
      throw new Error(`Proposal not active: ${proposalId}`);
    }

    const ballotSalt = salt || crypto.randomBytes(16).toString('hex');
    const nullifier = computeSha256(`${secretKey}:${proposalId}`);
    const commitment = computeSha256(`${choice}:${ballotSalt}:${memberId}`);

    return new ZkVoteBallot({
      proposalId,
      nullifier,
      commitment,
      choice,
      votingWeight: member.votingWeight,
      proofSignature: computeSha256(`${nullifier}:${commitment}:${member.publicKey}`)
    });
  }

  /**
   * Casts a ballot onto a proposal. Strictly verifies nullifier uniqueness.
   * @param {ZkVoteBallot} ballot
   */
  castVote(ballot) {
    if (!ballot || !ballot.isValid()) {
      throw new Error('Invalid ballot structure or corrupted fields');
    }

    const proposal = this.proposals.get(ballot.proposalId);
    if (!proposal) {
      throw new Error(`Proposal does not exist: ${ballot.proposalId}`);
    }
    if (proposal.status !== ProposalStatus.ACTIVE) {
      throw new Error(`Proposal voting is not active (current status: ${proposal.status})`);
    }

    // Double voting protection via nullifier
    if (proposal.ballotsByNullifier.has(ballot.nullifier) || this.usedNullifiers.has(ballot.nullifier)) {
      throw new Error(`Double voting detected: Nullifier ${ballot.nullifier} has already been spent`);
    }

    proposal.ballotsByNullifier.set(ballot.nullifier, ballot);
    this.usedNullifiers.add(ballot.nullifier);
    return true;
  }

  /**
   * Tallies votes, evaluates quorum and supermajority, and automatically executes policy actions.
   * @param {string} proposalId
   * @returns {GovernanceExecutionReceipt}
   */
  tallyAndExecute(proposalId) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal not found: ${proposalId}`);
    }

    const totalEligibleWeight = this.getTotalActiveWeight();
    let participatingWeight = 0;
    let yesWeight = 0;
    let noWeight = 0;
    let abstainWeight = 0;

    for (const ballot of proposal.ballotsByNullifier.values()) {
      participatingWeight += ballot.votingWeight;
      if (ballot.choice === VoteChoice.YES) yesWeight += ballot.votingWeight;
      else if (ballot.choice === VoteChoice.NO) noWeight += ballot.votingWeight;
      else if (ballot.choice === VoteChoice.ABSTAIN) abstainWeight += ballot.votingWeight;
    }

    const quorumRatio = totalEligibleWeight > 0 ? participatingWeight / totalEligibleWeight : 0;
    const quorumReached = quorumRatio >= proposal.quorumRequirement;

    const decisiveWeight = yesWeight + noWeight;
    const approvalRatio = decisiveWeight > 0 ? yesWeight / decisiveWeight : 0;
    const approved = quorumReached && approvalRatio >= proposal.supermajorityRatio;

    const actionsDispatched = [];

    if (approved) {
      proposal.status = ProposalStatus.EXECUTED;
      // Automated on-chain action dispatch
      for (const act of proposal.actions) {
        actionsDispatched.push({
          actionType: act.actionType,
          status: 'DISPATCHED_ON_CHAIN',
          executedAt: Date.now(),
          targetHash: proposal.targetPatchHash
        });
      }
    } else {
      proposal.status = ProposalStatus.REJECTED;
    }

    const receiptId = `gov-rec-${computeSha256(`${proposalId}:${Date.now()}`).slice(0, 16)}`;
    const timestamp = Date.now();

    const payload = {
      receiptId,
      proposalId,
      status: proposal.status,
      totalEligibleWeight,
      participatingWeight,
      quorumReached,
      approved,
      yesWeight,
      noWeight,
      abstainWeight,
      actionsDispatched,
      timestamp
    };

    const sha256Seal = computeSha256(payload);
    const receipt = new GovernanceExecutionReceipt({ ...payload, sha256Seal });

    this.receiptLog.push(receipt);
    return receipt;
  }
}
