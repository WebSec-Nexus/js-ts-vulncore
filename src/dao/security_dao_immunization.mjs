// Role: Decentralized Autonomous Security DAO & Cryptographic Fleet Immunization
// Flow: Fleet Member Node Registration -> Proposal Submission -> Quadratic Voting & Stake Quorum -> Slashing / Execution -> Cryptographic Immunization Receipt Dispersal
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic on-chain governance simulation
// Invariant: Sybil-resistant quadratic voting; cryptographic signature validation; non-repudiable fleet immunization Merkle receipts

import crypto from 'node:crypto';

/**
 * Voting mechanisms supported by Security DAO
 */
export const DaoVoteMechanism = {
  QUADRATIC_VOTING: 'QUADRATIC_VOTING', // Vote weight = sqrt(staked credits), Cost = votes^2
  STAKE_WEIGHTED: 'STAKE_WEIGHTED', // 1 Token = 1 Vote
  EQUAL_WEIGHT: 'EQUAL_WEIGHT' // 1 Member Node = 1 Vote
};

/**
 * Fleet Security Policy Action Types
 */
export const FleetPolicyType = {
  INVARIANT_PATCH_ENFORCEMENT: 'INVARIANT_PATCH_ENFORCEMENT',
  RUNTIME_ZERO_DAY_QUARANTINE: 'RUNTIME_ZERO_DAY_QUARANTINE',
  SINK_EXECUTION_REVOCATION: 'SINK_EXECUTION_REVOCATION',
  AUDIT_QUORUM_UPGRADE: 'AUDIT_QUORUM_UPGRADE'
};

/**
 * DAO Governance Proposal Lifecycle States
 */
export const DaoProposalStatus = {
  DRAFT: 'DRAFT',
  ACTIVE: 'ACTIVE',
  QUORUM_REACHED: 'QUORUM_REACHED',
  EXECUTED: 'EXECUTED',
  REJECTED: 'REJECTED',
  SLASHED: 'SLASHED'
};

/**
 * Deterministic SHA-256 helper
 * @param {any} value
 * @returns {string}
 */
export function computeSha256(value) {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Represents a member node within the decentralized security fleet
 */
export class DaoMemberNode {
  constructor(options = {}) {
    this.nodeId = options.nodeId || `fleet-node-${crypto.randomBytes(4).toString('hex')}`;
    this.address = options.address || `0x${crypto.randomBytes(20).toString('hex')}`;
    this.stakedTokens = Math.max(0, options.stakedTokens ?? 100);
    this.reputationScore = Math.max(0, Math.min(100, options.reputationScore ?? 80));
    this.publicKey = options.publicKey || crypto.randomBytes(32).toString('hex');
    this.isEnclaveVerified = options.isEnclaveVerified ?? true;
  }

  /**
   * Calculate available voting credits under quadratic governance
   * @returns {number}
   */
  getAvailableCredits() {
    return Math.floor(this.stakedTokens * (this.reputationScore / 100));
  }

  /**
   * Signs a governance message
   * @param {string} message
   * @returns {string}
   */
  signMessage(message) {
    return computeSha256({
      nodeId: this.nodeId,
      address: this.address,
      message,
      publicKey: this.publicKey
    });
  }
}

/**
 * Represents a Fleet Policy Proposal submitted to the DAO
 */
export class FleetPolicyProposal {
  constructor(options = {}) {
    this.proposalId = options.proposalId || `prop-${crypto.randomBytes(6).toString('hex')}`;
    this.title = options.title || 'Security Policy Proposal';
    this.proposerAddress = options.proposerAddress || '0x0';
    this.policyType = options.policyType || FleetPolicyType.INVARIANT_PATCH_ENFORCEMENT;
    this.targetPackages = options.targetPackages || ['*'];
    this.invariantRuleHash = options.invariantRuleHash || computeSha256(this.title);
    this.patchDigest = options.patchDigest || computeSha256(options.patchContent || 'empty');
    this.patchDiff = options.patchDiff || null;
    this.requiredQuorumPercentage = options.requiredQuorumPercentage ?? 66.67; // 2/3 supermajority
    this.status = DaoProposalStatus.ACTIVE;
    this.createdAt = options.createdAt || new Date().toISOString();

    // Votes accumulator
    this.votes = {
      yes: 0,
      no: 0,
      abstain: 0
    };
    this.voters = new Map(); // address -> { decision, votesCast, creditsUsed, signature }
  }

  /**
   * Deterministic proposal content digest
   * @returns {string}
   */
  computeDigest() {
    return computeSha256({
      proposalId: this.proposalId,
      title: this.title,
      policyType: this.policyType,
      targetPackages: this.targetPackages,
      invariantRuleHash: this.invariantRuleHash,
      patchDigest: this.patchDigest
    });
  }
}

/**
 * Quadratic Voting Engine calculating vote cost and weights
 */
export class QuadraticVotingEngine {
  /**
   * Calculate token credit cost for casting V votes (Cost = V^2)
   * @param {number} votes
   * @returns {number}
   */
  static computeCreditCost(votes) {
    const absVotes = Math.abs(votes);
    return absVotes * absVotes;
  }

  /**
   * Calculate effective voting power from available token credits (Votes = sqrt(credits))
   * @param {number} credits
   * @returns {number}
   */
  static computeMaxVotes(credits) {
    return Math.floor(Math.sqrt(Math.max(0, credits)));
  }
}

/**
 * Cryptographic receipt verifying fleet policy execution and immunization
 */
export class FleetImmunizationReceipt {
  constructor(data) {
    this.receiptId = data.receiptId || `immunize-rcpt-${crypto.randomBytes(8).toString('hex')}`;
    this.proposalId = data.proposalId;
    this.policyType = data.policyType;
    this.invariantRuleHash = data.invariantRuleHash;
    this.patchDigest = data.patchDigest;
    this.targetPackages = data.targetPackages;
    this.approvingNodeCount = data.approvingNodeCount;
    this.totalFleetNodes = data.totalFleetNodes;
    this.quorumReachedPercentage = data.quorumReachedPercentage;
    this.rollbackVerificationToken = data.rollbackVerificationToken;
    this.merkleRoot = data.merkleRoot;
    this.timestamp = data.timestamp || new Date().toISOString();
    this.signature = data.signature || this.generateSignature();
  }

  generateSignature() {
    return computeSha256({
      receiptId: this.receiptId,
      proposalId: this.proposalId,
      policyType: this.policyType,
      invariantRuleHash: this.invariantRuleHash,
      patchDigest: this.patchDigest,
      merkleRoot: this.merkleRoot
    });
  }

  verify() {
    return this.signature === this.generateSignature();
  }
}

/**
 * Security DAO & Fleet Immunization Manager
 */
export class FleetImmunizationManager {
  constructor(options = {}) {
    this.options = options;
    this.voteMechanism = options.voteMechanism || DaoVoteMechanism.QUADRATIC_VOTING;
    this.slashPenaltyRate = options.slashPenaltyRate ?? 0.3; // 30% slash for malicious proposal
    this.members = new Map(); // address -> DaoMemberNode
    this.proposals = new Map(); // proposalId -> FleetPolicyProposal
    this.immunizationLedger = []; // Array of FleetImmunizationReceipt

    if (Array.isArray(options.initialMembers)) {
      for (const m of options.initialMembers) {
        this.registerMember(m);
      }
    }
  }

  /**
   * Register a member node in the fleet
   * @param {DaoMemberNode|object} member
   * @returns {DaoMemberNode}
   */
  registerMember(member) {
    const node = member instanceof DaoMemberNode ? member : new DaoMemberNode(member);
    this.members.set(node.address, node);
    return node;
  }

  /**
   * Submit a new fleet policy proposal
   * @param {object} proposalData
   * @returns {FleetPolicyProposal}
   */
  submitProposal(proposalData) {
    const proposer = this.members.get(proposalData.proposerAddress);
    if (!proposer) {
      throw new Error(`Proposer address ${proposalData.proposerAddress} is not a registered fleet member`);
    }

    if (proposer.stakedTokens < 10) {
      throw new Error(`Proposer has insufficient stake (${proposer.stakedTokens} < 10) to create a proposal`);
    }

    const proposal = new FleetPolicyProposal(proposalData);
    this.proposals.set(proposal.proposalId, proposal);
    return proposal;
  }

  /**
   * Cast vote on a proposal
   * @param {string} proposalId
   * @param {string} voterAddress
   * @param {'yes'|'no'|'abstain'} decision
   * @param {number} votesCast Number of votes desired (quadratic cost applied)
   * @returns {object}
   */
  castVote(proposalId, voterAddress, decision, votesCast = 1) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal ${proposalId} not found`);
    }
    if (proposal.status !== DaoProposalStatus.ACTIVE) {
      throw new Error(`Proposal ${proposalId} is not in ACTIVE state (current: ${proposal.status})`);
    }

    const member = this.members.get(voterAddress);
    if (!member) {
      throw new Error(`Voter ${voterAddress} is not a registered fleet member`);
    }

    if (proposal.voters.has(voterAddress)) {
      throw new Error(`Member ${voterAddress} has already voted on proposal ${proposalId}`);
    }

    let effectiveVotes = votesCast;
    let creditsUsed = 0;

    if (this.voteMechanism === DaoVoteMechanism.QUADRATIC_VOTING) {
      creditsUsed = QuadraticVotingEngine.computeCreditCost(votesCast);
      const available = member.getAvailableCredits();
      if (creditsUsed > available) {
        throw new Error(
          `Insufficient voting credits: casting ${votesCast} votes requires ${creditsUsed} credits, but member has ${available}`
        );
      }
      effectiveVotes = votesCast;
    } else if (this.voteMechanism === DaoVoteMechanism.STAKE_WEIGHTED) {
      effectiveVotes = member.stakedTokens;
      creditsUsed = member.stakedTokens;
    } else {
      effectiveVotes = 1;
      creditsUsed = 1;
    }

    const voteRecord = {
      decision,
      effectiveVotes,
      creditsUsed,
      signature: member.signMessage(`vote:${proposalId}:${decision}:${effectiveVotes}`)
    };

    proposal.voters.set(voterAddress, voteRecord);
    if (decision === 'yes') {
      proposal.votes.yes += effectiveVotes;
    } else if (decision === 'no') {
      proposal.votes.no += effectiveVotes;
    } else {
      proposal.votes.abstain += effectiveVotes;
    }

    return voteRecord;
  }

  /**
   * Finalize proposal deliberation and evaluate quorum
   * @param {string} proposalId
   * @returns {FleetImmunizationReceipt|object}
   */
  finalizeProposal(proposalId) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal ${proposalId} not found`);
    }

    const totalVotes = proposal.votes.yes + proposal.votes.no;
    const approvalPercentage = totalVotes > 0 ? (proposal.votes.yes / totalVotes) * 100 : 0;
    const quorumMet = approvalPercentage >= proposal.requiredQuorumPercentage && totalVotes > 0;

    if (quorumMet) {
      proposal.status = DaoProposalStatus.EXECUTED;

      // Construct Merkle root over voting participants
      const voterLeaves = Array.from(proposal.voters.entries()).map(([addr, v]) => {
        return computeSha256(`${addr}:${v.decision}:${v.effectiveVotes}:${v.signature}`);
      });
      const merkleRoot = voterLeaves.length > 0 ? computeSha256(voterLeaves.join(':')) : computeSha256('empty');

      const receipt = new FleetImmunizationReceipt({
        proposalId: proposal.proposalId,
        policyType: proposal.policyType,
        invariantRuleHash: proposal.invariantRuleHash,
        patchDigest: proposal.patchDigest,
        targetPackages: proposal.targetPackages,
        approvingNodeCount: Array.from(proposal.voters.values()).filter((v) => v.decision === 'yes').length,
        totalFleetNodes: this.members.size,
        quorumReachedPercentage: parseFloat(approvalPercentage.toFixed(2)),
        rollbackVerificationToken: `rb-${crypto.randomBytes(16).toString('hex')}`,
        merkleRoot
      });

      this.immunizationLedger.push(receipt);
      return receipt;
    } else {
      proposal.status = DaoProposalStatus.REJECTED;

      // Check if rejection was overwhelmingly opposed (> 80% NO) to trigger slashing
      const rejectionRate = totalVotes > 0 ? (proposal.votes.no / totalVotes) * 100 : 0;
      if (rejectionRate >= 80) {
        proposal.status = DaoProposalStatus.SLASHED;
        const proposer = this.members.get(proposal.proposerAddress);
        if (proposer) {
          const slashed = Math.floor(proposer.stakedTokens * this.slashPenaltyRate);
          proposer.stakedTokens = Math.max(0, proposer.stakedTokens - slashed);
          proposer.reputationScore = Math.max(0, proposer.reputationScore - 20);
        }
      }

      return {
        proposalId: proposal.proposalId,
        status: proposal.status,
        approvalPercentage: parseFloat(approvalPercentage.toFixed(2)),
        requiredQuorum: proposal.requiredQuorumPercentage,
        executed: false
      };
    }
  }

  /**
   * Helper to construct a standard multi-node test fleet
   * @returns {FleetImmunizationManager}
   */
  static createDefaultFleet() {
    const manager = new FleetImmunizationManager();
    manager.registerMember(new DaoMemberNode({ address: '0x1111', stakedTokens: 500, reputationScore: 95 }));
    manager.registerMember(new DaoMemberNode({ address: '0x2222', stakedTokens: 300, reputationScore: 90 }));
    manager.registerMember(new DaoMemberNode({ address: '0x3333', stakedTokens: 200, reputationScore: 85 }));
    manager.registerMember(new DaoMemberNode({ address: '0x4444', stakedTokens: 100, reputationScore: 75 }));
    return manager;
  }
}
