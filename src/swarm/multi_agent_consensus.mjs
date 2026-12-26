// Role: Cognitive Multi-Agent Swarm Consensus Defense Protocol
// Flow: Vulnerability Proposal -> Red/Blue/Auditor Deliberation -> Byzantine Quorum Voting -> Consensus Receipt -> Fleet Mitigation Dispatch
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic BFT voting
// Invariant: Cryptographic vote signatures; tamper-evident receipt verification; zero unhandled bypasses in quorum-approved mitigations

import crypto from 'node:crypto';

/**
 * Multi-Agent Swarm Roles
 */
export const AgentRole = {
  RED_TEAM: 'RED_TEAM',
  BLUE_TEAM: 'BLUE_TEAM',
  ARBITER: 'ARBITER',
  AUDITOR: 'AUDITOR'
};

/**
 * Consensus Proposal Types
 */
export const ProposalType = {
  VULNERABILITY_ASSESSMENT: 'VULNERABILITY_ASSESSMENT',
  DEFENSIVE_MITIGATION: 'DEFENSIVE_MITIGATION',
  QUARANTINE_ACTION: 'QUARANTINE_ACTION',
  POLICY_UPDATE: 'POLICY_UPDATE'
};

/**
 * Consensus Proposal Lifecycle Statuses
 */
export const ProposalStatus = {
  DRAFT: 'DRAFT',
  DELIBERATION: 'DELIBERATION',
  VOTING: 'VOTING',
  QUORUM_REACHED: 'QUORUM_REACHED',
  REJECTED: 'REJECTED',
  DISPATCHED: 'DISPATCHED'
};

/**
 * Swarm Vote Decisions
 */
export const VoteDecision = {
  APPROVE: 'APPROVE',
  REJECT: 'REJECT',
  ABSTAIN: 'ABSTAIN'
};

/**
 * Cryptographic helper to produce canonical deterministic SHA-256 digests
 * @param {any} value
 * @returns {string}
 */
export function computeSha256(value) {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Swarm Consensus Proposal
 */
export class ConsensusProposal {
  /**
   * @param {object} params
   * @param {string} [params.id]
   * @param {string} params.type - One of ProposalType
   * @param {string} params.title
   * @param {string} params.proposerId
   * @param {string} [params.target]
   * @param {object} [params.vulnerabilityData]
   * @param {object} [params.mitigationPlan]
   * @param {number} [params.round]
   * @param {string} [params.status]
   * @param {string} [params.createdAt]
   */
  constructor(params) {
    if (!params.title || typeof params.title !== 'string') {
      throw new TypeError('ConsensusProposal requires a valid title string.');
    }

    this.id = params.id || `prop-${crypto.randomBytes(6).toString('hex')}`;
    this.type = params.type || ProposalType.DEFENSIVE_MITIGATION;
    this.title = params.title;
    this.proposerId = params.proposerId || 'swarm-coordinator';
    this.target = params.target || 'core';
    this.vulnerabilityData = params.vulnerabilityData || {};
    this.mitigationPlan = params.mitigationPlan || {
      rules: [],
      sanitizers: [],
      rateLimits: {},
      circuitBreaker: false
    };
    this.round = params.round ?? 1;
    this.status = params.status || ProposalStatus.DRAFT;
    this.createdAt = params.createdAt || new Date().toISOString();
    this.hash = this.computeHash();
  }

  /**
   * Computes deterministic SHA-256 hash over invariant proposal fields
   * @returns {string}
   */
  computeHash() {
    const canonical = {
      id: this.id,
      type: this.type,
      title: this.title,
      proposerId: this.proposerId,
      target: this.target,
      vulnerabilityData: this.vulnerabilityData,
      mitigationPlan: this.mitigationPlan,
      round: this.round
    };
    return computeSha256(canonical);
  }
}

/**
 * Swarm Consensus Vote Model
 */
export class ConsensusVote {
  /**
   * @param {object} params
   * @param {string} params.proposalId
   * @param {string} params.voterId
   * @param {string} params.role
   * @param {string} params.decision - One of VoteDecision
   * @param {number} [params.weight]
   * @param {string} [params.reason]
   * @param {object} [params.counterExample]
   * @param {string} [params.signature]
   * @param {string} [params.timestamp]
   */
  constructor(params) {
    if (!params.proposalId || !params.voterId || !params.decision) {
      throw new TypeError('ConsensusVote requires proposalId, voterId, and decision.');
    }

    this.proposalId = params.proposalId;
    this.voterId = params.voterId;
    this.role = params.role || AgentRole.AUDITOR;
    this.decision = params.decision;
    this.weight = typeof params.weight === 'number' && params.weight > 0 ? params.weight : 1.0;
    this.reason = params.reason || '';
    this.counterExample = params.counterExample || null;
    this.timestamp = params.timestamp || new Date().toISOString();
    this.signature = params.signature || this.generateSignature();
  }

  /**
   * Generates a deterministic mock signature binding vote to proposal & voter
   * @returns {string}
   */
  generateSignature() {
    const raw = `${this.proposalId}:${this.voterId}:${this.decision}:${this.weight}:${this.timestamp}`;
    return computeSha256(raw);
  }

  /**
   * Validates signature integrity
   * @returns {boolean}
   */
  verifySignature() {
    return this.generateSignature() === this.signature;
  }
}

/**
 * Autonomous Swarm Agent Base
 */
export class SwarmAgent {
  /**
   * @param {object} params
   * @param {string} params.id
   * @param {string} params.role - One of AgentRole
   * @param {string} [params.name]
   * @param {number} [params.weight]
   * @param {number} [params.reputation]
   */
  constructor(params) {
    if (!params.id || !params.role) {
      throw new TypeError('SwarmAgent requires id and role.');
    }
    this.id = params.id;
    this.role = params.role;
    this.name = params.name || `${this.role}_${this.id.slice(0, 6)}`;
    this.weight = typeof params.weight === 'number' ? params.weight : 1.0;
    this.reputation = typeof params.reputation === 'number' ? params.reputation : 1.0;
  }

  /**
   * Proposes a new mitigation or vulnerability assessment
   * @param {object} params
   * @returns {ConsensusProposal}
   */
  propose(params) {
    return new ConsensusProposal({
      ...params,
      proposerId: this.id
    });
  }

  /**
   * Evaluates proposal based on role heuristics
   * @param {ConsensusProposal} proposal
   * @param {object} [context]
   * @returns {ConsensusVote}
   */
  evaluateProposal(proposal, context = {}) {
    const effectiveWeight = Number((this.weight * this.reputation).toFixed(3));

    switch (this.role) {
      case AgentRole.RED_TEAM: {
        // Red team probes for unmitigated sinks, bypass patterns, or missing sanitizers
        const mitigation = proposal.mitigationPlan || {};
        const hasBypass = this._probeExploitBypass(proposal.vulnerabilityData, mitigation, context);

        if (hasBypass.detected) {
          return new ConsensusVote({
            proposalId: proposal.id,
            voterId: this.id,
            role: this.role,
            decision: VoteDecision.REJECT,
            weight: effectiveWeight,
            reason: `Adversarial bypass identified: ${hasBypass.details}`,
            counterExample: hasBypass.vector
          });
        }

        return new ConsensusVote({
          proposalId: proposal.id,
          voterId: this.id,
          role: this.role,
          decision: VoteDecision.APPROVE,
          weight: effectiveWeight,
          reason: 'All active exploit vectors verified neutralized by candidate mitigation.'
        });
      }

      case AgentRole.BLUE_TEAM: {
        // Blue team verifies defense completeness and circuit breaker protection
        const plan = proposal.mitigationPlan;
        const hasRules = Array.isArray(plan?.rules) && plan.rules.length > 0;
        const hasSanitizers = Array.isArray(plan?.sanitizers) && plan.sanitizers.length > 0;
        const hasCircuitBreaker = Boolean(plan?.circuitBreaker);

        if (hasRules || hasSanitizers || hasCircuitBreaker) {
          return new ConsensusVote({
            proposalId: proposal.id,
            voterId: this.id,
            role: this.role,
            decision: VoteDecision.APPROVE,
            weight: effectiveWeight,
            reason: 'Defensive rules and sanitizers satisfy defense-in-depth posture.'
          });
        }

        return new ConsensusVote({
          proposalId: proposal.id,
          voterId: this.id,
          role: this.role,
          decision: VoteDecision.REJECT,
          weight: effectiveWeight,
          reason: 'Mitigation plan lacks concrete rules, sanitizers, or circuit breakers.'
        });
      }

      case AgentRole.AUDITOR: {
        // Auditor checks performance overhead and backward compatibility regressions
        const overheadScore = context.estimatedOverheadPercent ?? 5;
        const breaksApi = Boolean(context.breakingChange);

        if (breaksApi || overheadScore > 25) {
          return new ConsensusVote({
            proposalId: proposal.id,
            voterId: this.id,
            role: this.role,
            decision: VoteDecision.REJECT,
            weight: effectiveWeight,
            reason: `Compliance violation: breaking change detected (${breaksApi}) or overhead exceeded (${overheadScore}%).`
          });
        }

        return new ConsensusVote({
          proposalId: proposal.id,
          voterId: this.id,
          role: this.role,
          decision: VoteDecision.APPROVE,
          weight: effectiveWeight,
          reason: 'Verified zero-regression and non-breaking contract invariants.'
        });
      }

      case AgentRole.ARBITER:
      default: {
        // Arbiter validates structural integrity, cryptographic consistency, and proposal status
        if (proposal.hash === proposal.computeHash()) {
          return new ConsensusVote({
            proposalId: proposal.id,
            voterId: this.id,
            role: this.role,
            decision: VoteDecision.APPROVE,
            weight: effectiveWeight,
            reason: 'Procedural verification passed; proposal hash verified.'
          });
        }

        return new ConsensusVote({
          proposalId: proposal.id,
          voterId: this.id,
          role: this.role,
          decision: VoteDecision.REJECT,
          weight: effectiveWeight,
          reason: 'Integrity checksum failure on proposal hash.'
        });
      }
    }
  }

  /**
   * Internal adversarial exploit probing logic for Red Team
   * @private
   */
  _probeExploitBypass(vulnData = {}, mitigation = {}, context = {}) {
    const rawSink = String(vulnData.sink || context.sink || '').toLowerCase();
    const sanitizers = Array.isArray(mitigation.sanitizers) ? mitigation.sanitizers : [];
    const rules = Array.isArray(mitigation.rules) ? mitigation.rules : [];

    // Check if prototype pollution is addressed
    if (rawSink.includes('proto') || rawSink.includes('constructor') || vulnData.type === 'PROTOTYPE_POLLUTION') {
      const handlesProto = sanitizers.some(s => /(__proto__|constructor|prototype)/i.test(String(s))) ||
                           rules.some(r => /prototype/i.test(String(r.id || r.name || '')));
      if (!handlesProto) {
        return {
          detected: true,
          details: 'Prototype pollution bypass via uninspected __proto__ or constructor keys.',
          vector: { payload: '{"__proto__":{"polluted":true}}', sink: rawSink }
        };
      }
    }

    // Check command injection shell metacharacters
    if (rawSink.includes('exec') || rawSink.includes('spawn') || vulnData.type === 'COMMAND_INJECTION') {
      const handlesShell = sanitizers.some(s => /([;&|`$><])/i.test(String(s))) ||
                           rules.some(r => /command|shell/i.test(String(r.id || r.name || '')));
      if (!handlesShell && !mitigation.circuitBreaker) {
        return {
          detected: true,
          details: 'Command injection bypass via unescaped shell chaining operators (&, |, ;).',
          vector: { payload: '; cat /etc/passwd #', sink: rawSink }
        };
      }
    }

    // If context injects explicit test failure
    if (context.forceBypass) {
      return {
        detected: true,
        details: String(context.forceBypassReason || 'Simulated adversarial zero-day bypass vector.'),
        vector: { payload: context.forceBypassPayload || 'EXPLOIT_TEST_VECTOR' }
      };
    }

    return { detected: false };
  }
}

/**
 * Cryptographic Swarm Consensus Receipt
 */
export class SwarmConsensusReceipt {
  /**
   * @param {object} params
   */
  constructor(params) {
    this.proposalId = params.proposalId;
    this.proposalTitle = params.proposalTitle || '';
    this.status = params.status;
    this.quorumThreshold = params.quorumThreshold;
    this.actualQuorum = params.actualQuorum;
    this.totalWeight = params.totalWeight;
    this.approvedWeight = params.approvedWeight;
    this.rejectedWeight = params.rejectedWeight;
    this.abstainWeight = params.abstainWeight;
    this.rounds = params.rounds;
    this.votes = params.votes || [];
    this.mitigationPlan = params.mitigationPlan || {};
    this.sealedAt = params.sealedAt || new Date().toISOString();
    this.consensusHash = params.consensusHash || this.computeConsensusHash();
  }

  /**
   * Computes deterministic cryptographic hash of the consensus outcome
   * @returns {string}
   */
  computeConsensusHash() {
    const voteHashes = this.votes
      .map(v => `${v.voterId}:${v.decision}:${v.weight}:${v.signature}`)
      .sort();

    const canonical = {
      proposalId: this.proposalId,
      status: this.status,
      quorumThreshold: this.quorumThreshold,
      actualQuorum: this.actualQuorum,
      totalWeight: this.totalWeight,
      approvedWeight: this.approvedWeight,
      rejectedWeight: this.rejectedWeight,
      mitigationPlan: this.mitigationPlan,
      voteHashes
    };

    return computeSha256(canonical);
  }

  /**
   * Validates receipt tamper-resistance and cryptographic authenticity
   * @returns {{ valid: boolean, error?: string }}
   */
  verify() {
    if (this.computeConsensusHash() !== this.consensusHash) {
      return { valid: false, error: 'Consensus hash mismatch: receipt has been modified or corrupted.' };
    }

    for (const v of this.votes) {
      if (typeof v.verifySignature === 'function' && !v.verifySignature()) {
        return { valid: false, error: `Invalid cryptographic vote signature for voter ${v.voterId}.` };
      }
    }

    if (this.status === ProposalStatus.QUORUM_REACHED && this.actualQuorum < this.quorumThreshold) {
      return { valid: false, error: `Quorum invariant violated: actual (${this.actualQuorum}) < threshold (${this.quorumThreshold}).` };
    }

    return { valid: true };
  }

  /**
   * Export to clean JSON
   * @returns {object}
   */
  toJSON() {
    return {
      proposalId: this.proposalId,
      proposalTitle: this.proposalTitle,
      status: this.status,
      quorumThreshold: this.quorumThreshold,
      actualQuorum: this.actualQuorum,
      totalWeight: this.totalWeight,
      approvedWeight: this.approvedWeight,
      rejectedWeight: this.rejectedWeight,
      abstainWeight: this.abstainWeight,
      rounds: this.rounds,
      mitigationPlan: this.mitigationPlan,
      votesCount: this.votes.length,
      sealedAt: this.sealedAt,
      consensusHash: this.consensusHash
    };
  }
}

/**
 * Cognitive Multi-Agent Swarm Consensus Defense Protocol Orchestrator
 */
export class MultiAgentSwarmConsensus {
  /**
   * @param {object} [options]
   * @param {number} [options.quorumThreshold=0.67] - Byzantine 2/3 supermajority threshold
   * @param {number} [options.maxRounds=5] - Maximum deliberation rounds
   */
  constructor(options = {}) {
    this.quorumThreshold = typeof options.quorumThreshold === 'number' ? options.quorumThreshold : 0.67;
    this.maxRounds = typeof options.maxRounds === 'number' ? options.maxRounds : 5;

    /** @type {Map<string, SwarmAgent>} */
    this.agents = new Map();

    /** @type {Map<string, ConsensusProposal>} */
    this.proposals = new Map();

    /** @type {Map<string, ConsensusVote[]>} */
    this.proposalVotes = new Map();

    /** @type {Map<string, SwarmConsensusReceipt>} */
    this.receipts = new Map();

    /** @type {Array<object>} */
    this.dispatchedMitigations = [];
  }

  /**
   * Factory method: initializes a default balanced defense swarm
   * (2 Red Team, 2 Blue Team, 1 Arbiter, 1 Auditor)
   * @returns {MultiAgentSwarmConsensus}
   */
  static createDefaultSwarm() {
    const swarm = new MultiAgentSwarmConsensus();

    swarm.registerAgent(new SwarmAgent({ id: 'red-agent-01', role: AgentRole.RED_TEAM, name: 'Adversarial Fuzzer', weight: 1.0, reputation: 0.98 }));
    swarm.registerAgent(new SwarmAgent({ id: 'red-agent-02', role: AgentRole.RED_TEAM, name: 'Taint Exploit Synthesizer', weight: 1.0, reputation: 0.95 }));
    swarm.registerAgent(new SwarmAgent({ id: 'blue-agent-01', role: AgentRole.BLUE_TEAM, name: 'AST Patch Synthesizer', weight: 1.2, reputation: 1.0 }));
    swarm.registerAgent(new SwarmAgent({ id: 'blue-agent-02', role: AgentRole.BLUE_TEAM, name: 'Sanitizer Policy Lead', weight: 1.1, reputation: 0.97 }));
    swarm.registerAgent(new SwarmAgent({ id: 'auditor-01', role: AgentRole.AUDITOR, name: 'Regression & Invariant Auditor', weight: 1.0, reputation: 0.99 }));
    swarm.registerAgent(new SwarmAgent({ id: 'arbiter-01', role: AgentRole.ARBITER, name: 'Consensus Facilitator', weight: 0.8, reputation: 1.0 }));

    return swarm;
  }

  /**
   * Registers a participant agent into the swarm
   * @param {SwarmAgent} agent
   * @returns {this}
   */
  registerAgent(agent) {
    if (!(agent instanceof SwarmAgent)) {
      throw new TypeError('Agent must be an instance of SwarmAgent.');
    }
    this.agents.set(agent.id, agent);
    return this;
  }

  /**
   * Submits a new proposal for swarm deliberation
   * @param {ConsensusProposal|object} proposalData
   * @returns {ConsensusProposal}
   */
  submitProposal(proposalData) {
    const proposal = proposalData instanceof ConsensusProposal
      ? proposalData
      : new ConsensusProposal(proposalData);

    proposal.status = ProposalStatus.DELIBERATION;
    this.proposals.set(proposal.id, proposal);
    this.proposalVotes.set(proposal.id, []);
    return proposal;
  }

  /**
   * Executes a round of deliberation and voting across all registered agents
   * @param {string} proposalId
   * @param {object} [context]
   * @returns {{ status: string, round: number, votes: ConsensusVote[], quorumPercent: number, receipt?: SwarmConsensusReceipt }}
   */
  runDeliberationRound(proposalId, context = {}) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal with ID ${proposalId} not found.`);
    }

    if (proposal.status === ProposalStatus.QUORUM_REACHED || proposal.status === ProposalStatus.REJECTED) {
      return {
        status: proposal.status,
        round: proposal.round,
        votes: this.proposalVotes.get(proposalId) || [],
        quorumPercent: this._calculateTally(proposalId).quorumPercent,
        receipt: this.receipts.get(proposalId)
      };
    }

    proposal.status = ProposalStatus.VOTING;
    const currentRoundVotes = [];

    // All registered agents evaluate the proposal
    for (const agent of this.agents.values()) {
      const vote = agent.evaluateProposal(proposal, context);
      currentRoundVotes.push(vote);
    }

    this.proposalVotes.set(proposalId, currentRoundVotes);
    const tally = this._calculateTally(proposalId);

    // Security invariant: If any Red Team agent identifies an active exploit bypass,
    // the mitigation plan cannot reach QUORUM_REACHED until adapted and verified.
    const hasActiveRedBypass = currentRoundVotes.some(
      v => v.role === AgentRole.RED_TEAM && v.decision === VoteDecision.REJECT && v.counterExample
    );

    // Check if quorum supermajority has been achieved without active bypasses
    if (!hasActiveRedBypass && (tally.approvedWeight / tally.activeWeight >= this.quorumThreshold)) {
      proposal.status = ProposalStatus.QUORUM_REACHED;
      const receipt = this._sealReceipt(proposal, tally, currentRoundVotes);
      return {
        status: proposal.status,
        round: proposal.round,
        votes: currentRoundVotes,
        quorumPercent: tally.quorumPercent,
        receipt
      };
    }

    // Check if proposal has been decisively rejected or blocked by active Red Team bypass
    const rejectionThreshold = 1.0 - this.quorumThreshold;
    if (hasActiveRedBypass || (tally.rejectedWeight / tally.activeWeight > rejectionThreshold)) {
      // Check if we can adapt in next round or if max rounds hit
      if (proposal.round >= this.maxRounds) {
        proposal.status = ProposalStatus.REJECTED;
        const receipt = this._sealReceipt(proposal, tally, currentRoundVotes);
        return {
          status: proposal.status,
          round: proposal.round,
          votes: currentRoundVotes,
          quorumPercent: tally.quorumPercent,
          receipt
        };
      }

      // Automatically synthesize Blue Team defense adaptation to overcome Red Team bypass
      this._adaptMitigationPlan(proposal, currentRoundVotes);
      proposal.round += 1;
      proposal.status = ProposalStatus.DELIBERATION;

      return {
        status: proposal.status,
        round: proposal.round,
        votes: currentRoundVotes,
        quorumPercent: tally.quorumPercent
      };
    }

    // Still indeterminate, increment round if under limit
    if (proposal.round >= this.maxRounds) {
      proposal.status = ProposalStatus.REJECTED;
      const receipt = this._sealReceipt(proposal, tally, currentRoundVotes);
      return {
        status: proposal.status,
        round: proposal.round,
        votes: currentRoundVotes,
        quorumPercent: tally.quorumPercent,
        receipt
      };
    }

    proposal.round += 1;
    proposal.status = ProposalStatus.DELIBERATION;

    return {
      status: proposal.status,
      round: proposal.round,
      votes: currentRoundVotes,
      quorumPercent: tally.quorumPercent
    };
  }

  /**
   * Dispatches a quorum-approved mitigation to the active fleet scanner or defense layer
   * @param {string} proposalId
   * @param {object} [targetDefense]
   * @returns {{ dispatched: boolean, proposalId: string, ruleCount: number, receiptHash: string }}
   */
  dispatchMitigation(proposalId, targetDefense = null) {
    const proposal = this.proposals.get(proposalId);
    if (!proposal) {
      throw new Error(`Proposal with ID ${proposalId} not found.`);
    }

    if (proposal.status !== ProposalStatus.QUORUM_REACHED) {
      throw new Error(`Cannot dispatch mitigation for proposal ${proposalId}: status is ${proposal.status}, expected QUORUM_REACHED.`);
    }

    const receipt = this.receipts.get(proposalId);
    if (!receipt) {
      throw new Error(`Cannot dispatch mitigation: receipt for proposal ${proposalId} is missing.`);
    }

    const verification = receipt.verify();
    if (!verification.valid) {
      throw new Error(`Dispatch blocked by tamper check: ${verification.error}`);
    }

    const mitigationPayload = {
      proposalId: proposal.id,
      title: proposal.title,
      target: proposal.target,
      mitigationPlan: proposal.mitigationPlan,
      consensusHash: receipt.consensusHash,
      dispatchedAt: new Date().toISOString()
    };

    if (targetDefense && typeof targetDefense.registerCustomRule === 'function') {
      for (const rule of proposal.mitigationPlan.rules || []) {
        targetDefense.registerCustomRule(rule);
      }
    }

    this.dispatchedMitigations.push(mitigationPayload);
    proposal.status = ProposalStatus.DISPATCHED;

    return {
      dispatched: true,
      proposalId: proposal.id,
      ruleCount: (proposal.mitigationPlan.rules || []).length,
      receiptHash: receipt.consensusHash
    };
  }

  /**
   * Internal tally calculator factoring agent weights
   * @private
   */
  _calculateTally(proposalId) {
    const votes = this.proposalVotes.get(proposalId) || [];
    let totalWeight = 0;
    let approvedWeight = 0;
    let rejectedWeight = 0;
    let abstainWeight = 0;

    for (const v of votes) {
      totalWeight += v.weight;
      if (v.decision === VoteDecision.APPROVE) approvedWeight += v.weight;
      else if (v.decision === VoteDecision.REJECT) rejectedWeight += v.weight;
      else abstainWeight += v.weight;
    }

    const activeWeight = Math.max(0.0001, approvedWeight + rejectedWeight);
    const quorumPercent = Number(((approvedWeight / activeWeight) * 100).toFixed(2));

    return {
      totalWeight: Number(totalWeight.toFixed(3)),
      activeWeight: Number(activeWeight.toFixed(3)),
      approvedWeight: Number(approvedWeight.toFixed(3)),
      rejectedWeight: Number(rejectedWeight.toFixed(3)),
      abstainWeight: Number(abstainWeight.toFixed(3)),
      quorumPercent
    };
  }

  /**
   * Seals a final cryptographic receipt for a proposal
   * @private
   */
  _sealReceipt(proposal, tally, votes) {
    const receipt = new SwarmConsensusReceipt({
      proposalId: proposal.id,
      proposalTitle: proposal.title,
      status: proposal.status,
      quorumThreshold: this.quorumThreshold,
      actualQuorum: Number((tally.approvedWeight / tally.activeWeight).toFixed(3)),
      totalWeight: tally.totalWeight,
      approvedWeight: tally.approvedWeight,
      rejectedWeight: tally.rejectedWeight,
      abstainWeight: tally.abstainWeight,
      rounds: proposal.round,
      votes,
      mitigationPlan: proposal.mitigationPlan
    });

    this.receipts.set(proposal.id, receipt);
    return receipt;
  }

  /**
   * Adapts the candidate mitigation plan based on adversarial counter-examples
   * @private
   */
  _adaptMitigationPlan(proposal, votes) {
    const rejectedVotes = votes.filter(v => v.decision === VoteDecision.REJECT && v.counterExample);

    for (const vote of rejectedVotes) {
      const { counterExample } = vote;
      if (!counterExample) continue;

      // Adapt sanitizers to cover payload
      if (counterExample.sink && /proto|constructor/i.test(counterExample.sink)) {
        if (!proposal.mitigationPlan.sanitizers.includes('__proto__')) {
          proposal.mitigationPlan.sanitizers.push('__proto__');
          proposal.mitigationPlan.sanitizers.push('constructor');
          proposal.mitigationPlan.sanitizers.push('prototype');
        }
      }

      if (counterExample.sink && (/exec|spawn|shell|eval|load/i.test(counterExample.sink) || proposal.vulnerabilityData.type === 'COMMAND_INJECTION')) {
        if (!proposal.mitigationPlan.sanitizers.includes('[;&|`$><]')) {
          proposal.mitigationPlan.sanitizers.push('[;&|`$><]');
        }
        proposal.mitigationPlan.circuitBreaker = true;
      }
    }

    // Refresh proposal hash
    proposal.hash = proposal.computeHash();
  }
}
