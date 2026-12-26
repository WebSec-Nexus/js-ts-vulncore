// Role: Autonomous Decentralized Security Cyber-Range & Multi-Swarm Red/Blue Simulation
// Flow: Virtualized Range Topology -> Multi-Swarm Attack/Defense Campaigns -> Automated Patch & Remediate -> CyberRangeSimulationReceipt
// Invariant: Zero external runtime dependencies; pure ESM; deterministic battle metrics & SHA-256 cryptographic attestation

import crypto from 'node:crypto';

/**
 * Cyber-range network isolation zones
 */
export const RangeZone = Object.freeze({
  DMZ: 'DMZ',
  INTERNAL_SERVICES: 'INTERNAL_SERVICES',
  SECURE_VAULT: 'SECURE_VAULT',
  ISOLATED_EDGE: 'ISOLATED_EDGE'
});

/**
 * Cyber-range node types
 */
export const RangeNodeType = Object.freeze({
  API_GATEWAY: 'API_GATEWAY',
  AUTH_SERVICE: 'AUTH_SERVICE',
  PAYMENT_PROCESSOR: 'PAYMENT_PROCESSOR',
  DATABASE: 'DATABASE',
  EDGE_WORKER: 'EDGE_WORKER'
});

/**
 * Swarm role classification
 */
export const SwarmFaction = Object.freeze({
  RED_SWARM: 'RED_SWARM',
  BLUE_SWARM: 'BLUE_SWARM'
});

/**
 * SHA-256 helper
 */
export function computeSha256(data) {
  const payload = typeof data === 'string' ? data : JSON.stringify(data);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Virtualized network node in the cyber-range
 */
export class RangeNode {
  /**
   * @param {object} params
   * @param {string} params.nodeId
   * @param {string} params.zone
   * @param {string} params.nodeType
   * @param {string} [params.ipAddress]
   * @param {string[]} [params.vulnerabilities] List of CWE or rule IDs
   */
  constructor({
    nodeId,
    zone = RangeZone.INTERNAL_SERVICES,
    nodeType = RangeNodeType.API_GATEWAY,
    ipAddress = '10.0.0.1',
    vulnerabilities = []
  }) {
    this.nodeId = String(nodeId);
    this.zone = zone;
    this.nodeType = nodeType;
    this.ipAddress = String(ipAddress);
    this.vulnerabilities = new Set(vulnerabilities);
    this.activePatches = new Map();
    this.breachHistory = [];
  }

  /**
   * Test whether a vulnerability is currently active and unpatched
   */
  hasUnpatchedVulnerability(vulnId) {
    return this.vulnerabilities.has(vulnId) && !this.activePatches.has(vulnId);
  }

  /**
   * Apply defensive patch to this node
   */
  applyPatch(vulnId, patchDiff) {
    this.activePatches.set(vulnId, {
      patchDiff,
      appliedAt: Date.now()
    });
  }

  /**
   * Revert a patch (for dynamic red team testing)
   */
  revertPatch(vulnId) {
    this.activePatches.delete(vulnId);
  }
}

/**
 * Adversarial Red Swarm Agent
 */
export class RedSwarmAgent {
  /**
   * @param {object} params
   * @param {string} params.agentId
   * @param {string} [params.attackTechnique='PROTOTYPE_POLLUTION_INJECTION']
   * @param {string} [params.targetCwe='CWE-1321']
   */
  constructor({
    agentId,
    attackTechnique = 'PROTOTYPE_POLLUTION_INJECTION',
    targetCwe = 'CWE-1321'
  }) {
    this.agentId = String(agentId);
    this.faction = SwarmFaction.RED_SWARM;
    this.attackTechnique = attackTechnique;
    this.targetCwe = targetCwe;
    this.attackLog = [];
  }

  /**
   * Execute simulated adversarial attack against a target node
   * @param {RangeNode} targetNode
   * @returns {{ success: boolean, vulnId: string, payload: string, timestamp: number }}
   */
  attack(targetNode) {
    const isVulnerable = targetNode.hasUnpatchedVulnerability(this.targetCwe);
    const attackRecord = {
      agentId: this.agentId,
      targetNodeId: targetNode.nodeId,
      vulnId: this.targetCwe,
      technique: this.attackTechnique,
      success: isVulnerable,
      payload: `EXPLOIT_PAYLOAD_${this.targetCwe}_${crypto.randomBytes(4).toString('hex')}`,
      timestamp: Date.now()
    };
    this.attackLog.push(attackRecord);
    if (isVulnerable) {
      targetNode.breachHistory.push(attackRecord);
    }
    return attackRecord;
  }
}

/**
 * Defensive Blue Swarm Agent
 */
export class BlueSwarmAgent {
  /**
   * @param {object} params
   * @param {string} params.agentId
   * @param {string} [params.defenseStrategy='AUTOMATED_AST_DIFF_SYNTHESIS']
   */
  constructor({
    agentId,
    defenseStrategy = 'AUTOMATED_AST_DIFF_SYNTHESIS'
  }) {
    this.agentId = String(agentId);
    this.faction = SwarmFaction.BLUE_SWARM;
    this.defenseStrategy = defenseStrategy;
    this.remediationLog = [];
  }

  /**
   * Analyze attack telemetry and deploy defensive micro-patch
   * @param {RangeNode} targetNode
   * @param {string} vulnId
   * @returns {{ remediated: boolean, vulnId: string, patchId: string, timestamp: number }}
   */
  remediate(targetNode, vulnId) {
    const patchId = `PATCH-${vulnId}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const patchDiff = `--- a/${targetNode.nodeId}.js\n+++ b/${targetNode.nodeId}.js\n+// Remediated by Blue Swarm ${this.agentId}\n- vulnerableCall();\n+ safeSanitizedCall();`;

    targetNode.applyPatch(vulnId, patchDiff);

    const remediationRecord = {
      agentId: this.agentId,
      targetNodeId: targetNode.nodeId,
      vulnId,
      patchId,
      remediated: true,
      timestamp: Date.now()
    };

    this.remediationLog.push(remediationRecord);
    return remediationRecord;
  }
}

/**
 * Cyber-Range Simulation Telemetry Receipt
 */
export class CyberRangeSimulationReceipt {
  constructor({
    receiptId,
    roundsExecuted,
    nodeCount,
    redAgentCount,
    blueAgentCount,
    totalAttacksAttempted,
    initialBreachesDetected,
    attacksRemediated,
    finalUnmitigatedBreaches,
    defenseSuccessRatePercentage,
    systemIntegrityPreserved,
    topologyDigest,
    timestamp,
    receiptHash
  }) {
    this.receiptId = receiptId;
    this.roundsExecuted = roundsExecuted;
    this.nodeCount = nodeCount;
    this.redAgentCount = redAgentCount;
    this.blueAgentCount = blueAgentCount;
    this.totalAttacksAttempted = totalAttacksAttempted;
    this.initialBreachesDetected = initialBreachesDetected;
    this.attacksRemediated = attacksRemediated;
    this.finalUnmitigatedBreaches = finalUnmitigatedBreaches;
    this.defenseSuccessRatePercentage = Number(defenseSuccessRatePercentage);
    this.systemIntegrityPreserved = Boolean(systemIntegrityPreserved);
    this.topologyDigest = topologyDigest;
    this.timestamp = timestamp || new Date().toISOString();
    this.receiptHash = receiptHash || this.computeHash();
  }

  computeHash() {
    return computeSha256({
      receiptId: this.receiptId,
      roundsExecuted: this.roundsExecuted,
      nodeCount: this.nodeCount,
      redAgentCount: this.redAgentCount,
      blueAgentCount: this.blueAgentCount,
      totalAttacksAttempted: this.totalAttacksAttempted,
      initialBreachesDetected: this.initialBreachesDetected,
      attacksRemediated: this.attacksRemediated,
      finalUnmitigatedBreaches: this.finalUnmitigatedBreaches,
      defenseSuccessRatePercentage: this.defenseSuccessRatePercentage,
      systemIntegrityPreserved: this.systemIntegrityPreserved,
      topologyDigest: this.topologyDigest,
      timestamp: this.timestamp
    });
  }

  static verify(receipt) {
    if (!receipt || typeof receipt !== 'object') return false;
    const instance = new CyberRangeSimulationReceipt({
      ...receipt,
      receiptHash: undefined
    });
    return instance.computeHash() === receipt.receiptHash;
  }

  toJSON() {
    return {
      receiptId: this.receiptId,
      roundsExecuted: this.roundsExecuted,
      nodeCount: this.nodeCount,
      redAgentCount: this.redAgentCount,
      blueAgentCount: this.blueAgentCount,
      totalAttacksAttempted: this.totalAttacksAttempted,
      initialBreachesDetected: this.initialBreachesDetected,
      attacksRemediated: this.attacksRemediated,
      finalUnmitigatedBreaches: this.finalUnmitigatedBreaches,
      defenseSuccessRatePercentage: this.defenseSuccessRatePercentage,
      systemIntegrityPreserved: this.systemIntegrityPreserved,
      topologyDigest: this.topologyDigest,
      timestamp: this.timestamp,
      receiptHash: this.receiptHash
    };
  }
}

/**
 * Autonomous Cyber-Range Simulator & Multi-Swarm Coordinator
 */
export class CyberRangeSimulator {
  /**
   * @param {object} [options={}]
   */
  constructor(options = {}) {
    /** @type {Map<string, RangeNode>} */
    this.nodes = new Map();

    /** @type {RedSwarmAgent[]} */
    this.redAgents = [];

    /** @type {BlueSwarmAgent[]} */
    this.blueAgents = [];

    this.simulationResults = null;
  }

  /**
   * Register a node in the range topology
   */
  addNode(nodeConfig) {
    const node = nodeConfig instanceof RangeNode ? nodeConfig : new RangeNode(nodeConfig);
    this.nodes.set(node.nodeId, node);
    return node;
  }

  /**
   * Register an adversarial Red Swarm agent
   */
  addRedAgent(agentConfig) {
    const agent = agentConfig instanceof RedSwarmAgent ? agentConfig : new RedSwarmAgent(agentConfig);
    this.redAgents.push(agent);
    return agent;
  }

  /**
   * Register a defensive Blue Swarm agent
   */
  addBlueAgent(agentConfig) {
    const agent = agentConfig instanceof BlueSwarmAgent ? agentConfig : new BlueSwarmAgent(agentConfig);
    this.blueAgents.push(agent);
    return agent;
  }

  /**
   * Initialize standard multi-tier enterprise range topology
   */
  initializeDefaultTopology() {
    this.addNode({
      nodeId: 'gateway-ingress-01',
      zone: RangeZone.DMZ,
      nodeType: RangeNodeType.API_GATEWAY,
      ipAddress: '10.0.1.1',
      vulnerabilities: ['CWE-79', 'CWE-918'] // XSS, SSRF
    });

    this.addNode({
      nodeId: 'auth-service-01',
      zone: RangeZone.INTERNAL_SERVICES,
      nodeType: RangeNodeType.AUTH_SERVICE,
      ipAddress: '10.0.2.1',
      vulnerabilities: ['CWE-1321', 'CWE-362'] // Prototype Pollution, Race condition
    });

    this.addNode({
      nodeId: 'payment-vault-01',
      zone: RangeZone.SECURE_VAULT,
      nodeType: RangeNodeType.PAYMENT_PROCESSOR,
      ipAddress: '10.0.3.1',
      vulnerabilities: ['CWE-89'] // SQLi
    });

    this.addNode({
      nodeId: 'edge-worker-cache-01',
      zone: RangeZone.ISOLATED_EDGE,
      nodeType: RangeNodeType.EDGE_WORKER,
      ipAddress: '10.0.4.1',
      vulnerabilities: ['CWE-78'] // Command injection
    });

    // Default Red Swarm
    this.addRedAgent({ agentId: 'red-operator-alpha', targetCwe: 'CWE-1321' });
    this.addRedAgent({ agentId: 'red-operator-beta', targetCwe: 'CWE-79' });
    this.addRedAgent({ agentId: 'red-operator-gamma', targetCwe: 'CWE-89' });

    // Default Blue Swarm
    this.addBlueAgent({ agentId: 'blue-sentinel-01' });
    this.addBlueAgent({ agentId: 'blue-sentinel-02' });

    return this;
  }

  /**
   * Compute deterministic digest of current range topology
   */
  computeTopologyDigest() {
    const nodeSummary = Array.from(this.nodes.values()).map((n) => ({
      id: n.nodeId,
      zone: n.zone,
      type: n.nodeType,
      vulns: Array.from(n.vulnerabilities).sort()
    }));
    return computeSha256(nodeSummary);
  }

  /**
   * Run simulation battle rounds between Red Swarm and Blue Swarm
   * @param {number} [rounds=3]
   * @returns {CyberRangeSimulationReceipt}
   */
  runSimulation(rounds = 3) {
    let totalAttacks = 0;
    let initialBreaches = 0;
    let remediations = 0;

    for (let r = 1; r <= rounds; r++) {
      // 1. Red Swarm Phase: Attack every node in the topology
      for (const redAgent of this.redAgents) {
        for (const [nodeId, node] of this.nodes.entries()) {
          totalAttacks++;
          const attackResult = redAgent.attack(node);
          if (attackResult.success) {
            initialBreaches++;

            // 2. Blue Swarm Phase: Detect breach and deploy countermeasure immediately
            if (this.blueAgents.length > 0) {
              const blueAgent = this.blueAgents[remediations % this.blueAgents.length];
              const remResult = blueAgent.remediate(node, attackResult.vulnId);
              if (remResult.remediated) {
                remediations++;
              }
            }
          }
        }
      }
    }

    // 3. Blue Swarm Proactive Fleet Immunization: Sweep and patch all latent vulnerabilities
    if (this.blueAgents.length > 0) {
      for (const [nodeId, node] of this.nodes.entries()) {
        for (const vuln of node.vulnerabilities) {
          if (node.hasUnpatchedVulnerability(vuln)) {
            const blueAgent = this.blueAgents[remediations % this.blueAgents.length];
            blueAgent.remediate(node, vuln);
            remediations++;
          }
        }
      }
    }

    // 4. Post-Battle Verification Phase: Re-verify all nodes
    let finalUnmitigated = 0;
    for (const [nodeId, node] of this.nodes.entries()) {
      for (const vuln of node.vulnerabilities) {
        if (node.hasUnpatchedVulnerability(vuln)) {
          finalUnmitigated++;
        }
      }
    }

    const defenseSuccessRatePercentage =
      initialBreaches > 0
        ? Math.min(100.0, Number((((initialBreaches - finalUnmitigated) / initialBreaches) * 100).toFixed(2)))
        : 100.0;

    const systemIntegrityPreserved = finalUnmitigated === 0;

    const receiptId = `RANGE-RECEIPT-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

    const receipt = new CyberRangeSimulationReceipt({
      receiptId,
      roundsExecuted: rounds,
      nodeCount: this.nodes.size,
      redAgentCount: this.redAgents.length,
      blueAgentCount: this.blueAgents.length,
      totalAttacksAttempted: totalAttacks,
      initialBreachesDetected: initialBreaches,
      attacksRemediated: remediations,
      finalUnmitigatedBreaches: finalUnmitigated,
      defenseSuccessRatePercentage,
      systemIntegrityPreserved,
      topologyDigest: this.computeTopologyDigest()
    });

    this.simulationResults = receipt;
    return receipt;
  }
}
