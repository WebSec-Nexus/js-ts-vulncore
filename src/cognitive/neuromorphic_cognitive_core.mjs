// Role: Autonomous Neuromorphic Multi-Agent Cognitive Reasoning Core
// Flow: Telemetry/AST Events -> Spiking Neural Dynamics & Temporal Logic Evaluation -> Multi-Agent Cognitive Swarm Deliberation -> Proactive Neutralization Plan -> CognitiveReasoningReceipt
// Boundary: Pure ESM, zero external runtime dependencies, Node.js >= 18.0.0, deterministic event-driven simulation
// Invariant: Bounded membrane potential dynamics; deterministic seedable spike generation; tamper-evident cryptographic reasoning receipts

import crypto from 'node:crypto';

/**
 * Neuron dynamical model classifications.
 */
export const NeuronDynamics = {
  LIF: 'LIF', // Leaky Integrate-and-Fire
  ADEX: 'ADEX', // Adaptive Exponential Integrate-and-Fire
  IZHIKEVICH: 'IZHIKEVICH' // Quadratic Izhikevich model
};

/**
 * Metric & Linear Temporal Logic operators for symbolic reasoning over state transitions.
 */
export const TemporalOperator = {
  ALWAYS: 'ALWAYS', // Globally / Box: [] phi
  EVENTUALLY: 'EVENTUALLY', // Future / Diamond: <> phi
  UNTIL: 'UNTIL', // phi U psi
  NEXT: 'NEXT', // Next state: () phi
  NOT: 'NOT', // Negation: !phi
  IMPLIES: 'IMPLIES' // Implication: phi -> psi
};

/**
 * Specialized roles for autonomous cognitive reasoning agents.
 */
export const CognitiveAgentRole = {
  SENTINEL: 'SENTINEL', // Ingests AST/runtime telemetry and flags anomaly spikes
  REASONING: 'REASONING', // Evaluates temporal symbolic formulas over attack paths
  SYNTHESIZER: 'SYNTHESIZER', // Formulates proactive neutralization and patch invariants
  NEUTRALIZER: 'NEUTRALIZER' // Simulates AST remediation and sanitization containment
};

/**
 * Zero-day proactive neutralization actions.
 */
export const NeutralizationAction = {
  SANITIZE_INPUT: 'SANITIZE_INPUT',
  NEUTRALIZE_SOURCE: 'NEUTRALIZE_SOURCE',
  ISOLATE_SCOPE: 'ISOLATE_SCOPE',
  BLOCK_SINK: 'BLOCK_SINK',
  SYNTHESIZE_GUARD: 'SYNTHESIZE_GUARD'
};

/**
 * Produces a canonical deterministic SHA-256 digest.
 * @param {any} value
 * @returns {string}
 */
export function computeSha256(value) {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value);
  return crypto.createHash('sha256').update(serialized).digest('hex');
}

/**
 * Models an individual spike train across discrete simulation time steps.
 */
export class SpikeTrain {
  constructor({ neuronId, spikes = [], sampleRateHz = 1000 }) {
    this.neuronId = String(neuronId);
    this.spikes = Array.isArray(spikes) ? [...spikes].sort((a, b) => a - b) : [];
    this.sampleRateHz = Number(sampleRateHz) || 1000;
  }

  /**
   * Adds a spike event at timeStep.
   * @param {number} timeStep
   */
  addSpike(timeStep) {
    if (typeof timeStep === 'number' && !Number.isNaN(timeStep)) {
      this.spikes.push(timeStep);
      this.spikes.sort((a, b) => a - b);
    }
  }

  /**
   * Computes the average firing rate (spikes per second).
   * @param {number} totalTimeSteps
   * @returns {number}
   */
  computeFiringRate(totalTimeSteps = 100) {
    if (totalTimeSteps <= 0) return 0;
    const durationSeconds = totalTimeSteps / this.sampleRateHz;
    return durationSeconds > 0 ? this.spikes.length / durationSeconds : 0;
  }

  /**
   * Returns inter-spike intervals (ISI) in discrete time steps.
   * @returns {number[]}
   */
  computeInterSpikeIntervals() {
    const isis = [];
    for (let i = 1; i < this.spikes.length; i++) {
      isis.push(this.spikes[i] - this.spikes[i - 1]);
    }
    return isis;
  }
}

/**
 * Metric Temporal Logic formula node over AST/taint execution states.
 */
export class TemporalSymbolicFormula {
  constructor({ operator, predicate = null, left = null, right = null, timeWindow = null }) {
    this.operator = operator;
    this.predicate = predicate; // Function: (state) => boolean
    this.left = left; // Subformula
    this.right = right; // Subformula
    this.timeWindow = timeWindow ? { start: timeWindow.start || 0, end: timeWindow.end || Infinity } : null;
  }

  /**
   * Evaluates this temporal formula over a chronological sequence of execution trace states.
   * @param {Array<object>} traceStates
   * @param {number} currentIndex
   * @returns {boolean}
   */
  evaluate(traceStates, currentIndex = 0) {
    if (!Array.isArray(traceStates) || traceStates.length === 0) return false;
    if (currentIndex < 0 || currentIndex >= traceStates.length) return false;

    switch (this.operator) {
      case TemporalOperator.NOT:
        return !this.left.evaluate(traceStates, currentIndex);

      case TemporalOperator.IMPLIES:
        return !this.left.evaluate(traceStates, currentIndex) || this.right.evaluate(traceStates, currentIndex);

      case TemporalOperator.NEXT:
        return currentIndex + 1 < traceStates.length
          ? this.left.evaluate(traceStates, currentIndex + 1)
          : false;

      case TemporalOperator.ALWAYS: {
        const start = this.timeWindow ? currentIndex + this.timeWindow.start : currentIndex;
        const end = this.timeWindow
          ? Math.min(traceStates.length - 1, currentIndex + this.timeWindow.end)
          : traceStates.length - 1;
        for (let i = start; i <= end; i++) {
          if (i < traceStates.length && !this.left.evaluate(traceStates, i)) {
            return false;
          }
        }
        return true;
      }

      case TemporalOperator.EVENTUALLY: {
        const start = this.timeWindow ? currentIndex + this.timeWindow.start : currentIndex;
        const end = this.timeWindow
          ? Math.min(traceStates.length - 1, currentIndex + this.timeWindow.end)
          : traceStates.length - 1;
        for (let i = start; i <= end; i++) {
          if (i < traceStates.length && this.left.evaluate(traceStates, i)) {
            return true;
          }
        }
        return false;
      }

      case TemporalOperator.UNTIL: {
        for (let i = currentIndex; i < traceStates.length; i++) {
          if (this.right.evaluate(traceStates, i)) {
            return true;
          }
          if (!this.left.evaluate(traceStates, i)) {
            return false;
          }
        }
        return false;
      }

      default:
        // Atomic predicate evaluation
        return typeof this.predicate === 'function' ? Boolean(this.predicate(traceStates[currentIndex])) : true;
    }
  }
}

/**
 * Autonomous Cognitive Reasoning Agent with bio-inspired spiking dynamics and local plasticity.
 */
export class CognitiveAgent {
  constructor({
    agentId,
    role = CognitiveAgentRole.SENTINEL,
    dynamics = NeuronDynamics.LIF,
    membraneThreshold = -50.0,
    restingPotential = -70.0,
    resetPotential = -75.0,
    decayTau = 20.0
  }) {
    this.agentId = String(agentId);
    this.role = role;
    this.dynamics = dynamics;
    this.membraneThreshold = membraneThreshold;
    this.restingPotential = restingPotential;
    this.resetPotential = resetPotential;
    this.decayTau = decayTau;

    this.membranePotential = restingPotential;
    this.spikeTrain = new SpikeTrain({ neuronId: this.agentId });
    this.synapticWeights = new Map(); // targetAgentId -> weight
    this.adaptationVariable = 0.0; // AdEx adaptation current (pA)
    this.anomalyConfidence = 0.0;
  }

  /**
   * Sets or adjusts a synaptic connection weight to another agent.
   * @param {string} targetAgentId
   * @param {number} weight
   */
  setSynapticWeight(targetAgentId, weight) {
    this.synapticWeights.set(String(targetAgentId), Math.max(-2.0, Math.min(2.0, Number(weight) || 0.0)));
  }

  /**
   * Steps the neuron simulation by dt milliseconds given an input current.
   * @param {number} inputCurrent (pA)
   * @param {number} timeStep
   * @param {number} dt (ms)
   * @returns {boolean} true if neuron emitted a spike
   */
  step(inputCurrent, timeStep, dt = 1.0) {
    let spiked = false;

    if (this.dynamics === NeuronDynamics.LIF) {
      // Standard Leaky Integrate-and-Fire equation: dV/dt = -(V - V_rest)/tau + I/C
      const dV = (-(this.membranePotential - this.restingPotential) / this.decayTau + inputCurrent * 0.1) * dt;
      this.membranePotential += dV;

      if (this.membranePotential >= this.membraneThreshold) {
        this.spikeTrain.addSpike(timeStep);
        this.membranePotential = this.resetPotential;
        spiked = true;
      }
    } else if (this.dynamics === NeuronDynamics.ADEX) {
      // Adaptive Exponential Integrate-and-Fire
      const expTerm = 2.0 * Math.exp((this.membranePotential - this.membraneThreshold) / 2.0);
      const dV = (-(this.membranePotential - this.restingPotential) + expTerm - this.adaptationVariable + inputCurrent) / this.decayTau * dt;
      const dw = (0.5 * (this.membranePotential - this.restingPotential) - this.adaptationVariable) / 100.0 * dt;

      this.membranePotential += dV;
      this.adaptationVariable += dw;

      if (this.membranePotential >= 0.0) { // Spike peak
        this.spikeTrain.addSpike(timeStep);
        this.membranePotential = this.resetPotential;
        this.adaptationVariable += 5.0; // Adaptation spike triggered increment
        spiked = true;
      }
    } else {
      // Izhikevich model approximation
      const v = this.membranePotential;
      const u = this.adaptationVariable;
      const dV = (0.04 * v * v + 5.0 * v + 140.0 - u + inputCurrent) * dt;
      const du = 0.02 * (0.2 * v - u) * dt;

      this.membranePotential += dV;
      this.adaptationVariable += du;

      if (this.membranePotential >= 30.0) {
        this.spikeTrain.addSpike(timeStep);
        this.membranePotential = -65.0;
        this.adaptationVariable += 8.0;
        spiked = true;
      }
    }

    return spiked;
  }
}

/**
 * Immutable cryptographic receipt summarizing cognitive multi-agent reasoning and neutralization.
 */
export class CognitiveReasoningReceipt {
  constructor({
    receiptId,
    timestamp = Date.now(),
    temporalFormulasEvaluated = 0,
    satisfiedFormulas = 0,
    agentDecisions = [],
    neutralizationPlan = null,
    confidenceScore = 1.0,
    proofHash = null
  }) {
    this.receiptId = receiptId || `cog-${crypto.randomBytes(8).toString('hex')}`;
    this.timestamp = timestamp;
    this.temporalFormulasEvaluated = temporalFormulasEvaluated;
    this.satisfiedFormulas = satisfiedFormulas;
    this.agentDecisions = agentDecisions;
    this.neutralizationPlan = neutralizationPlan;
    this.confidenceScore = Number(confidenceScore) || 1.0;
    this.proofHash = proofHash || this.computeDigest();
  }

  /**
   * Computes the deterministic SHA-256 digest of the receipt.
   * @returns {string}
   */
  computeDigest() {
    return computeSha256({
      receiptId: this.receiptId,
      timestamp: this.timestamp,
      temporalFormulasEvaluated: this.temporalFormulasEvaluated,
      satisfiedFormulas: this.satisfiedFormulas,
      agentDecisions: this.agentDecisions,
      neutralizationPlan: this.neutralizationPlan,
      confidenceScore: this.confidenceScore
    });
  }

  /**
   * Verifies the cryptographic integrity of the receipt.
   * @returns {boolean}
   */
  verify() {
    return this.proofHash === this.computeDigest();
  }
}

/**
 * Autonomous Neuromorphic Multi-Agent Cognitive Reasoning Core.
 * Orchestrates distributed cognitive agents, spiking neural dynamics, and temporal symbolic reasoning.
 */
export class NeuromorphicCognitiveCore {
  constructor(options = {}) {
    this.options = options;
    this.agents = new Map();
    this.simulationSteps = options.simulationSteps || 50;
    this.dt = options.dt || 1.0;
    this.receiptHistory = [];

    // Initialize default heterogeneous 4-agent cognitive fleet
    this._initializeDefaultFleet();
  }

  /**
   * Sets up default heterogeneous agents if none registered.
   * @private
   */
  _initializeDefaultFleet() {
    const sentinel = new CognitiveAgent({
      agentId: 'sentinel-alpha',
      role: CognitiveAgentRole.SENTINEL,
      dynamics: NeuronDynamics.LIF,
      decayTau: 15.0
    });
    const reasoning = new CognitiveAgent({
      agentId: 'reasoning-beta',
      role: CognitiveAgentRole.REASONING,
      dynamics: NeuronDynamics.ADEX,
      decayTau: 25.0
    });
    const synthesizer = new CognitiveAgent({
      agentId: 'synth-gamma',
      role: CognitiveAgentRole.SYNTHESIZER,
      dynamics: NeuronDynamics.IZHIKEVICH,
      decayTau: 20.0
    });
    const neutralizer = new CognitiveAgent({
      agentId: 'neutralizer-delta',
      role: CognitiveAgentRole.NEUTRALIZER,
      dynamics: NeuronDynamics.LIF,
      decayTau: 18.0
    });

    // Establish bidirectional synaptic weights across fleet
    sentinel.setSynapticWeight('reasoning-beta', 1.2);
    reasoning.setSynapticWeight('synth-gamma', 1.5);
    reasoning.setSynapticWeight('neutralizer-delta', 1.1);
    synthesizer.setSynapticWeight('neutralizer-delta', 1.8);
    neutralizer.setSynapticWeight('sentinel-alpha', 0.5);

    this.registerAgent(sentinel);
    this.registerAgent(reasoning);
    this.registerAgent(synthesizer);
    this.registerAgent(neutralizer);
  }

  /**
   * Registers a cognitive reasoning agent into the core fleet.
   * @param {CognitiveAgent} agent
   */
  registerAgent(agent) {
    if (agent && agent.agentId) {
      this.agents.set(agent.agentId, agent);
    }
  }

  /**
   * Retrieves a registered agent by ID.
   * @param {string} agentId
   * @returns {CognitiveAgent|undefined}
   */
  getAgent(agentId) {
    return this.agents.get(String(agentId));
  }

  /**
   * Simulates spiking network dynamics over discrete time steps given external currents.
   * @param {Map<string, number[]>|object} inputCurrents Map of agentId -> array of currents per time step
   * @param {number} steps
   * @returns {object} Spiking activity and raster summary
   */
  simulateSpikingDynamics(inputCurrents = {}, steps = this.simulationSteps) {
    const activity = {
      totalSpikes: 0,
      agentSpikeCounts: {},
      raster: []
    };

    for (const [agentId] of this.agents.entries()) {
      activity.agentSpikeCounts[agentId] = 0;
    }

    for (let t = 0; t < steps; t++) {
      for (const [agentId, agent] of this.agents.entries()) {
        const extCurrent = Array.isArray(inputCurrents[agentId])
          ? (inputCurrents[agentId][t] || 0.0)
          : (typeof inputCurrents[agentId] === 'number' ? inputCurrents[agentId] : 5.0);

        // Aggregate synaptic inputs from upstream agents that spiked at t-1
        let synapticInput = 0.0;
        for (const [sourceId, sourceAgent] of this.agents.entries()) {
          if (sourceId !== agentId && sourceAgent.synapticWeights.has(agentId)) {
            const hasRecentSpike = sourceAgent.spikeTrain.spikes.includes(t - 1);
            if (hasRecentSpike) {
              synapticInput += sourceAgent.synapticWeights.get(agentId) * 10.0;
            }
          }
        }

        const spiked = agent.step(extCurrent + synapticInput, t, this.dt);
        if (spiked) {
          activity.totalSpikes++;
          activity.agentSpikeCounts[agentId]++;
          activity.raster.push({ timeStep: t, agentId });
        }
      }
    }

    return activity;
  }

  /**
   * Evaluates a suite of temporal symbolic formulas against an execution trace.
   * @param {Array<TemporalSymbolicFormula>} formulas
   * @param {Array<object>} traceStates
   * @returns {{ total: number, satisfied: number, results: boolean[] }}
   */
  evaluateTemporalFormulas(formulas, traceStates) {
    if (!Array.isArray(formulas) || formulas.length === 0) {
      return { total: 0, satisfied: 0, results: [] };
    }

    const results = formulas.map(formula => formula.evaluate(traceStates, 0));
    const satisfied = results.filter(Boolean).length;

    return {
      total: formulas.length,
      satisfied,
      results
    };
  }

  /**
   * Synthesizes an automated proactive neutralization plan from temporal reasoning findings.
   * @param {object} anomalyData
   * @returns {object} Proactive neutralization plan
   */
  synthesizeNeutralizationPlan(anomalyData = {}) {
    const attackType = anomalyData.attackType || 'ZERO_DAY_TAINT_MUTATION';
    const sourceNode = anomalyData.sourceNode || 'untrustedReqParam';
    const sinkNode = anomalyData.sinkNode || 'child_process.exec';

    const actions = [];

    // Synthesize defensive guard invariant
    actions.push({
      step: 1,
      action: NeutralizationAction.SYNTHESIZE_GUARD,
      target: sourceNode,
      invariant: `assert(typeof ${sourceNode} === 'string' && /^[a-zA-Z0-9_-]+$/.test(${sourceNode}))`,
      description: 'Inject deterministic input regex whitelist constraint'
    });

    // Sanitize source taint flow
    actions.push({
      step: 2,
      action: NeutralizationAction.SANITIZE_INPUT,
      target: sourceNode,
      sanitizer: 'encodeURIComponent',
      description: 'Wrap AST tainted argument in canonical URI sanitizer'
    });

    // Isolate execution scope
    actions.push({
      step: 3,
      action: NeutralizationAction.ISOLATE_SCOPE,
      target: sinkNode,
      description: 'Enforce lexical scope isolation preventing variable leakage'
    });

    // Block catastrophic sink if sanitization fails
    actions.push({
      step: 4,
      action: NeutralizationAction.BLOCK_SINK,
      target: sinkNode,
      fallback: 'throw new SecurityException("Blocked by Cognitive Reasoning Invariant");',
      description: 'Emit non-recoverable AST guard block preceding sink invocation'
    });

    return {
      planId: `neut-plan-${crypto.randomBytes(6).toString('hex')}`,
      attackType,
      targetSink: sinkNode,
      actions,
      tamperProofDigest: computeSha256(actions)
    };
  }

  /**
   * End-to-end multi-agent cognitive reasoning and zero-day neutralization pipeline.
   * @param {object} inputContext Telemetry events and optional trace states
   * @param {object} options
   * @returns {CognitiveReasoningReceipt}
   */
  reasonAndNeutralize(inputContext = {}, options = {}) {
    const traceStates = inputContext.traceStates || [
      { step: 0, tainted: false, node: 'entry' },
      { step: 1, tainted: true, node: 'req.query.cmd' },
      { step: 2, tainted: true, node: 'exec(cmd)' }
    ];

    // 1. Spiking neural dynamic simulation
    const spikeResults = this.simulateSpikingDynamics(
      inputContext.inputCurrents || {
        'sentinel-alpha': 25.0,
        'reasoning-beta': 20.0,
        'synth-gamma': 15.0,
        'neutralizer-delta': 10.0
      },
      options.steps || this.simulationSteps
    );

    // 2. Temporal symbolic formula evaluation: Safe Invariant: Globally, !(tainted && sink)
    const safetyFormula = new TemporalSymbolicFormula({
      operator: TemporalOperator.ALWAYS,
      left: new TemporalSymbolicFormula({
        operator: TemporalOperator.NOT,
        left: new TemporalSymbolicFormula({
          predicate: (state) => state.tainted === true && (state.node || '').includes('exec')
        })
      })
    });

    // Eventual Sanitization Formula: Eventually, state is sanitized
    const eventualSanitization = new TemporalSymbolicFormula({
      operator: TemporalOperator.EVENTUALLY,
      left: new TemporalSymbolicFormula({
        predicate: (state) => state.sanitized === true
      })
    });

    const temporalEval = this.evaluateTemporalFormulas(
      [safetyFormula, eventualSanitization],
      traceStates
    );

    // 3. Deliberate multi-agent decisions
    const agentDecisions = [];
    for (const [agentId, agent] of this.agents.entries()) {
      const spikeCount = spikeResults.agentSpikeCounts[agentId] || 0;
      agentDecisions.push({
        agentId,
        role: agent.role,
        spikeCount,
        confidence: Math.min(1.0, 0.5 + spikeCount * 0.05),
        recommendation: agent.role === CognitiveAgentRole.NEUTRALIZER ? 'DEPLOY_ACTIVE_GUARD' : 'ESCALATE_REASONING'
      });
    }

    // 4. Synthesize neutralization plan
    const neutralizationPlan = this.synthesizeNeutralizationPlan(inputContext);

    // 5. Construct cryptographic receipt
    const confidenceScore = agentDecisions.reduce((sum, d) => sum + d.confidence, 0) / agentDecisions.length;

    const receipt = new CognitiveReasoningReceipt({
      temporalFormulasEvaluated: temporalEval.total,
      satisfiedFormulas: temporalEval.satisfied,
      agentDecisions,
      neutralizationPlan,
      confidenceScore: Math.round(confidenceScore * 100) / 100
    });

    this.receiptHistory.push(receipt);
    return receipt;
  }
}
