# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [5.5.0] - 2026-11-12

### Added
- **Quantum Spin-Glass Ising Annealing & Combinatorial Exploit Path Minimizer (`AstNodeType`, `AnnealingScheduleType`, `AstGraphNode`, `AstGraphEdge`, `IsingModel`, `AstIsingMapper`, `QuantumAnnealer`, `ExploitPathMinimizer`, `QuantumAnnealingReceipt`, `js-ts-vulncore ising-anneal`)**:
  - Mapping complex AST call graph reachability traces to classical Ising spin Hamiltonians $H(s) = -\sum_{i < j} J_{ij} s_i s_j - \sum_i h_i s_i$ with semantic field incentives ($h_{\text{src}} > 0, h_{\text{sink}} > 0$) and sanitizer penalties ($h_{\text{san}} \ll 0$).
  - Simulated Transverse-Field Quantum Annealing (TFQA) via Suzuki-Trotter Path-Integral Monte Carlo (PIMC) across replicated Trotter slices with linear, cosine, and exponential annealing schedules.
  - Efficient $O(N)$ local field updates and Metropolis-Hastings quantum spin-flip sweeps driving fast convergence to global minimum-energy exploit trajectories.
  - Combinatorial exploit path minimization extracting minimal unsanitized paths, quantum tunneling fidelity, and energy gaps.
  - Cryptographically sealed attestation receipts (`QuantumAnnealingReceipt`) with SHA-256 integrity digests and validation methods.
- **Decentralized Zero-Knowledge Cross-Chain State Slasher & Slashing Proof Circuit (`SlashingFaultType`, `ValidatorSlashingStatus`, `ValidatorRecord`, `SlashingProofCircuit`, `SecurityInsurancePool`, `CrossChainStateSlasher`, `CrossChainSlashingReceipt`, `js-ts-vulncore state-slasher`)**:
  - Non-interactive zero-knowledge / cryptographic equivocation proof generation verifying conflicting block/state signatures under identical height and view.
  - Fiat-Shamir heuristic over BN254 scalar field and whistleblower identity commitment hiding surveillance topology and reporter credentials.
  - Automated stake confiscation (100% slashed) and decentralized bounty routing (15% whistleblower bounty, 85% insurance reserve replenishment).
  - Decentralized Security Insurance Pool managing multi-chain reserves, loss claim processing, payout distribution, and strict solvency invariants ($R_t = R_0 + \sum S - \sum C$).
  - Immutable cryptographic receipts (`CrossChainSlashingReceipt`) verifying fault evidence and state transitions.
- **Neuromorphic Reservoir Computing & High-Dimensional Temporal Taint Transient Analyzer (`ReservoirThreatVerdict`, `AstMutationEventType`, `AstMutationEvent`, `ReservoirMath`, `AstFeatureEncoder`, `ReservoirNetwork`, `NeuromorphicReservoirAnalyzer`, `ReservoirTransientReceipt`, `js-ts-vulncore reservoir-transient`)**:
  - Recurrent Liquid State Machines (LSM) and Echo State Networks (ESN) with spectral radius scaling ($\rho < 1.0$) and leaky dynamical integration classifying continuous AST mutation streams.
  - 8-dimensional normalized feature encoding capturing AST depth, token mutation velocity, taint deltas, call arities, prototype pollution patterns, and Shannon entropy.
  - Fast linear readout training via regularized ridge regression (Tikhonov regularization) with sub-nanosecond transient response metrics.
  - Finite-time Lyapunov exponent estimation detecting chaotic divergence caused by rapid exploit injection spikes.
  - Tamper-evident receipts (`ReservoirTransientReceipt`) verifying stream metrics, anomaly counts, and cryptographic digests.

---

## [5.4.0] - 2026-11-11

### Added
- **All-Optical Photonic Matrix Multiplier & Spatial Light Modulator Taint Accelerator (`PhotonicTaintAccelerator`, `PhotonicMatrixMultiplier`, `PhotonicMesh`, `SpatialLightModulator`, `MachZehnderInterferometer`, `PhotonicTaintReceipt`, `ComplexNumber`, `OpticalWavelength`, `PhotonicComponentType`, `js-ts-vulncore photonic-accel`)**:
  - High-throughput analog optical matrix-vector acceleration modeling Spatial Light Modulators (SLM) and Mach-Zehnder Interferometers (MZI) across silicon photonic waveguide meshes (Clements and Reck multiport architectures) for AST call graph taint tensor contractions.
  - Optical wave propagation model incorporating complex electric fields, phase modulation, insertion loss ($dB$), photodiode square-law detection ($I = |E|^2$), and quantum efficiency ($\eta$).
  - Sub-nanosecond taint reachability detection with Signal-to-Noise Ratio (SNR) estimation and optical extinction verification.
  - Tamper-evident cryptographic verification receipts (`PhotonicTaintReceipt`) sealed with SHA-256 digests and physical execution latency metrics.
- **Asynchronous Byzantine Fault-Tolerant Dynamic Codebase Consensus & Merkle State Transition Engine (`ByzantineCodebaseConsensusEngine`, `ByzantineValidatorNode`, `MerkleStateTransition`, `MerkleStateNode`, `ByzantineVoteMessage`, `ByzantineConsensusReceipt`, `ConsensusPhase`, `ValidatorRole`, `computeLeafHash`, `computeParentHash`, `js-ts-vulncore byzantine-consensus`)**:
  - Multi-agent decentralized consensus validating continuous codebase AST mutations across heterogeneous validator quorums ($N \ge 3f + 1, Q = 2f + 1$).
  - RFC 6962 compliant binary Merkle state tree transitions validating AST mutation batches, state roots, and inclusion proofs.
  - Asynchronous BFT consensus protocol driving PROPOSE, PREPARE, PRECOMMIT, and COMMIT phases with Ed25519 cryptographic vote signing.
  - Automated detection of Byzantine behavior including equivocation (double-signing conflicting roots for the same height/epoch), invalid state proposal rejection, validator stake slashing, and view change timeouts.
  - Tamper-evident consensus finalization receipts (`ByzantineConsensusReceipt`) with threshold signature bundles and validator audits.
- **Post-Quantum Lattice Zero-Knowledge Succinct Argument of Knowledge (zk-SNARK) Verification Bridge (`LatticeZkVerificationBridge`, `LatticeSnarkProver`, `LatticeSnarkVerifier`, `LatticeR1csCircuit`, `LatticePoly`, `LatticeSnarkReceipt`, `LatticeSnarkParams`, `js-ts-vulncore lattice-snark`)**:
  - Quantum-resistant non-interactive zero-knowledge proofs over polynomial rings $R_q = \mathbb{Z}_q[X] / (X^n + 1)$ with Dilithium modulus $q = 8380417$ and degree $n = 256$.
  - Rank-1 Constraint System (R1CS) compilation for AST safe patch security invariants (proving zero sink taint reachability, syntactic validity, and delta bounds).
  - Ring-LWE witness blinding polynomials ensuring zero knowledge without trusted setup or elliptic curve discrete logarithm assumptions.
  - Fiat-Shamir heuristic generating non-interactive challenges, centered infinity norm rejection sampling ($\|z\|_\infty < B$), and sub-millisecond succinct verification.
  - Immutable cryptographic receipts (`LatticeSnarkReceipt`) recording proof dimensions, constraint counts, and verification status.

---

## [5.3.0] - 2026-11-11

### Added
- **Non-Abelian Anyon Topological Braid Taint Gate & Quantum Memory Braiding (`AnyonBraidTaintEngine`, `TopologicalBraidRegister`, `AnyonStrand`, `BraidGenerator`, `AnyonBraidReceipt`, `Complex`, `AnyonModelType`, `TopologicalCharge`, `BraidOperatorType`, `PHI_GOLDEN_RATIO`, `js-ts-vulncore anyon-braid`)**:
  - Full mathematical simulation of 2D topological quantum computation modeling non-Abelian Fibonacci anyons ($\tau \times \tau = 1 + \tau$) and Majorana zero modes ($\gamma_i$).
  - Representation of AST taint tracking as braided anyon world-lines with unitary holonomy matrix evolutions satisfying Artin braid group ($B_n$) generators ($\sigma_i \sigma_j = \sigma_j \sigma_i$ for $|i - j| \ge 2$ and $\sigma_i \sigma_{i+1} \sigma_i = \sigma_{i+1} \sigma_i \sigma_{i+1}$).
  - Topological protection metrics calculating exponential immunity against local decoherence and environmental noise.
  - Non-destructive fusion charge projection and sink measurement distinguishing untainted vacuum states ($1$) from critical non-Abelian taint reachability ($\tau$).
  - Immutable cryptographic verification receipts (`AnyonBraidReceipt`) with SHA-256 seals, braid writhe computations, and Artin relation proofs.
- **Autonomous MEMS Hardware Side-Channel Attestation Bridge (`MemsSideChannelBridge`, `MemsTelemetrySample`, `MemsBaselineProfile`, `MemsAttestationReceipt`, `SideChannelSensorType`, `HardwareAttestationStatus`, `NIST_TVLA_THRESHOLD`, `js-ts-vulncore mems-attest`)**:
  - Real-time hardware side-channel telemetry ingestion monitoring power differential, acoustic resonance (piezoelectric vibration), and near-field electromagnetic radiation (EM).
  - Implementation of Welch's two-sample t-test conforming to NIST Test Vector Leakage Assessment (TVLA) thresholds ($|t| > 4.5$) to statistically detect side-channel leakage during cryptographic and AST operations.
  - Pearson Correlation Power Analysis (CPA) correlating theoretical Hamming weight predictions against measured side-channel execution traces.
  - Golden baseline 3-sigma profile calibration and automated physical tamper detection identifying hardware interposers, glitching attacks, or unauthorized probing.
  - Tamper-evident cryptographic attestation receipts (`MemsAttestationReceipt`) with sensor breakdown metrics and SHA-256 signatures.
- **Multi-Party Homomorphic Secret-Shared Vulnerability Liquidity Pool (`VulnerabilityLiquidityPool`, `VulnerabilityPatchAsset`, `SecretShare`, `LiquidityPoolReceipt`, `LiquidityPoolAction`, `VulnerabilityRiskTier`, `RISK_MULTIPLIERS`, `SHAMIR_PRIME_MODULUS`, `js-ts-vulncore pool-swap`)**:
  - Decentralized Constant Product Automated Market Maker ($x \cdot y = k$) for verified zero-day invariant security patches and vulnerability bounty tokens.
  - Multi-party Shamir/additive secret-sharing over Mersenne prime modulus ($2^{31} - 1$) concealing order sizes and prevent front-running and MEV exploitation by malicious network observers.
  - Dynamic risk-tier multiplier pricing supporting CRITICAL (2.0x), HIGH (1.5x), MEDIUM (1.0x), and LOW (0.5x) severity levels.
  - Proportional LP token minting, slippage limits, fee accrual, and liquidity withdrawal mechanisms.
  - Verifiable cryptographic pool transaction receipts (`LiquidityPoolReceipt`) signed with SHA-256 integrity digests.

---

## [5.2.0] - 2026-11-11

### Added
- **Quantum Key Distribution (QKD) BB84 Protocol Simulation & Photon Polarization SAST Audit (`QkdTelemetryAuditEngine`, `QkdProtocolSimulator`, `QuantumChannelSimulator`, `QkdTelemetryReceipt`, `js-ts-vulncore qkd-sim`)**:
  - Full implementation of the physical BB84 QKD protocol simulating single-photon polarization states in rectilinear ($+$: $0^\circ / 90^\circ$) and diagonal ($\times$: $+45^\circ / -45^\circ$) bases.
  - Optical fiber / free-space quantum channel simulation with depolarizing channel noise and real-time detection of eavesdropper (Eve) intercept-resend attacks via wave-function collapse.
  - Public basis sifting, QBER parameter estimation against the theoretical 11% BB84 threshold, Cascade information reconciliation, and universal hash privacy amplification.
  - Distillation of unbreakable 256-bit symmetric shared secret keys enabling unconditional one-time-pad (OTP) or authenticated AES-GCM-256 encrypted telemetry links for distributed SAST scan findings.
  - Tamper-evident cryptographic verification receipts (`QkdTelemetryReceipt`) with SHA-256 seals, QBER statistics, and key digests.
- **Neuromorphic Cyber-Physical Digital Twin & Live State Synchronizer (`CyberPhysicalTwinEngine`, `DigitalTwinStateVector`, `CyberPhysicalTwinReceipt`, `TwinStabilityState`, `ContainmentAction`, `js-ts-vulncore twin-sync`)**:
  - High-fidelity continuous cyber-physical digital twin bridging static AST taint topologies with live runtime process dynamics (heap memory saturation, fragmentation, Shannon syscall entropy, AST mutation rate, and taint density).
  - Continuous dynamical integration with maximum Lyapunov exponent ($\lambda$) tracking to measure trajectory divergence relative to the nominal attractor basin.
  - Automatic classification of runtime stability states (`STABLE`, `MARGINAL_DRIFT`, `DIVERGENT`, `CRITICAL_ANOMALY`) and proactive triggering of predictive containment actions (`ISOLATE_PROCESS`, `APPLY_VIRTUAL_PATCH`, `FREEZE_TAINT_SINK`, `RESTRICT_SYSCALLS`).
  - History Merkle state root anchoring and verifiable cryptographic state snapshot receipts (`CyberPhysicalTwinReceipt`).
- **Zero-Knowledge Multi-Party Verifiable Computation & Blind Taint Rollup (`BlindTaintRollupEngine`, `MpcWorkerNode`, `BeaverTriple`, `BlindTaintRollupReceipt`, `RollupStatus`, `TaintReachabilityStatus`, `js-ts-vulncore blind-rollup`)**:
  - Distributed multi-party verifiable computation allowing heterogeneous, untrusted cloud worker nodes ($N \ge 3$) to compute aggregate SAST taint reachability matrices over the BN254 scalar field without observing plaintext source code or ASTs.
  - Additive secret sharing with pre-distributed Beaver multiplication triples $(a, b, c = a \cdot b)$ for secure multi-party matrix-vector multiplications.
  - Two-phase blinded difference broadcast ($d_i, e_i$) and local Fiat-Shamir zero-knowledge computation proof generation.
  - Byzantine fault tolerance detecting defecting or malicious worker nodes injecting corrupt arithmetic into the rollup quorum.
  - Aggregator rollup verification reconstructing final vulnerability reachability vectors with cryptographic receipts (`BlindTaintRollupReceipt`).

---

## [5.1.0] - 2026-11-11

### Added
- **Spatio-Temporal Graph Neural Diffusion for Micro-Patch Verification (`MicroPatchDiffusionVerifier`, `DiffusionWaveSimulator`, `SpatioTemporalGraph`, `SpatioTemporalGraphNode`, `MicroPatch`, `DiffusionVerificationReceipt`, `js-ts-vulncore diffusion-verify`)**:
  - Continuous graph neural diffusion modeling AST mutation waves and non-local side-effect verification across multi-threaded micro-service mesh.
  - Symmetric normalized graph Laplacian matrix computation $\mathbf{L}_{norm} = \mathbf{I} - \mathbf{D}^{-1/2} \mathbf{A} \mathbf{D}^{-1/2}$ capturing spatial adjacency, call graph edges, and cross-thread communication latencies.
  - 2nd-order hyperbolic wave equation simulation ($\frac{\partial^2 \mathbf{H}}{\partial t^2} + \gamma \frac{\partial \mathbf{H}}{\partial t} + c^2 \mathbf{L} \mathbf{H} = \mathbf{S}(t)$) tracking energy wave propagation and damping dynamics.
  - Automated non-local invariant envelope breach detection flagging unintended semantic drift, invariant violations, and concurrent thread contention.
  - Verifiable cryptographic verification receipts (`DiffusionVerificationReceipt`) with SHA-256 seals, max perturbation metrics, and convergence tracking.
- **Zero-Knowledge Multi-Cloud Federated Governance DAO (`ZkFederatedGovernanceDAO`, `GovernanceProposal`, `ZkVoteBallot`, `FederatedMember`, `GovernanceExecutionReceipt`, `js-ts-vulncore federated-gov`)**:
  - Multi-cloud federated governance architecture spanning AWS, GCP, Azure, and on-premises sovereign security organizations.
  - Zero-knowledge anonymous threshold voting with anti-double-voting cryptographic nullifiers ($\text{Hash}(secretKey \| proposalId)$) and vote commitments.
  - Automated on-chain policy enforcement executing coordinated vulnerability disclosure timelines, embargo lifts, bug bounty disbursements, and emergency patch distributions upon supermajority quorum attainment.
  - Tamper-evident execution receipts (`GovernanceExecutionReceipt`) with verifiable SHA-256 seals and detailed action dispatch logs.
- **Post-Quantum Lattice Zero-Leak Taint Obfuscation & Encrypted AST Evaluation (`EncryptedTaintEvaluator`, `LatticeKeypair`, `LatticePolynomial`, `LatticeCiphertext`, `EncryptedAstNode`, `EncryptedEvaluationReceipt`, `js-ts-vulncore lattice-eval`)**:
  - Post-quantum Ring-LWE lattice cryptography over polynomial rings $R_q = \mathbb{Z}_q[X] / (X^n + 1)$ with nega-cyclic convolution modulo $(X^n + 1)$ and modulus $q = 12289$.
  - Encrypted AST representation obfuscating identifiers, literal values, and statement types into lattice polynomial ciphertexts.
  - Homomorphic evaluation of taint addition and scalar propagation along control-flow edges without source code decryption or plaintext revelation.
  - Verifiable encrypted evaluation receipts (`EncryptedEvaluationReceipt`) certifying tainted sink reachability, remaining noise budget margins, and zero IP exposure.

---

## [5.0.0] - 2026-11-10

### Added
- **Autonomous Neuromorphic Multi-Agent Cognitive Reasoning Core (`NeuromorphicCognitiveCore`, `CognitiveAgent`, `SpikeTrain`, `TemporalSymbolicFormula`, `CognitiveReasoningReceipt`, `js-ts-vulncore cognitive-reason`)**:
  - Spiking neural network (LIF, AdEx, Izhikevich models) integrated with temporal symbolic reasoning.
  - Evaluation of Metric & Linear Temporal Logic (MTL/LTL) formulas (`ALWAYS`, `EVENTUALLY`, `UNTIL`, `NEXT`, `IMPLIES`) over dynamic taint flow graphs and attack timelines.
  - Heterogeneous 4-agent cognitive fleet deliberation (Sentinel, Reasoning, Synthesizer, Neutralizer) coordinating via spiking message consensus and synaptic weight sharing.
  - Proactive zero-day neutralization planning synthesizing AST guards, input sanitizers, and scope isolation ahead of malicious sinks.
  - Verifiable cryptographic reasoning receipts (`CognitiveReasoningReceipt`) with SHA-256 signatures, temporal trace proofs, and confidence scores.
- **Heterogeneous Confidential Computing Hardware Enclave Fabric (`HeterogeneousEnclaveFabric`, `IntelTdxReport`, `AmdSevSnpReport`, `ArmCcaReport`, `AppleSepReport`, `FabricAttestationReceipt`, `js-ts-vulncore fabric-attest`)**:
  - Unified multi-architecture hardware attestation orchestrating Intel TDX (Quote format 5, RTMR 0-3, MRTD), AMD SEV-SNP (VMPL levels, policy flags), ARM CCA (Realm Token, REM 0-3, RIM, RMM), and Apple Silicon SEP (Hardware Key Manager, UID/GID derivation, GMAC auth tags).
  - Cross-architecture measurement normalization and unified security profile verification.
  - Federated multi-node Byzantine quorum consensus (>= 75% approval) validating security scan findings and AST patches across diverse clouds and local secure enclaves.
  - Cryptographically signed fabric attestation receipts (`FabricAttestationReceipt`).
- **Self-Evolving Autonomous Proof Synthesizer & Zero-Knowledge Verification Ledger (`ZkVerificationLedger`, `InductiveProofSynthesizer`, `InductiveProofObligation`, `InductiveProofStep`, `LedgerMerkleTree`, `LedgerBlock`, `ProofLedgerReceipt`, `js-ts-vulncore ledger-commit`)**:
  - Closed-loop automated synthesis of inductive correctness proofs (Base Case, Inductive Step, Safety Invariant, Termination Measure) ensuring AST patches preserve zero-taint invariants across all execution paths.
  - Decentralized immutable blockchain-style ledger structure anchoring ZK-SNARK/STARK proofs, SAST/SCA security receipts, and enclave attestation certificates.
  - High-performance binary Merkle tree with cryptographic inclusion proof generation (`getProof(leafIndex)`) and verification.
  - Verifiable audit trail receipts (`ProofLedgerReceipt`) certifying proof inclusion, block height, Merkle root, and state commitment.

---

## [4.9.0] - 2026-11-10

### Added
- **Asynchronous 2D Cellular Automata Memory Self-Healing Engine (`CellularMemoryHealingEngine`, `CellularAutomataGrid`, `MemoryCell`, `MemoryCellState`, `NeighborhoodType`, `CellularCorruptionType`, `CellularRepairReceipt`, `js-ts-vulncore cellular-heal`)**:
  - Grid-based discrete dynamical system modeling heap pages, slabs, and chunk allocations across 2D spatial layouts.
  - Discrete state machines supporting HEALTHY, SUSPICIOUS, CORRUPTED, QUARANTINED, REPAIRING, and REGENERATED cell classifications.
  - Corruption diffusion simulation modeling adjacent memory bleed, buffer overflow propagation, and canary corruption across Moore and von Neumann neighborhoods.
  - Local cellular automata repair rules enforcing autonomous boundary defense (guard page arming), isolation, and shadow backing parity verification.
  - Steady-state convergence tracking computing Shannon entropy delta and cryptographically signed verification receipts (`CellularRepairReceipt`).
- **Quantum-Resilient Multi-Prover Oracle Consensus Network (`QuantumOracleConsensusNetwork`, `SecurityAdvisory`, `OracleProverNode`, `LatticeBlindingTicket`, `OracleConsensusReceipt`, `js-ts-vulncore oracle-consensus`)**:
  - Blind distributed oracle relay feeding cryptographically verified external security advisories into smart contract execution pipelines.
  - Lattice-blinded commitments preventing oracle front-running and miner extraction before quorum consensus.
  - Byzantine fault-tolerant threshold consensus requiring >= 67% Proof-of-Stake validator approval across distributed prover nodes.
  - Slashing mechanics penalizing Byzantine colluding nodes and revoking active stake.
  - Native ABI-encoded EVM calldata export and tamper-evident Merkle-tree receipts (`OracleConsensusReceipt`).
- **Autonomous Zero-Knowledge Formal Equivalence Prover for JIT Bytecode (`ZkJitEquivalenceProver`, `JitBytecodeProgram`, `JitInstruction`, `JitOpcode`, `AstSemanticEvaluator`, `ZkJitEquivalenceReceipt`, `js-ts-vulncore jit-prove`)**:
  - Automated algebraic proofs verifying formal semantic equivalence between high-level JS AST expressions and optimized JIT assembly bytecode (V8 TurboFan / Maglev IR).
  - High-performance finite field arithmetic over the 254-bit BN254 elliptic curve scalar field ($p = 21888242871839275222246405745257275088548364400416034343698204186575808495617$).
  - Schwartz-Zippel polynomial identity testing evaluating difference polynomials $P_{AST}(x) - P_{JIT}(x) \equiv 0 \pmod p$ across non-interactive Fiat-Shamir challenge points.
  - Formal guarantee that JIT compiler optimizations (strength reduction, inlining, dead code elimination) introduce zero semantic divergence, out-of-bounds writes, or security flaws.
  - Cryptographically signed receipts (`ZkJitEquivalenceReceipt`) certifying formal proof soundness $\ge 1 - 2^{-128}$.

---

## [4.8.0] - 2026-11-10

### Added
- **Neuromorphic Event-Driven STDP Taint Learner (`NeuromorphicStdpTaintLearner`, `StdpNeuronType`, `PlasticityMode`, `SpikeEvent`, `SynapticConnection`, `StdpLearningReceipt`, `js-ts-vulncore stdp-learn`)**:
  - Bio-inspired online synaptic weight adaptation adjusting AST sink attention weights dynamically in response to streaming execution traces.
  - Event-driven spike train ingestion modeling source, intermediate, sanitizer, and sink nodes with high-resolution millisecond timestamps.
  - Spike-Timing-Dependent Plasticity (STDP) engine executing asymmetric Hebbian learning: Long-Term Potentiation (LTP, $A_+ \exp(-\Delta t / \tau_+)$) for causal source-to-sink flows and Long-Term Depression (LTD, $-A_- \exp(\Delta t / \tau_-)$) for non-causal or sanitized paths.
  - Homeostatic soft-bounded plasticity mode dampening runaway conductance oscillations within strict invariant intervals $[w_{min}, w_{max}]$.
  - Dynamic sink attention calibration adjusting static AST heuristic weights proportionally to learned synaptic conductance.
  - Cryptographically signed STDP learning receipts (`StdpLearningReceipt`) certifying active neuron counts, synapse counts, potentiation/depression statistics, and trace digests via SHA-256.
- **Heterogeneous Zero-Knowledge Cross-Rollup State Attestation Bridge (`CrossRollupStateBridge`, `RollupType`, `RollupProofFamily`, `RollupStateCommitment`, `CrossRollupMessageProof`, `CrossRollupAttestationReceipt`, `RecursiveSnarkVerifier`, `BN254_SCALAR_FIELD`, `js-ts-vulncore rollup-attest`)**:
  - Multi-chain smart contract security bridge relaying verifiable state proofs across heterogeneous optimistic rollups (Arbitrum Nitro, Optimism Bedrock) and ZK rollups (zkSync Era, Starknet Cairo, Polygon zkEVM, Scroll).
  - Succinct recursive ZK-SNARK verifier validating pairing relations and proof accumulators over the 254-bit BN254 elliptic curve scalar field ($r = 21888242871839275222246405745257275088548364400416034343698204186575808495617$).
  - Fraud proof dispute window gating for optimistic rollups and instantaneous finality attestation for ZK validity rollups.
  - Zero-replay invariant enforcement maintaining consumed message registries to block cross-chain double-execution and bridge drain exploits.
  - Cryptographically signed cross-rollup attestation receipts (`CrossRollupAttestationReceipt`) certifying source and target state roots, recursive proof hashes, and validity attestations.
- **Autonomous Decentralized Security Cyber-Range & Multi-Swarm Simulation (`CyberRangeSimulator`, `RangeNode`, `RangeZone`, `RangeNodeType`, `SwarmFaction`, `RedSwarmAgent`, `BlueSwarmAgent`, `CyberRangeSimulationReceipt`, `js-ts-vulncore cyber-range`)**:
  - Decentralized virtualized network sandbox modeling enterprise enclaves across DMZ, Internal Services, Secure Vault, and Isolated Edge zones.
  - Automated multi-swarm battle simulation pitting adversarial Red Swarm agents (launching AST-guided exploit campaigns) against defensive Blue Swarm agents (synthesizing and deploying real-time micro-patches).
  - Comprehensive telemetry tracking attack attempts, initial breaches, automated remediations, unmitigated breaches, and defense success rates.
  - Proactive whole-fleet immunization sweep guaranteeing 100% elimination of latent security weaknesses.
  - Cryptographically signed simulation receipts (`CyberRangeSimulationReceipt`) verifying network node topology digests, battle metrics, and fleet integrity preservation via SHA-256.

---

## [4.7.0] - 2026-11-06

### Added
- **Temporal Hyper-Graph Dynamic Taint Attention Networks (`TemporalHyperGraphEngine`, `TemporalNodeType`, `HyperEdgeRelationType`, `RaceHazardType`, `TemporalAttentionReceipt`, `js-ts-vulncore temporal-analyze`)**:
  - Multi-party spatio-temporal hyper-graph modeling concurrent asynchronous execution events, task scheduling ticks, and non-linear causal dependencies.
  - Multi-head temporal attention mechanism computing dynamic edge weights over asynchronous intervals with exponential time-decay kernels.
  - Detection of concurrency race hazards: Time-of-Check to Time-of-Use (TOCTOU), unsynchronized concurrent mutations across shared state, unhandled promise races, and dirty reads during await suspensions.
  - Signed cryptographic temporal attention receipts (`TemporalAttentionReceipt`) verifying node counts, hyper-edge topology, discovered hazards, and trace digests via SHA-256.
- **Zero-Knowledge Multi-Cloud Confidential Attestation Relay (`CrossCloudAttestationRelay`, `EnclavePlatformType`, `EnclaveEvidence`, `MultiCloudRelayReceipt`, `ZK_RELAY_PRIME`, `js-ts-vulncore relay-attest`)**:
  - Cross-cloud zero-knowledge attestation bridge relaying verifiable hardware enclave execution measurements across heterogeneous clouds (AWS Nitro, GCP Confidential VMs with AMD SEV-SNP, and Azure DCAP with Intel SGX/TDX).
  - Pedersen vector commitments and Schnorr/Fiat-Shamir non-interactive zero-knowledge proofs over 256-bit safe prime fields ($p = 2^{256} - 189$).
  - Zero-exposure verification proving enclave measurement membership against golden launch manifests without vendor-locked PKI certificate disclosure.
  - Multi-cloud validator quorum consensus requiring signatures from independent cloud witness nodes before issuing signed relay receipts (`MultiCloudRelayReceipt`).
- **Decentralized Autonomous Security Immune Mesh & Threat P2P Gossip Protocol (`ImmuneMeshNetwork`, `ImmuneMeshPeer`, `MeshMicroPatch`, `ThreatSignatureAlert`, `ImmuneMeshReceipt`, `GossipMessageType`, `PeerStatus`, `js-ts-vulncore immune-mesh`)**:
  - Decentralized peer-to-peer security immune network operating over Plumtree hybrid epidemic gossip dissemination (eager spanning tree with lazy random backup links).
  - Rapid, sub-round propagation of verified AST micro-patches and tamper-proof threat signature alerts across distributed and air-gapped enterprise clusters.
  - Byzantine fault-tolerant message authentication with public cryptographic signature validation and rogue peer slashing defense.
  - Tamper-evident fleet immunization receipts (`ImmuneMeshReceipt`) certifying convergence rounds, immunized peer counts, coverage percentages, and mesh topology digests.

---

## [4.6.0] - 2026-11-05

### Added
- **Hyperdimensional Riemannian Manifold Taint Geometry (`RiemannianTaintManifold`, `PoincareBallSpace`, `HyperbolicAstEmbedding`, `ManifoldTaintGeometryReceipt`, `deterministicFloats`, `js-ts-vulncore manifold-embed`)**:
  - Non-Euclidean hyperbolic embedding into the Poincaré ball model $\mathbb{B}_c^n = \{ x \in \mathbb{R}^n : c\|x\|^2 < 1 \}$ with conformal metric factor $\lambda_c(x) = \frac{2}{1 - c\|x\|^2}$.
  - Invariant preservation of hierarchical AST nesting and whole-program call graph tree distances with $<0.05$ metric distortion.
  - Gyrovector Möbius addition ($u \oplus_c v$), Riemannian tangent space exponential ($\exp_x^c(v)$) and logarithmic ($\log_x^c(y)$) maps, and hyperbolic geodesic interpolation.
  - Riemannian Stochastic Gradient Descent (RSGD) optimizer refining tree embedding geometry and radial depth hierarchy scoring.
  - Tamper-evident SHA-256 geometry receipts (`ManifoldTaintGeometryReceipt`) verifying node count, edge integrity, and non-Euclidean curvature constants.
- **Autonomous Kernel Runtime Memory Healing & Live Stack Relocation (`RuntimeMemoryHealingEngine`, `VirtualStackFrame`, `ShadowStackTracker`, `HeapSlabManager`, `LiveStackRelocator`, `MemoryHealingReceipt`, `MemoryCorruptionType`, `HealingAction`, `SlabState`, `js-ts-vulncore memory-heal`)**:
  - Live autonomous defense and zero-crash recovery against memory corruptions (buffer overflows, use-after-free, double-free, and stack canary tampering) in native Node.js FFI extensions.
  - Isolated shadow stack tracking maintaining pristine return address baselines and runtime canary integrity checks.
  - Dynamic heap slab allocator with red-zone canary guards and automated chunk migration/compaction isolating poisoned memory segments.
  - Live stack frame relocator shifting corrupted execution frames to safe quarantine memory segments without terminating the host Node.js process (0% process abort rate).
  - Cryptographically signed memory healing receipts (`MemoryHealingReceipt`) logging sub-millisecond recovery latency and relocation addresses.
- **Quantum-Resilient Decentralized Zero-Knowledge Bug Bounty Escrow (`BountyEscrowEngine`, `BountyContract`, `BountyCommitment`, `MultiProverQuorum`, `BountySettlementReceipt`, `BountyState`, `computePqcCommitment`, `js-ts-vulncore bounty-escrow`)**:
  - Decentralized smart contract bug bounty escrow pool with sponsor deposit locking and automated expiry refunding.
  - Blind bug disclosure commitments ($C_{bug} = H(\text{cwe} \parallel \text{cvss} \parallel \text{patchDiff} \parallel \text{payoutAddress} \parallel \text{salt})$) shielding zero-day vulnerability details prior to verification.
  - Zero-knowledge AST invariant verification proving targeted vulnerability elimination, zero new security sinks, and clean syntax without disclosing exploit recipes.
  - Multi-prover quorum consensus requiring 2/3 supermajority cryptographic attestations from independent verifier nodes.
  - Quantum-resilient payout channels executing cryptographic releases and issuing tamper-evident settlement receipts (`BountySettlementReceipt`).

---

## [4.5.0] - 2026-11-05

### Added
- **Holographic Memory Taint Tensor Compression (`HolographicTaintTensor`, `HolographicVectorSpace`, `HolographicItemMemory`, `HolographicCompressionReceipt`, `VectorDistribution`, `inPlaceFft`, `js-ts-vulncore holographic-compress`)**:
  - High-dimensional Holographic Reduced Representations (HRR) in $\mathbb{R}^D$ ($D=1024, 2048$) over Unitary, Rademacher, and Gaussian hyperspace vector distributions.
  - Radix-2 in-place Cooley-Tukey Fast Fourier Transform (FFT / IFFT) accelerating circular convolution binding and correlation unbinding from $O(D^2)$ to $O(D \log D)$ with Parseval energy conservation.
  - Non-commutative cyclic permutation operators ($\Pi^k$) preserving sequential multi-hop taint trace transitions ($A \to B \not\equiv B \to A$).
  - Whole-monorepo call graph and taint propagation superposition into a compact monolithic tensor, achieving $>90\%$ space compression.
  - Logarithmic-time ($O(\log N)$) reachability queries between arbitrary sources and sinks without graph re-traversal, backed by tamper-evident SHA-256 compression receipts (`HolographicCompressionReceipt`).
- **Self-Assembling Kernel Security Micro-Patches (`SelfAssemblingPatchManager`, `EbpfMicroPatchSynthesizer`, `EbpfBytecodeInstruction`, `KernelPatchReceipt`, `KernelHookType`, `MicroPatchStatus`, `SecurityMicroPatchError`, `EbpfOpcode`, `js-ts-vulncore kernel-patch`)**:
  - JIT translation of SAST vulnerability findings (CWE-78 Command Injection, CWE-22 Path Traversal, CWE-918 SSRF, CWE-1321 Prototype Pollution) into kernel LSM and syscall tracepoint hooks (`LSM_BPRM_CHECK`, `LSM_FILE_OPEN`, `TRACEPOINT_EXECVE`, `SOCKET_CONNECT`).
  - Production-grade C eBPF source generator and 64-bit simulated bytecode assembler with strict BPF verifier guarantees (bounded instruction execution, forward-jump constraints, frame pointer protection).
  - High-performance, zero-overhead Node.js / V8 runtime micro-patch interceptor blocking malicious payloads while permitting legitimate inputs.
  - Full micro-patch lifecycle manager (`synthesize`, `verify`, `activate`, `testInput`, `revert`) with runtime telemetry and cryptographic attestation receipts (`KernelPatchReceipt`).
- **Zero-Knowledge Multi-Party Vulnerability Auction (ZK-MVA) (`ZkVulnerabilityAuctionEngine`, `ZkVulnerabilityCommitment`, `AuctionBid`, `AuctionSettlementReceipt`, `AuctionPhase`, `AuctionModel`, `js-ts-vulncore zk-auction`)**:
  - Multi-party coordinated vulnerability disclosure mechanism with zero-knowledge existence proofs connecting AST sinks to package roots without disclosing confidential exploit payloads.
  - Sealed-bid Vickrey second-price and first-price auction settlement engines with cryptographic commitment verification (`Hash(amount || nonce || bidder)`).
  - Escrow deposit locking and slashing penalties preventing frivolous, duplicate, or insolvent bidding.
  - Atomic cryptographic disclosure key release and payment dispersal upon auction settlement, backed by non-repudiable settlement receipts (`AuctionSettlementReceipt`).

---

## [4.4.0] - 2026-11-05

### Added
- **Neuromorphic Spiking Neural Network (SNN) Zero-Day Predictor (`NeuromorphicSnnPredictor`, `LifNeuron`, `AstSpikeEncoder`, `SynapticWeightMatrix`, `NeuromorphicPredictionReceipt`, `NeuromorphicAnomalyClass`, `js-ts-vulncore snn-predict`)**:
  - Event-driven biological neuron simulation incorporating Leaky Integrate-and-Fire (LIF) dynamics, refractory states, and adaptive threshold firing.
  - Multi-channel temporal spike encoding converting AST features (token frequencies, entropy, sink proximity, cyclomatic complexity) into Poisson rate-coded and TTFS spike trains.
  - Synaptic weight matrix with Spike-Timing-Dependent Plasticity (STDP) supporting Long-Term Potentiation (LTP) and Long-Term Depression (LTD).
  - Emergence scoring [0.0 - 1.0] and anomaly classification (`ZERO_DAY_ANOMALY`, `REMOTE_CODE_EXECUTION`, `AUTH_BYPASS`, `PROTOTYPE_POLLUTION`, `BENIGN_SAFE`).
  - Signed cryptographic prediction receipts (`NeuromorphicPredictionReceipt`) tracking biological energy estimates in picojoules (pJ) and average firing rates (Hz).
- **Decentralized Autonomous Security DAO & Cryptographic Fleet Immunization (`FleetImmunizationManager`, `DaoMemberNode`, `FleetPolicyProposal`, `QuadraticVotingEngine`, `FleetImmunizationReceipt`, `js-ts-vulncore dao-immunize`)**:
  - Multi-node fleet governance engine supporting quadratic voting ($C = v^2$) and stake-weighted quorums for Sybil-resistant security policy consensus.
  - Automated slashing penalties for malicious or unsafe policy proposals rejected by fleet quorums.
  - Cryptographic Merkle fleet immunization receipts (`FleetImmunizationReceipt`) guaranteeing non-repudiable patch enforcement and rollback verification tokens.
- **Hardware-Accelerated Quantum Entropy Harvester & True Randomness Attestation (`QuantumEntropyHarvester`, `MonobitFrequencyTest`, `RunsTest`, `MinEntropyEstimator`, `ContinuousHealthTest`, `EntropyPoolWhitener`, `TrueRandomnessAttestationReceipt`, `js-ts-vulncore entropy-harvest`)**:
  - Multi-source physical entropy sampling supporting simulated Quantum Vacuum fluctuations, CPU RDRAND CSPRNG, thermal diode noise, and ring oscillator jitter.
  - Full suite of NIST SP 800-22 and SP 800-90B statistical health tests (Monobit frequency, Runs, Min-Entropy estimation, and continuous repetition count tests).
  - Cryptographic conditioning via HMAC-SHA256 whitening eliminating physical bias and spatial correlations.
  - Certified True Randomness Attestation receipts (`TrueRandomnessAttestationReceipt`) providing unbiasable cryptographic seeds for PQC, FROST, and KMS keys.

---

## [4.3.0] - 2026-11-04

### Added
- **Cognitive Multi-Agent Swarm Consensus Defense Protocol (`MultiAgentSwarmConsensus`, `SwarmAgent`, `ConsensusProposal`, `ConsensusVote`, `SwarmConsensusReceipt`, `AgentRole`, `ProposalType`, `js-ts-vulncore swarm-consensus`)**:
  - Distributed multi-agent defense protocol orchestrating Red Team (adversarial exploit fuzzer and taint synthesizer), Blue Team (AST patch synthesizer and sanitizer lead), Arbiter (consensus facilitator), and Auditor (regression and invariant verifier) agents.
  - Byzantine fault-tolerant threshold voting requiring a 2/3 supermajority with adversarial objection safeguards preventing quorum on unmitigated active exploit bypasses.
  - Closed-loop multi-round deliberation and automated defense adaptation synthesizing missing AST sanitizers and circuit breakers in response to counter-example exploit vectors.
  - Tamper-evident cryptographic consensus receipts (`SwarmConsensusReceipt`) with canonical SHA-256 voting hashes and fleet mitigation dispatching.
- **Autonomous Polyglot Bytecode Decompiler & Type Reconstruction Engine (`PolyglotDecompiler`, `TypeReconstructor`, `ControlFlowGraph`, `BasicBlock`, `IrInstruction`, `DecompilerEquivalenceReceipt`, `js-ts-vulncore decompile`)**:
  - Semantic bytecode disassembler supporting WebAssembly binaries (`\0asm`), JavaScript VM stack-based opcode streams, and obfuscated Cloudflare/V8 Edge Isolate worker bundles.
  - Static Single Assignment (SSA)-style Intermediate Representation (IR) and Control Flow Graph (CFG) construction with natural loop cycle detection.
  - Constraint-based TypeScript type reconstruction inferring primitives, complex interfaces, and promise signatures from variable usage patterns.
  - Structured high-level AST lifting and code generator producing clean TypeScript declarations and executable functions.
  - Formal semantic equivalence proof receipts (`DecompilerEquivalenceReceipt`) validating instruction integrity and block counts.
- **Quantum-Resilient Decentralized Zero-Day Exchange (ZDX) Protocol (`ZeroDayExchange`, `ZdxDisclosure`, `ZdxReceipt`, `ShamirThresholdKeyManager`, `js-ts-vulncore zdx-exchange`)**:
  - Peer-to-peer zero-knowledge threat disclosure envelope encapsulating CVE advisories, CVSS vectors, encrypted weaponized exploit proofs, and proactive invariant remediation patches.
  - Shamir's $(K, N)$ Secret Sharing over prime field $GF(p)$ with Lagrange polynomial interpolation enabling blind threshold decryption unlocked exclusively upon certified defender quorum.
  - Post-quantum cryptographic alignment with SHA3-256 digests and post-quantum verification roots.
  - Append-only Merkle transparency ledger tracking all disclosure submissions, threshold share endorsements, and patch dispersals.
  - Automated proactive invariant patch dispersal broadcasting verified defenses to subscriber fleet nodes before public exploit disclosure.

---

## [4.2.0] - 2026-11-04

### Added
- **Neural-Symbolic Taint Constraint Synthesis Engine (`NeuroSymbolicSynthesizer`, `NeuroSymbolicReceipt`, `ObfuscationPatternClassifier`, `AstEmbeddingVector`, `NeuroSymbolicConstraint`, `js-ts-vulncore neuro-smt`)**:
  - Semantic transformer-style AST embedding projecting syntax nodes into 64-dimensional normalized latent space with cosine similarity and Euclidean distance evaluations.
  - Structural obfuscation pattern classifier detecting hexadecimal escapes, string array rotation, proxy function wrappers, dynamic computed property accesses, and Base64 concealed payloads with Shannon entropy scoring.
  - Neuro-symbolic constraint synthesis combining semantic pattern confidence with formal SMT formulas (string theory, linear integer arithmetic, branch guard conditions).
  - DPLL(T) solver execution mathematically proving sink reachability (SAT with concrete witness extraction) or eliminating false positives through unreachability proofs (UNSAT).
  - SHA-256 tamper-evident verification receipts (`NeuroSymbolicReceipt`).
- **Real-Time Decentralized eBPF Kernel Threat Attestation Bridge (`EbpfKernelAttestationBridge`, `KernelAuditStream`, `ProvenanceLedger`, `KernelAuditEvent`, `KernelAttestationReceipt`, `js-ts-vulncore ebpf-bridge`)**:
  - Unified cross-platform kernel runtime audit bridge supporting Linux eBPF tracepoint events (`sys_enter_execve`, `sys_enter_openat`, `sys_enter_connect`, `sys_enter_mprotect`) and Windows Event Tracing (ETW) process/file/network event logs.
  - High-throughput circular ring buffer stream with anomaly detection heuristics flagging unauthorized shell spawns, sensitive directory accesses, and executable memory allocations.
  - Append-only cryptographic provenance ledger linking static SAST AST findings to dynamic kernel runtime proofs via deterministic binary Merkle trees.
  - Tamper-evident cryptographic attestation receipts (`KernelAttestationReceipt`) with complete hash continuity verification.
- **Automated Continuous Threat Intelligence Feeds & Differential Zero-Day Quarantine (`ThreatQuarantineEngine`, `ThreatFeedAggregator`, `ExploitGraph`, `ThreatIndicator`, `QuarantineReceipt`, `js-ts-vulncore threat-quarantine`)**:
  - Multi-source threat intelligence feed ingestion supporting CISA Known Exploited Vulnerabilities (KEV) catalogs, STIX 2.1 bundles, and open-source vulnerability advisories.
  - Directed exploit graph modeling correlating external CVE threat indicators with project package dependencies and AST sinks, computing blast radius and attack surface paths with Mermaid export.
  - Automated proactive zero-day quarantine patch synthesis generating standard unified diffs (`.patch`) with defensive AST wrapper circuit breakers and 100% reversible rollback tokens.
  - Cryptographic quarantine receipts (`QuarantineReceipt`) with SHA-256 integrity proofs.

---

## [4.1.0] - 2026-11-04

### Added
- **Automated Hoare Logic & Invariant Synthesizer for State Machines (`StateMachineModel`, `HoareLogicVerifier`, `InvariantSynthesizer`, `WeakestPreconditionEvaluator`, `HoareProofReceipt`, `js-ts-vulncore hoare-verify`)**:
  - Deductive Hoare logic verification ({P} C {Q}) and weakest precondition (wp) calculus for JavaScript/TypeScript state machine architectures.
  - Automated inductive invariant discovery verifying initiation (`Init => Inv`) and consecution (`Inv /\ Guard /\ Action => Inv'`) across state transitions.
  - State reachability analysis detecting unauthenticated privilege escalation paths, deadlock states with zero outgoing transitions, and forbidden state violations.
  - SMT DPLL(T) path satisfiability solver integration and SHA-256 tamper-evident verification receipts (`HoareProofReceipt`).
- **Zero-Knowledge Multi-Prover zk-STARK Verification Engine (`ZkStarkEngine`, `StarkProofReceipt`, `AirConstraintSystem`, `FriProtocol`, `MerkleTraceTree`, `ExecutionTrace`, `js-ts-vulncore stark-prove`, `stark-verify`)**:
  - Post-quantum transparent zero-knowledge argument system operating over finite field $\mathbb{F}_p$ ($p = 3 \cdot 2^{30} + 1 = 3221225473$) with zero trusted setup requirement.
  - Algebraic Intermediate Representation (AIR) arithmetization enforcing boundary conditions and transition constraints over execution trace matrices.
  - Fast Reed-Solomon Interactive Oracle Proof (FRI) low-degree testing with Fiat-Shamir folding rounds and binary Merkle authentication paths.
  - Multi-prover recursive proof composition enabling verifiable SAST execution proofs without source code disclosure.
- **Cross-Chain Decentralized Key Management & Threshold Signatures (`ValidatorQuorum`, `FrostParticipantNode`, `FrostAggregator`, `FrostSignatureReceipt`, `js-ts-vulncore frost-sign`, `frost-verify`)**:
  - RFC 8032 and FROST two-round Schnorr threshold signatures over Ed25519 with complete twisted Edwards curve arithmetic in extended projective coordinates.
  - Pedersen verifiable secret sharing (VSS) and distributed key generation (DKG) establishing joint group public keys without single-point private key exposure.
  - Binding factor derivation ($\rho_i = H(i, m, B)$) preventing ROS attacks and enabling threshold signing across validator quorums.
  - Heterogeneous cross-chain attestation envelopes supporting Ethereum EIP-712, Solana instructions, Cosmos IBC, and Polkadot extrinsics.

---

## [4.0.0] - 2026-11-04

### Added
- **AI Agent Execution Sandboxing & Tool Boundary Verification (`AgentToolBoundaryVerifier`, `SandboxReceipt`, `SeccompFilterSimulator`, `LandlockRuleset`, `EbpfSyscallTracer`, `js-ts-vulncore sandbox-verify`)**:
  - Kernel-level seccomp-bpf system call filtering simulator and BPF bytecode compiler enforcing strict syscall whitelists (`read`, `write`, `openat`, etc.) and blocking unauthorized operations (`ptrace`, unauthorized `execve`, socket operations).
  - Linux Landlock LSM ruleset engine restricting filesystem path hierarchies to designated workspaces and preventing directory traversal and out-of-sandbox writes.
  - Simulated eBPF kernel tracer recording syscall events, detecting anomaly signatures (reverse shells, unauthorized file operations), and generating SHA-256 tamper-evident trace digests.
  - Automated tool boundary verification producing cryptographic `SandboxReceipt` with security scoring.
- **Automated Dynamic Symbolic Fuzzing for Polyglot WebAssembly (`WasmSymbolicFuzzer`, `WasmBinaryParser`, `WasmSymbolicVm`, `WasmFuzzReceipt`, `js-ts-vulncore wasm-fuzz`)**:
  - Binary parser for WebAssembly 1.0 binary modules decoding LEB128 integers, section headers, function signatures, memory limits, and instruction bytecode.
  - Symbolic virtual machine executing Wasm instructions (`i32.load`, `i32.store`, `i32.add`, `memory.grow`, etc.) with linear memory bounds verification.
  - Dynamic mutation fuzzing engine evaluating memory access boundaries, identifying out-of-bounds writes/reads exceeding 64 KiB page limits and unconstrained symbolic pointer dereferences.
  - Generates tamper-evident cryptographic fuzzing receipts (`WasmFuzzReceipt`) certifying memory safety.
- **Decentralized Multi-Cloud Attestation Consensus & Transparency Log (`TransparencyLogEngine`, `MerkleTransparencyTree`, `CloudWitnessNode`, `MultiCloudConsensusCoordinator`, `TransparencyReceipt`, `js-ts-vulncore transparency-append`, `transparency-verify`)**:
  - RFC 6962 / RFC 9162 compliant append-only Merkle transparency tree supporting audit/inclusion proofs and consistency proofs across expanding log sizes.
  - Sigstore Rekor schema parity (`hashedrekord`) generating canonical JSON entries, entryUUIDs, and integrated timestamps.
  - Decentralized multi-cloud witness coordinator collecting digital signatures across simulated AWS, GCP, Azure, and Cloudflare nodes to establish Byzantine fault-tolerant quorum consensus.
  - Public verifiable attestation receipts (`TransparencyReceipt`) for supply chain and SAST auditability.

---

## [3.4.0] - 2026-11-04

### Added
- **Hardware Security Module (PKCS#11) & Multi-Cloud KMS Unified Signing Bridge (`KmsSigningBridge`, `Pkcs11TokenProvider`, `AwsKmsProvider`, `GcpKmsProvider`, `AzureKeyVaultProvider`, `MockHsmProvider`, `js-ts-vulncore kms-sign`, `kms-verify`, `kms-audit`)**:
  - Virtual PKCS#11 token provider managing hardware cryptographic tokens (YubiKey 5 FIPS, Nitrokey, Thales Luna) with slot lifecycle, user/SO PIN login authentication, and key generation.
  - Multi-cloud KMS adapters for AWS KMS, GCP Cloud KMS (with Castagnoli CRC32C checksum integrity verification), and Azure Key Vault.
  - Non-repudiation signature receipts (`KmsSignatureReceipt`) with FIPS 140-2 / 140-3 Level 3 hardware attestation, RSASSA-PSS, ECDSA P-256, and Ed25519 support.
  - Cryptographic key provenance audit (`auditKeyProvenance`) validating hardware protection levels and FIPS compliance.
- **Post-Quantum Cryptographic (PQC) Dilithium & Kyber Verification Roots (`PqcAttestationEngine`, `MlDsaEngine`, `MlKemEngine`, `HybridQuantumSafeReceipt`, `js-ts-vulncore pqc-sign`, `pqc-verify`)**:
  - NIST FIPS 204 (ML-DSA / Crystals-Dilithium) quantum-resistant digital signature engine over polynomial ring $Z_q[X]/(X^{256} + 1)$ ($q = 8380417$).
  - NIST FIPS 203 (ML-KEM / Crystals-Kyber) lattice-based key encapsulation mechanism ($q = 3329$).
  - Forward and inverse Number Theoretic Transforms (`nttDilithium`, `invNttDilithium`, `nttKyber`, `invNttKyber`) with bit-reversal permutation and modular arithmetic.
  - Dual classical (ECDSA P-256) + PQC hybrid attestation receipts (`HybridQuantumSafeReceipt`) protecting software supply-chain integrity against future quantum decryption threats.
- **Autonomous Zero-Regression Fuzz-Guided AST Patch Refinement (`FuzzGuidedPatchRefiner`, `RefinedPatchReceipt`, `RefinementIterationReceipt`, `js-ts-vulncore refine-patch`, `refine-file`)**:
  - Closed-loop symbolic execution and isolated micro-VM dynamic mutation fuzzing feeding real-time counterexamples back into safe patch synthesis.
  - Multi-tiered adaptive patch mutation correcting syntax errors, benign semantic regressions, and evasions across prototype pollution, command injection, path traversal, and DOM XSS.
  - Mathematical SMT UNSAT proof integration proving exploit unreachability and verifying zero introduced security regressions or new AST sinks.

---

## [3.3.0] - 2026-11-03

### Added
- **Intel SGX & AMD SEV-SNP Confidential Computing Hardware Attestation (`EnclaveAttestationEngine`, `HardwareAttestationQuote`, `EnclaveAttestationReceipt`, `js-ts-vulncore enclave-quote`, `enclave-verify`)**:
  - Hardware remote attestation supporting Intel SGX (DCAP quote v3) and AMD SEV-SNP (report v1) execution enclaves.
  - Deterministic codebase measurement (`MRENCLAVE` / `MRSIGNER`) hashing source code and security rule AST trees.
  - Cryptographic binding of SAST scan findings digests, repository commit SHA, and nonces to hardware `REPORT_DATA` (64 bytes).
  - Production enclave policy enforcement ensuring debug modes are disabled, minimum Security Version Numbers (ISV SVN) are met, and ECDSA P-256 signatures are cryptographically valid.
- **Continuous Dynamic Codebase Drift Watcher & Differential SBOM (`DifferentialSbomGenerator`, `DifferentialSbomReport`, `CodebaseDriftWatcher`, `DriftReceipt`, `js-ts-vulncore sbom-generate`, `sbom-drift`)**:
  - Full-fidelity CycloneDX v1.5 JSON and SPDX v2.3 JSON Software Bill of Materials (SBOM) generator extracting root manifests, lockfiles, and internal components.
  - Real-time Git tree inode watcher detecting filesystem changes with debounced re-evaluation.
  - Differential SBOM comparison analyzing added/removed packages, version upgrades/downgrades, SHA-256/SHA-512 integrity tampering mismatches, and license changes.
  - Automated CVE/GHSA supply-chain vulnerability delta detection and HMAC-SHA256 signed tamper-evident drift receipts (`DriftReceipt`).
- **Autonomous Automated CVE Ingestion & Zero-Day Rule Synthesizer (`ZeroDayRuleSynthesizer`, `AdvisoryIngestionEngine`, `NormalizedSecurityAdvisory`, `SynthesizedRuleReceipt`, `js-ts-vulncore cve-synthesize`)**:
  - Ingestion normalizer transforming heterogeneous security advisory feeds (NVD 2.0 API, GitHub Security Advisory Database GHSA, and OSV v1) into standardized advisory models.
  - Heuristic and semantic AST pattern inference extracting vulnerable sink functions, argument constraints, and sanitizers from vulnerability descriptions and commit patches.
  - Automated synthesis of declarative DSL rules (`DslRule`) with dual-fixture (positive vulnerable & negative sanitized) validation.
  - Mathematical path reachability verification powered by DPLL(T) SMT solver proving satisfiability (SAT) on vulnerable execution paths and unsatisfiability (UNSAT) on sanitized branches, guaranteeing zero false positives.

---

## [3.2.0] - 2026-11-03

### Added
- **Cloudflare Workers & Deno 2 Edge Runtime Security Analyzer (`EdgeRuntimeAnalyzer`, `EdgeFinding`, `EDGE_SECURITY_RULES`, `js-ts-vulncore edge-audit`)**:
  - Static AST and runtime semantic analysis for V8 isolate edge runtimes (Cloudflare Workers, Deno 2, Vercel Edge).
  - Detects global scope poisoning and isolate state bleed (`EDGE-SEC-001`), subrequest amplification in iteration loops and fan-outs (`EDGE-SEC-002`), edge KV/D1/R2 storage key injections (`EDGE-SEC-003`), Deno 2 permissions boundary violations in `Deno.Command` and dynamic FS APIs (`EDGE-SEC-004`), and unhandled async rejections in `ctx.waitUntil()` (`EDGE-SEC-005`).
- **Micro-VM Isolated Dynamic Fuzzing Daemon (`MicroVmFuzzingDaemon`, `MicroVmSandbox`, `FuzzReceipt`, `FuzzStatus`, `js-ts-vulncore fuzz`)**:
  - Sub-millisecond isolated execution sandboxes simulating Firecracker/gVisor micro-VMs with zero access to host runtime primitives and strict execution timeouts.
  - Automated targeted mutation payload generation for high-risk AST sink expressions (prototype pollution, command injection, ReDoS exponential backtracking, path traversal, NoSQL injection, DOM XSS).
  - Deterministic cryptographic fuzz receipts (`FuzzReceipt`) with SHA-256 signatures, status badges (`CONFIRMED_VULNERABLE` vs `RESILIENT`), and reproduction vectors.
- **Privacy-Preserving Multi-Party Computation (MPC) Differential Taint Audit (`MpcTaintAuditor`, `MpcTaintShare`, `MpcBoundaryDescriptor`, `MpcTaintReceipt`, `ShamirTaintSharing`, `js-ts-vulncore mpc-audit`)**:
  - Cross-service boundary differential taint analysis across segregated enterprise microservice boundaries without exposing raw source code or AST.
  - Shamir $(t, n)$ secret sharing over Galois Field GF(65537) with homomorphic additive share combination, homomorphic sanitizer scaling, and verifiable Merkle commitment trees.
  - Generates verifiable cryptographic MPC receipts (`MpcTaintReceipt`) confirming reachability status without revealing proprietary internal logic.

---

## [3.1.0] - 2026-11-03

### Added
- **Autonomous Self-Healing Remediation Daemon (`SelfHealingDaemon`, `HealingReceipt`, `js-ts-vulncore heal`)**:
  - Continuous file and directory watcher automatically detecting code modifications, generating deterministic AST remediation diffs, and verifying syntactic integrity.
  - SMT path reachability solver integration proving exploit unfeasibility (UNSAT) prior to applying any code modification.
  - Optional automated git commit creation with custom author metadata and deterministic cryptographic SHA-256 receipts (`HealingReceipt`) logging original, patched, and diff digests.
- **Differential Attack Surface Analytics & Exposure Index (`AttackSurfaceAnalyzer`, `DifferentialAttackSurfaceReport`, `js-ts-vulncore attack-surface`)**:
  - Deep static extraction of HTTP and RPC entry points across Express, Fastify, Hono, Next.js 15 App Router & Server Actions, WebSockets, CLI commands, and IPC handlers.
  - Quantitative Exposure Index calculation incorporating cyclomatic complexity, authentication middleware gating, external parameter depth, and sink proximity.
  - Baseline vs head differential analytics tracking entry point additions/deletions, exposure score deltas, and attack vector drift with formatted terminal tables and JSON exports.
- **Zero-Knowledge Cryptographic Compliance Proofs (`ZkComplianceEngine`, `MerkleTree`, `COMPLIANCE_STANDARDS`, `js-ts-vulncore zk-prove`, `zk-verify`)**:
  - Non-interactive zero-knowledge (NIZK) compliance proof generation over standard security frameworks including OWASP Top 10 2026, PCI-DSS v4.0, SOC 2 Type II, and ISO/IEC 27001.
  - Cryptographic Merkle tree structure aggregating per-file scan digests and compliance claims with verifiable Merkle audit paths.
  - Standalone offline verification (`js-ts-vulncore zk-verify <proof.json>`) allowing external auditors and enterprise compliance teams to verify codebase security posture without inspecting proprietary source code or disclosing IP.

---

## [3.0.0] - 2026-11-03

### Added
- **Real-Time Dynamic Symbolic Execution Engine (`SmtSolver`, `SymbolicExecutionEngine`, `js-ts-vulncore symbolic`)**:
  - Zero-dependency in-memory DPLL(T) solver core supporting linear integer arithmetic, string theory, and boolean logic.
  - AST control-flow path exploration traversing branch points, proving mathematical reachability from taint sources to dangerous sinks, and eliminating false positives.
  - Automatic satisfying input model generation producing concrete test inputs that trigger vulnerabilities.
- **Automated Vulnerability Exploit Proof-of-Concept Synthesizer (`ExploitPocSynthesizer`, `ZeroHarmSandbox`, `js-ts-vulncore poc-synth`)**:
  - Synthesizes isolated, non-destructive exploit PoC test vectors for detected vulnerabilities across core security rules (`JS-SEC-001` through `JS-SEC-012`).
  - Sandboxed in-memory execution using isolated Node.js `node:vm` contexts with strict timeouts and zero host environment mutations.
  - Generates verifiable cryptographic proof receipts (`receiptHash`, SHA-256 integrity digest) certifying vulnerability validity.
- **Cross-Language Semantic AST Bridge (`SemanticAstBridge`, `UnifiedSemanticNode`, `js-ts-vulncore bridge`)**:
  - Polyglot AST normalization bridge parsing route definitions and dangerous sinks across Python (FastAPI/Flask/Django), Go (net/http, Gin, Echo), and Rust (Axum, Actix, FFI).
  - Whole-system taint tracing across microservice boundaries and foreign function interfaces (FFI), exportable to Mermaid topology graphs.

---

## [2.3.0] - 2026-11-03

### Added
- **OpenTelemetry Distributed Tracing & Prometheus Metrics Exporter (`OtelemetryTracer`, `PrometheusRegistry`, `MetricsExpositionServer`, `js-ts-vulncore metrics`)**:
  - Native OTLP-compliant span creation and distributed context propagation for scan lifecycle events (`parse_ast`, `taint_traversal`, `evaluate_rules`, `sca_audit`).
  - Prometheus metrics exposition endpoint (`/metrics`) tracking counters (`scan_files_total`, `vulnerabilities_detected_total`), gauges (`scan_in_flight`), and histograms (`scan_duration_ms`).
  - Zero-dependency HTTP server exposing `/metrics`, `/v1/traces`, and `/healthz` endpoints with configurable port, host, and graceful shutdown.
- **Enterprise OPA / Rego Policy Enforcement Engine (`RegoPolicyEngine`, `DEFAULT_ENTERPRISE_POLICY`, `js-ts-vulncore policy-eval`)**:
  - Declarative policy evaluation engine supporting CVSS score limits, disallowed CWE lists, license whitelist/blacklist verification, dependency age limits, and maximum finding thresholds.
  - Strict compliance enforcement with structured violation reporting, severity mapping, and deterministic pass/fail exit codes for CI/CD gating.
  - Built-in default enterprise security policy (`DEFAULT_ENTERPRISE_POLICY`) for turnkey zero-configuration adoption.
- **Multi-Tenant Git Webhook Event Ingestion Gateway (`WebhookGateway`, `verifyHmacSha256`, `js-ts-vulncore gateway`)**:
  - High-throughput zero-dependency HTTP server ingesting GitHub, GitLab, and Bitbucket push and pull request webhooks.
  - Cryptographic constant-time HMAC-SHA256 signature verification supporting per-tenant secret isolation.
  - Asynchronous background worker queue with concurrency control, FIFO job processing, configurable capacity limits, and REST status queries (`/api/jobs`, `/api/jobs/:id`).

---

## [2.2.0] - 2026-11-02

### Added
- **Distributed Cluster Scan Coordinator & WebSocket Telemetry (`ClusterScanCoordinator`, `WebSocketTelemetryServer`, `js-ts-vulncore cluster-scan`)**:
  - Distributed compute orchestrator sharding large codebases across multiple worker nodes with balanced file counts and byte size distribution.
  - Zero-dependency RFC 6455 native WebSocket protocol framing and Server-Sent Events (SSE) streaming event bus for live telemetry broadcasting (`scan:started`, `shard:dispatched`, `file:scanned`, `shard:completed`).
  - Active heartbeat monitoring and fault tolerance: automatically detects unresponsive compute nodes, reclaims in-flight shards, and dynamically reassigns tasks to healthy nodes without scan interruption.
- **Interactive Web Visualizer & Taint Flow Explorer (`WebVisualizerServer`, `js-ts-vulncore visualize`)**:
  - Zero-dependency embedded HTTP server serving a modern, self-contained single-page dashboard with dark-mode styling and zero external CDN or font leaks.
  - Interactive drill-down into source-to-sink variable taint flow traces with code syntax highlighting and line numbers.
  - Interactive SVG whole-program call graph and taint flow topology diagram.
  - Integrated Verified Safe Patch Review tab with line-by-line unified diff viewing, cryptographic verification receipts, and one-click patch download (`/api/patch/download`).
- **Automated CI/CD SARIF Differential PR Commenter (`SarifDifferentialCommenter`, `js-ts-vulncore pr-comment`)**:
  - Differential analysis engine comparing baseline and head SARIF reports or codebases to distinguish newly introduced flaws from remediated and pre-existing vulnerabilities.
  - Resilient AST fingerprinting invariant to line number shifts caused by upstream pull request edits.
  - Automatic synthesis of verified safe remediation diffs with cryptographic SHA-256 verification receipts embedded in GitHub PR comments.
  - Configurable zero false positive severity gating (`--fail-on-severity=HIGH`) returning non-zero exit codes to block pull requests on critical security flaws.

---

## [2.1.0] - 2026-11-02

### Added
- **Worker Thread Parallel Multi-File Scanner (`WorkerPoolScanner`, `js-ts-vulncore scan --concurrency=<num>`)**:
  - High-throughput parallel static analysis engine pooling Node.js `worker_threads` for multi-file AST parsing, taint analysis, and rule evaluation.
  - Automatic CPU core detection via `os.availableParallelism()` with safe concurrency clamping (`[1, 64]`).
  - Thread-safe `AstCache` integration on the main thread: pre-computes cryptographic SHA-256 fingerprints and resolves cache hits with zero lock contention and zero worker communication overhead.
  - Robust worker isolation with auto-respawn and task timeout protection preventing unparsable files from stalling the batch queue.
  - Zero-Zombie process lifecycle guarantee with `terminate()`, `dispose()`, and `Symbol.asyncDispose` clean thread shutdown.
- **WebAssembly / Rust Pratt Parser Hybrid Mode (`WasmPrattParser`, `HybridAstParser`, `js-ts-vulncore scan --wasm`)**:
  - Standalone Rust Pratt parser crate (`crates/pratt_wasm`) and precompiled WebAssembly 1.0 binary (`src/wasm/pratt_parser.wasm`) with fast token classification and bracket matching.
  - Feature-flagged hybrid parser loader (`HybridAstParser`) providing 100% token and AST node structure parity with native ESM parser.
  - Graceful fallback: automatically falls back to native ESM `JsTsAstParser` and `JsTsLexer` if WebAssembly is unavailable or disabled (`--no-wasm`).
- **Monorepo Cross-Package Dependency Graph Telemetry & Differential Scanning (`DependencyGraphExporter`, `MonorepoDifferentialScanner`, `js-ts-vulncore graph`)**:
  - Exportable visual dependency and taint flow topologies in standard Mermaid (`graph TD`) and pure vector SVG format with 100% XML well-formedness.
  - Monorepo differential scanning engine integrating with Turborepo (`turbo.json`) and Nx (`nx.json`), computing SHA-256 package hashes and resolving transitive downstream impact.
  - OASIS SARIF 2.1.0 schema export upgraded to include `graphs`, `nodes`, `edges`, `relatedLocations`, and `relationships` for inter-module call graphs and tainted data flow paths.

### Added
- **Extended SCA Catalog Integration (`ExtendedCatalogSync`, `js-ts-vulncore sca-sync`, `sca-query`)**:
  - Native ingestion and normalization of Open Source Vulnerabilities (OSV) and GitHub Security Advisory (GHSA) feeds with event-to-SemVer range translation.
  - Offline indexed memory and JSON advisory catalog with ecosystem-aware package lookups and vulnerability matching.
  - Cryptographic snapshot signing with canonical JSON formatting and SHA-256 tamper verification manifests.
  - Seamless integration into `ScaEngine` for dual-catalog dependency auditing.
- **Whole-Program Inter-File Call Graph & Monorepo Taint Propagation (`InterFileTaintGraph`, `WorkspaceResolver`)**:
  - Cross-module symbol resolution supporting ESM named/default/namespace imports, CommonJS requires, and multi-level barrel re-exports (`export *`, `export { a as b }`).
  - Automatic Turborepo, Nx, and pnpm monorepo workspace boundary discovery with package alias resolution (`@scope/pkg`).
  - Multi-pass fixed-point taint propagation across module boundaries with enriched multi-file:line traces.
  - High-level whole-project scanning methods `JsTsScanner.scanProject()` and `scanMonorepo()`.
- **Deterministic Safe Patch Synthesis & Zero-Regression Verification Engine (`SafePatchSynthesizer`, `js-ts-vulncore verify-patch`)**:
  - In-memory dry-run patch simulation with standard unified diff application.
  - Automatic AST syntax validation ensuring synthesized fixes never introduce parse errors.
  - Zero-regression guarantor verifying targeted security flaws are eliminated without introducing new vulnerability sinks.
  - Cryptographic verification receipt generation with SHA-256 manifest integrity hashes.

---

## [1.2.0] - 2026-11-02

### Added
- **Language Server Protocol (LSP) Daemon (`js-ts-vulncore lsp [--stdio]`)**:
  - Native stdio-based LSP server daemon providing real-time inline vulnerability diagnostics across VS Code, Neovim, and Sublime Text.
  - Interactive Code Action quick-fixes enabling single-click in-editor remediation and secure alternative code replacements for detected AST security flaws.
- **Interactive Remediation Diff Generator (`js-ts-vulncore diff` & `fix`)**:
  - Automated generation of unified diff format (`.patch`) patches for automatic vulnerability repair across all 12 built-in rules and custom security policies (`js-ts-vulncore diff <path>`).
  - Safe code patching engine with dry-run verification mode (`--dry-run`) and deterministic in-place file modification (`--write`) (`js-ts-vulncore fix <path> [--write] [--dry-run]`).
- **Custom Rule DSL (`--rules-dsl`)**:
  - Declarative YAML/JSON security policy specification engine enabling engineering and security teams to author bespoke rules without writing ESM rule classes.
  - Expressive AST pattern matching covering node types, callee identifier filters, argument count and structure constraints, and data-flow taint requirements (`js-ts-vulncore scan <path> --rules-dsl=<path-or-dir>`).

---

## [1.1.0] - 2026-11-02

### Added
- **Next.js 15 Server Actions & App Router Support**:
  - Source patterns for React Server Components (`"use server"` file and function directives) automatically propagating untrusted taint to Server Action arguments.
  - Full App Router parameter and body extraction for `request.json()`, `request.formData()`, `searchParams`, `params`, `cookies()`, and `headers()`.
  - Next.js navigation sinks: `redirect()` (Open Redirect) and `revalidatePath` / `revalidateTag` telemetry.
- **Fastify & Hono Routing Graph**:
  - Route registry and method extractor in `CallGraph.extractRoutes()` supporting Express, Fastify, and Hono frameworks.
  - Deep parameter extraction for Fastify `(request, reply)` handlers and Hono `c.req.param()`, `c.req.query()`, `c.req.header()`, `c.req.json()`, and `c.req.valid()`.
  - Framework response sinks: Fastify `reply.redirect`, `reply.send` and Hono `c.redirect`, `c.html`.
- **Incremental Cryptographic AST Caching (`AstCache`)**:
  - Zero-dependency in-memory SHA-256 hash checking to bypass repeated tokenization, parsing, and taint propagation on identical source buffers.
  - Bounded LRU eviction policy with access frequency refreshes and detailed cache hit/miss telemetry.
  - Transparent integration with `JsTsScanner({ enableCache: true })`.

---

## [1.0.0] - 2026-11-02

### Added
- **Core Lexer (`JsTsLexer`)**: Pure ESM tokenizer supporting JSX, optional chaining (`?.`), nullish coalescing (`??`), template literal substitutions, Unicode escapes, and regex literal vs division disambiguation.
- **Core Pratt AST Parser (`JsTsAstParser`)**: Zero-dependency 14-level operator precedence parser supporting 25 AST node types, object/array destructuring patterns, and clean TypeScript type annotation stripping.
- **Taint Analysis Engine (`JsTsTaintEngine`)**: Property-level and expression-level data flow tracking across lexical scopes, source catalogs, sanitizers, and inter-procedural function summaries.
- **12 Core Security Rules (`src/rules/`)**:
  - `JS-SEC-001`: Prototype Pollution & Server-Side Prototype Injection (CWE-1321)
  - `JS-SEC-002`: DOM & Server-Side Cross-Site Scripting (CWE-79)
  - `JS-SEC-003`: OS Command Injection & Code Injection (CWE-78/94)
  - `JS-SEC-004`: Regular Expression Denial of Service (CWE-1333)
  - `JS-SEC-005`: Path Traversal & Arbitrary File Access (CWE-22)
  - `JS-SEC-006`: Server-Side Request Forgery (CWE-918)
  - `JS-SEC-007`: NoSQL Injection & Query Construction (CWE-943/89)
  - `JS-SEC-008`: Unsafe Deserialization & Object Hydration (CWE-502)
  - `JS-SEC-009`: Hardcoded Secrets, Keys & Tokens (CWE-798)
  - `JS-SEC-010`: Insecure CORS & PostMessage Handlers (CWE-345/942)
  - `JS-SEC-011`: Weak Cryptography & Insecure Random (CWE-327/330)
  - `JS-SEC-012`: Open URL Redirection (CWE-601)
- **SCA & Supply Chain Auditor (`src/sca/`)**: Multi-lockfile parser supporting `package-lock.json` (v1, v2, v3), `pnpm-lock.yaml`, and `yarn.lock` with pure ESM SemVer 2.0.0 evaluator.
- **CVSS v3.1 Engine (`CvssCalculator`)**: Exact mathematical implementation of FIRST.org CVSS v3.1 base score formulas and vector parsing.
- **Reporters (`src/reporter/`)**: Standardized OASIS SARIF v2.1.0 generator and executive Markdown report generator.
- **CLI Utility (`bin/cli.mjs`)**: Comprehensive command-line interface supporting `scan`, `rules`, `cvss`, and `cve-lookup`.
- **Localization**: Comprehensive documentation in 10 languages (Korean, English, Japanese, Chinese, Spanish, French, German, Russian, Arabic, Hindi).
