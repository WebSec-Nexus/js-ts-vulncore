// Role: High-Performance JavaScript & TypeScript SAST + SCA Engine Entrypoint
// Flow: Public SDK Entrypoint -> Scanner Dispatcher -> AST, SCA, DSL & LSP Pipelines -> Standardized Report
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0

import fs from 'node:fs';
import path from 'node:path';
import { JsTsLexer } from './core/js_ts_lexer.mjs';
import { JsTsAstParser } from './core/js_ts_ast_parser.mjs';
import { JsTsTaintEngine } from './core/taint_engine.mjs';
import { CallGraph } from './core/call_graph.mjs';
import {
  WorkspaceResolver,
  ModuleSymbolTable,
  InterFileTaintGraph
} from './core/interfile_taint.mjs';
import { SourceSinkRegistry } from './core/source_sink_registry.mjs';
import { AstCache } from './core/ast_cache.mjs';
import { BaseRule, Finding } from './rules/base_rule.mjs';
import { RuleManager } from './rules/rule_manager.mjs';
import { DslRule } from './rules/dsl_rule.mjs';
import { DslRuleLoader, parseYaml } from './rules/dsl_loader.mjs';
import { DiffGenerator } from './remediation/diff_generator.mjs';
import { SafePatchSynthesizer, applyUnifiedDiff } from './remediation/patch_verifier.mjs';
import { LspServer } from './lsp/lsp_server.mjs';
import { ScaEngine } from './sca/sca_engine.mjs';
import {
  ExtendedCatalogSync,
  CURATED_EXTENDED_ADVISORIES,
  parseOsv,
  parseGhsa,
  canonicalizeJson,
  computeSha256
} from './sca/extended_catalog_sync.mjs';
import { CvssCalculator } from './cve/cvss_calculator.mjs';
import { CveKnowledgeBase } from './cve/cve_kb.mjs';
import { MarkdownReporter } from './reporter/markdown_reporter.mjs';
import { JsonReporter } from './reporter/json_reporter.mjs';
import { WorkerPoolScanner, getOptimalConcurrency } from './core/worker_pool.mjs';
import {
  isWasmSupported,
  loadWasmModule,
  WasmPrattParser,
  HybridAstParser
} from './core/wasm_parser_loader.mjs';

import {
  DependencyGraphExporter,
  MonorepoDifferentialScanner
} from './core/monorepo_telemetry.mjs';
import {
  ClusterScanCoordinator,
  ClusterWorkerNode
} from './cluster/cluster_coordinator.mjs';
import { WebSocketTelemetryServer } from './cluster/websocket_telemetry.mjs';
import { WebVisualizerServer } from './visualizer/web_visualizer.mjs';
import { SarifDifferentialCommenter } from './ci/differential_commenter.mjs';
import {
  OtelemetryTracer,
  Span,
  PrometheusRegistry,
  MetricsExpositionServer,
  generateTraceId,
  generateSpanId
} from './observability/telemetry_exporter.mjs';
import {
  RegoPolicyEngine,
  DEFAULT_ENTERPRISE_POLICY
} from './policy/rego_policy_engine.mjs';
import {
  WebhookGateway,
  verifyHmacSha256
} from './gateway/webhook_gateway.mjs';
import {
  SmtVariable,
  SmtExpression,
  PathConstraint,
  SmtSolver
} from './symbolic/smt_solver.mjs';
import {
  SymbolicPath,
  SymbolicExecutionEngine
} from './symbolic/symbolic_engine.mjs';
import {
  ZeroHarmSandbox,
  ExploitPocSynthesizer
} from './poc/exploit_synthesizer.mjs';
import {
  UnifiedSemanticNode,
  SemanticAstBridge
} from './bridge/cross_language_bridge.mjs';
import {
  SelfHealingDaemon,
  HealingReceipt
} from './healing/self_healing_daemon.mjs';
import {
  AttackSurfaceAnalyzer,
  DifferentialAttackSurfaceReport
} from './surface/attack_surface.mjs';
import {
  ZkComplianceEngine,
  MerkleTree,
  COMPLIANCE_STANDARDS
} from './zk/zk_compliance.mjs';
import {
  EdgeRuntimeAnalyzer,
  EdgeFinding,
  EDGE_SECURITY_RULES,
  EdgeRuntimeType
} from './edge/edge_analyzer.mjs';
import {
  MicroVmFuzzingDaemon,
  MicroVmSandbox,
  FuzzReceipt,
  FuzzStatus,
  FuzzPayloadMutator
} from './fuzz/microvm_fuzzer.mjs';
import {
  MpcTaintAuditor,
  MpcTaintShare,
  MpcBoundaryDescriptor,
  MpcTaintReceipt,
  ShamirTaintSharing,
  GaloisFieldMath,
  TaintLevel,
  taintLevelToValue,
  valueToTaintLevel
} from './mpc/mpc_taint_audit.mjs';
import {
  EnclaveAttestationEngine,
  HardwareAttestationQuote,
  EnclaveAttestationReceipt,
  EnclaveType,
  AttestationStatus,
  computeReportData,
  computeCodebaseMeasurement
} from './enclave/enclave_attestation.mjs';
import {
  DifferentialSbomGenerator,
  DifferentialSbomReport,
  DriftReceipt,
  SbomComponent,
  SbomStandard,
  CodebaseDriftWatcher
} from './sbom/codebase_drift_sbom.mjs';
import {
  ZeroDayRuleSynthesizer,
  AdvisoryIngestionEngine,
  NormalizedSecurityAdvisory,
  SynthesizedRuleReceipt,
  AdvisorySource,
  SINK_PATTERNS
} from './cve/zero_day_synthesizer.mjs';
import {
  PatchRefinementStatus,
  RefinementIterationReceipt,
  RefinedPatchReceipt,
  FuzzGuidedPatchRefiner
} from './refine/fuzz_guided_refiner.mjs';
import {
  KmsProviderType,
  HardwareSecurityLevel,
  KmsAlgorithm,
  computeCrc32c,
  sha256Hex,
  KmsKeyDescriptor,
  KmsSignatureReceipt,
  KmsProvider,
  Pkcs11TokenProvider,
  AwsKmsProvider,
  GcpKmsProvider,
  AzureKeyVaultProvider,
  MockHsmProvider,
  KmsSigningBridge
} from './kms/kms_signing_bridge.mjs';
import {
  PqcSecurityLevel,
  nttDilithium,
  invNttDilithium,
  polyMulDilithium,
  decomposeDilithium,
  makeHintDilithium,
  useHintDilithium,
  sampleInBallDilithium,
  power2RoundDilithium,
  nttKyber,
  invNttKyber,
  polyMulKyber,
  MlDsaEngine,
  MlKemEngine,
  HybridQuantumSafeReceipt,
  PqcAttestationEngine
} from './pqc/pqc_verification_roots.mjs';
import {
  SeccompAction,
  SyscallNumber,
  SyscallNameByNumber,
  LandlockAccessFs,
  LandlockMasks,
  SeccompFilterSimulator,
  LandlockRuleset,
  EbpfSyscallTracer,
  SandboxReceipt,
  AgentToolBoundaryVerifier
} from './sandbox/agent_sandbox.mjs';
import {
  WasmSectionId,
  WasmOpcode,
  WasmMnemonicByOpcode,
  WasmViolationType,
  decodeVarUint,
  decodeVarInt,
  encodeVarUint,
  encodeVarInt,
  WasmBinaryParser,
  SymbolicWasmValue,
  WasmSymbolicVm,
  WasmFuzzReceipt,
  WasmSymbolicFuzzer
} from './wasm_fuzz/wasm_symbolic_fuzzer.mjs';
import {
  RFC6962_LEAF_PREFIX,
  RFC6962_NODE_PREFIX,
  CloudWitnessProvider,
  MerkleTransparencyTree,
  CloudWitnessNode,
  MultiCloudConsensusCoordinator,
  TransparencyReceipt,
  TransparencyLogEngine
} from './transparency/transparency_log.mjs';
import {
  StateMachineModel,
  HoareLogicVerifier,
  InvariantSynthesizer,
  WeakestPreconditionEvaluator,
  HoareProofReceipt,
  HoareVerificationStatus,
  InvariantCategory,
  extractStateMachine
} from './formal/hoare_state_verifier.mjs';
import {
  STARK_PRIME,
  STARK_GENERATOR,
  fAdd,
  fSub,
  fMul,
  fPow,
  fInv,
  getRootOfUnity,
  MerkleTraceTree,
  ExecutionTrace,
  AirConstraintSystem,
  FriProtocol,
  ZkStarkEngine,
  StarkProofReceipt
} from './stark/zk_stark_engine.mjs';
import {
  ED25519_PRIME_Q,
  ED25519_ORDER_L,
  ED25519_D,
  ED25519_G,
  edwardsAdd,
  edwardsScalarMul,
  encodePointHex,
  FrostParticipantNode,
  FrostAggregator,
  ValidatorQuorum,
  ChainEnvelopeType,
  FrostSignatureReceipt
} from './frost/frost_threshold_keys.mjs';
import {
  ObfuscationPatternType,
  computeShannonEntropy,
  ObfuscationPatternClassifier,
  AstEmbeddingVector,
  NeuroSymbolicConstraint,
  NeuroSymbolicReceipt,
  NeuroSymbolicSynthesizer
} from './neurosmt/neuro_symbolic_synthesizer.mjs';
import {
  KernelPlatformType,
  KernelEventCategory,
  KernelThreatSeverity,
  KernelAuditEvent,
  KernelAuditStream,
  ProvenanceLedger,
  KernelAttestationReceipt,
  EbpfKernelAttestationBridge
} from './ebpf_bridge/ebpf_kernel_attestation.mjs';
import {
  ThreatSourceType,
  QuarantineStatus,
  ThreatIndicator,
  ThreatFeedAggregator,
  ExploitGraph,
  QuarantineReceipt,
  ThreatQuarantineEngine
} from './threat_intel/threat_quarantine_engine.mjs';
import {
  AgentRole,
  ProposalType,
  ProposalStatus,
  VoteDecision,
  ConsensusProposal,
  ConsensusVote,
  SwarmAgent,
  SwarmConsensusReceipt,
  MultiAgentSwarmConsensus
} from './swarm/multi_agent_consensus.mjs';
import {
  BytecodeTargetType,
  IrOpcode,
  IrInstruction,
  BasicBlock,
  ControlFlowGraph,
  TypeReconstructor,
  DecompilerEquivalenceReceipt,
  PolyglotDecompiler
} from './decompiler/polyglot_decompiler.mjs';
import {
  ZDX_FIELD_PRIME,
  ZdxDisclosureStatus,
  ZdxSeverity,
  ShamirThresholdKeyManager,
  ZdxDisclosure,
  ZdxReceipt,
  ZeroDayExchange
} from './zdx/zero_day_exchange.mjs';
import {
  NeuronModelType,
  SpikeEncodingType,
  NeuromorphicAnomalyClass,
  SpikeEvent,
  LifNeuron,
  AstSpikeEncoder,
  SynapticWeightMatrix,
  NeuromorphicPredictionReceipt,
  NeuromorphicSnnPredictor
} from './neuromorphic/neuromorphic_predictor.mjs';
import {
  DaoVoteMechanism,
  FleetPolicyType,
  DaoProposalStatus,
  DaoMemberNode,
  FleetPolicyProposal,
  QuadraticVotingEngine,
  FleetImmunizationReceipt,
  FleetImmunizationManager
} from './dao/security_dao_immunization.mjs';
import {
  EntropySourceType,
  HealthTestStatus,
  MonobitFrequencyTest,
  RunsTest,
  MinEntropyEstimator,
  ContinuousHealthTest,
  EntropyPoolWhitener,
  TrueRandomnessAttestationReceipt,
  QuantumEntropyHarvester
} from './entropy/quantum_entropy_harvester.mjs';
import {
  AuctionPhase,
  AuctionModel,
  ZkVulnerabilityCommitment,
  AuctionBid,
  ZkVulnerabilityAuctionEngine,
  AuctionSettlementReceipt
} from './auction/zk_vulnerability_auction.mjs';
import {
  HolographicVectorSpace,
  HolographicItemMemory,
  HolographicTaintTensor,
  HolographicCompressionReceipt,
  VectorDistribution,
  inPlaceFft
} from './holographic/holographic_taint_tensor.mjs';
import {
  KernelHookType,
  MicroPatchStatus,
  SecurityMicroPatchError,
  EbpfOpcode,
  EbpfBytecodeInstruction,
  EbpfMicroPatchSynthesizer,
  SelfAssemblingPatchManager,
  KernelPatchReceipt
} from './kernel_patch/self_assembling_kernel_patch.mjs';
import {
  PoincareBallSpace,
  HyperbolicAstEmbedding,
  RiemannianTaintManifold,
  ManifoldTaintGeometryReceipt,
  deterministicFloats
} from './manifold/riemannian_taint_manifold.mjs';
import {
  MemoryCorruptionType,
  HealingAction,
  SlabState,
  VirtualStackFrame,
  ShadowStackTracker,
  HeapSlabManager,
  LiveStackRelocator,
  MemoryHealingReceipt,
  RuntimeMemoryHealingEngine
} from './healing/runtime_memory_healing.mjs';
import {
  BountyState,
  BountyContract,
  BountyCommitment,
  MultiProverQuorum,
  BountySettlementReceipt,
  BountyEscrowEngine,
  computePqcCommitment
} from './escrow/zk_bug_bounty_escrow.mjs';
import {
  TemporalNodeType,
  HyperEdgeRelationType,
  RaceHazardType,
  TemporalAttentionReceipt,
  TemporalHyperGraphEngine,
  dotProduct
} from './temporal/temporal_hypergraph_taint.mjs';
import {
  EnclavePlatformType,
  ZK_RELAY_PRIME,
  ZK_RELAY_GEN_G,
  ZK_RELAY_GEN_H,
  EnclaveEvidence,
  MultiCloudRelayReceipt,
  CrossCloudAttestationRelay
} from './relay/multi_cloud_attestation_relay.mjs';
import {
  GossipMessageType,
  PeerStatus,
  ThreatSignatureAlert,
  MeshMicroPatch,
  ImmuneMeshReceipt,
  ImmuneMeshPeer,
  ImmuneMeshNetwork
} from './mesh/immune_mesh_gossip.mjs';
import {
  StdpNeuronType,
  PlasticityMode,
  SpikeEvent as StdpSpikeEvent,
  SynapticConnection,
  StdpLearningReceipt,
  NeuromorphicStdpTaintLearner
} from './stdp/neuromorphic_stdp_learner.mjs';
import {
  RollupType,
  RollupProofFamily,
  BN254_SCALAR_FIELD,
  getRollupProofFamily,
  RollupStateCommitment,
  CrossRollupMessageProof,
  CrossRollupAttestationReceipt,
  RecursiveSnarkVerifier,
  CrossRollupStateBridge
} from './rollup/zk_cross_rollup_bridge.mjs';
import {
  RangeZone,
  RangeNodeType,
  SwarmFaction,
  RangeNode,
  RedSwarmAgent,
  BlueSwarmAgent,
  CyberRangeSimulationReceipt,
  CyberRangeSimulator
} from './range/cyber_range_simulation.mjs';
import {
  MemoryCellState,
  NeighborhoodType,
  CellularCorruptionType,
  MemoryCell,
  CellularAutomataGrid,
  CellularRepairReceipt,
  CellularMemoryHealingEngine
} from './automata/cellular_memory_healing.mjs';
import {
  AdvisoryConsensusStatus,
  AdvisorySeverity,
  SecurityAdvisory,
  LatticeBlindingTicket,
  OracleProverNode,
  OracleConsensusReceipt,
  QuantumOracleConsensusNetwork
} from './oracle/quantum_oracle_consensus.mjs';
import {
  BN254_MODULUS,
  JitOpcode,
  JitInstruction,
  JitBytecodeProgram,
  AstSemanticEvaluator,
  ZkJitEquivalenceReceipt,
  ZkJitEquivalenceProver
} from './jit_prover/zk_jit_equivalence_prover.mjs';
import {
  NeuronDynamics,
  TemporalOperator,
  CognitiveAgentRole,
  NeutralizationAction,
  SpikeTrain,
  TemporalSymbolicFormula,
  CognitiveAgent,
  CognitiveReasoningReceipt,
  NeuromorphicCognitiveCore
} from './cognitive/neuromorphic_cognitive_core.mjs';
import {
  EnclaveArchitecture,
  TeeAttestationStatus,
  IntelTdxReport,
  AmdSevSnpReport,
  ArmCcaReport,
  AppleSepReport,
  FabricAttestationReceipt,
  HeterogeneousEnclaveFabric
} from './enclave/heterogeneous_enclave_fabric.mjs';
import {
  ProofStepType,
  ProofStatus,
  InductiveProofStep,
  InductiveProofObligation,
  InductiveProofSynthesizer,
  LedgerMerkleTree,
  LedgerBlock,
  ProofLedgerReceipt,
  ZkVerificationLedger
} from './ledger/autonomous_proof_ledger.mjs';
import {
  DiffusionNodeType,
  SideEffectType,
  DiffusionVerificationStatus,
  SpatioTemporalGraphNode,
  DiffusionEdge,
  SpatioTemporalGraph,
  MicroPatch,
  DiffusionVerificationReceipt,
  DiffusionWaveSimulator,
  MicroPatchDiffusionVerifier
} from './diffusion/spatio_temporal_diffusion.mjs';
import {
  CloudProvider,
  FederatedProposalStatus,
  VoteChoice,
  FederatedProposalType,
  FederatedMember,
  ZkVoteBallot,
  GovernanceProposal,
  GovernanceExecutionReceipt,
  ZkFederatedGovernanceDAO
} from './governance/zk_federated_governance.mjs';
import {
  LatticeCryptoParams,
  EncryptedTaintState,
  LatticePolynomial,
  LatticeCiphertext,
  LatticeKeypair,
  EncryptedAstNode,
  EncryptedEvaluationReceipt,
  EncryptedTaintEvaluator
} from './lattice/lattice_encrypted_ast.mjs';
import {
  PhotonPolarizationBasis,
  PolarizationState,
  QkdStatus,
  TelemetrySecurityLevel,
  QuantumChannelSimulator,
  QkdProtocolSimulator,
  QkdTelemetryReceipt,
  QkdTelemetryAuditEngine
} from './qkd/qkd_telemetry_audit.mjs';
import {
  TwinStabilityState,
  ContainmentAction,
  SyscallCategory,
  DigitalTwinStateVector,
  CyberPhysicalTwinReceipt,
  CyberPhysicalTwinEngine,
  computeCategoryEntropy
} from './twin/cyber_physical_twin.mjs';
import {
  BN254_MODULUS as BN254_ROLLUP_MODULUS,
  RollupStatus,
  TaintReachabilityStatus,
  BeaverTriple,
  MpcWorkerNode,
  BlindTaintRollupReceipt,
  BlindTaintRollupEngine
} from './rollup_mpc/zk_blind_taint_rollup.mjs';
import {
  AnyonModelType,
  TopologicalCharge,
  BraidOperatorType,
  PHI_GOLDEN_RATIO,
  Complex as AnyonComplex,
  BraidGenerator,
  AnyonStrand,
  TopologicalBraidRegister,
  AnyonBraidReceipt,
  AnyonBraidTaintEngine
} from './anyon/anyon_braid_taint.mjs';
import {
  SideChannelSensorType,
  HardwareAttestationStatus,
  NIST_TVLA_THRESHOLD,
  MemsTelemetrySample,
  MemsBaselineProfile,
  MemsAttestationReceipt,
  MemsSideChannelBridge
} from './mems/mems_side_channel_bridge.mjs';
import {
  SHAMIR_PRIME_MODULUS,
  LiquidityPoolAction,
  VulnerabilityRiskTier,
  RISK_MULTIPLIERS,
  SecretShare,
  VulnerabilityPatchAsset,
  LiquidityPoolReceipt,
  VulnerabilityLiquidityPool
} from './liquidity/vulnerability_liquidity_pool.mjs';
import {
  OpticalWavelength,
  PhotonicComponentType,
  SPEED_OF_LIGHT,
  SILICON_GROUP_INDEX,
  PLANCK_CONSTANT,
  ELEMENTARY_CHARGE,
  ComplexNumber as PhotonicComplexNumber,
  MachZehnderInterferometer,
  SpatialLightModulator,
  PhotonicMesh,
  PhotonicMatrixMultiplier,
  PhotonicTaintReceipt,
  PhotonicTaintAccelerator
} from './photonic/photonic_matrix_multiplier.mjs';
import {
  ConsensusPhase,
  ValidatorRole,
  MerkleStateNode,
  MerkleStateTransition,
  ByzantineVoteMessage,
  ByzantineValidatorNode,
  ByzantineConsensusReceipt,
  ByzantineCodebaseConsensusEngine,
  computeLeafHash,
  computeParentHash
} from './byzantine/byzantine_codebase_consensus.mjs';
import {
  LatticeSnarkParams,
  LatticePoly,
  LatticeR1csCircuit,
  LatticeSnarkProver,
  LatticeSnarkVerifier,
  LatticeSnarkReceipt,
  LatticeZkVerificationBridge
} from './lattice_zk/lattice_snark_bridge.mjs';
import {
  AstNodeType,
  AnnealingScheduleType,
  DEFAULT_TROTTER_SLICES,
  DEFAULT_ANNEALING_STEPS,
  DEFAULT_INITIAL_TRANSVERSE_FIELD,
  DEFAULT_TEMPERATURE,
  DEFAULT_SANITIZER_PENALTY,
  DEFAULT_TARGET_INCENTIVE,
  AstGraphNode,
  AstGraphEdge,
  IsingModel,
  AstIsingMapper,
  QuantumAnnealer,
  ExploitPathMinimizer,
  QuantumAnnealingReceipt
} from './ising/ising_quantum_annealer.mjs';
import {
  SlashingFaultType,
  ValidatorSlashingStatus,
  DEFAULT_EQUIVOCATION_SLASH_RATE,
  DEFAULT_WHISTLEBLOWER_BOUNTY_RATE,
  DEFAULT_INSURANCE_POOL_RATE,
  BN254_SCALAR_FIELD as BN254_SLASHING_FIELD,
  ValidatorRecord,
  SlashingProofCircuit,
  SecurityInsurancePool,
  CrossChainStateSlasher,
  CrossChainSlashingReceipt
} from './slasher/cross_chain_state_slasher.mjs';
import {
  ReservoirThreatVerdict,
  AstMutationEventType,
  DEFAULT_INPUT_DIM,
  DEFAULT_RESERVOIR_SIZE,
  DEFAULT_SPECTRAL_RADIUS,
  DEFAULT_LEAKING_RATE,
  DEFAULT_SPARSITY,
  DEFAULT_RIDGE_REGULARIZATION,
  AstMutationEvent,
  ReservoirMath,
  AstFeatureEncoder,
  ReservoirNetwork,
  NeuromorphicReservoirAnalyzer,
  ReservoirTransientReceipt
} from './reservoir/neuromorphic_reservoir_analyzer.mjs';

export {
  JsTsLexer,
  JsTsAstParser,
  JsTsTaintEngine,
  CallGraph,
  WorkspaceResolver,
  ModuleSymbolTable,
  InterFileTaintGraph,
  SourceSinkRegistry,
  AstCache,
  BaseRule,
  Finding,
  RuleManager,
  DslRule,
  DslRuleLoader,
  parseYaml,
  DiffGenerator,
  SafePatchSynthesizer,
  applyUnifiedDiff,
  LspServer,
  ScaEngine,
  ExtendedCatalogSync,
  CURATED_EXTENDED_ADVISORIES,
  parseOsv,
  parseGhsa,
  canonicalizeJson,
  computeSha256,
  CvssCalculator,
  CveKnowledgeBase,
  MarkdownReporter,
  JsonReporter,
  WorkerPoolScanner,
  getOptimalConcurrency,
  isWasmSupported,
  loadWasmModule,
  WasmPrattParser,
  HybridAstParser,
  DependencyGraphExporter,
  MonorepoDifferentialScanner,
  ClusterScanCoordinator,
  ClusterWorkerNode,
  WebSocketTelemetryServer,
  WebVisualizerServer,
  SarifDifferentialCommenter,
  OtelemetryTracer,
  Span,
  PrometheusRegistry,
  MetricsExpositionServer,
  generateTraceId,
  generateSpanId,
  RegoPolicyEngine,
  DEFAULT_ENTERPRISE_POLICY,
  WebhookGateway,
  verifyHmacSha256,
  SmtVariable,
  SmtExpression,
  PathConstraint,
  SmtSolver,
  SymbolicPath,
  SymbolicExecutionEngine,
  ZeroHarmSandbox,
  ExploitPocSynthesizer,
  UnifiedSemanticNode,
  SemanticAstBridge,
  SelfHealingDaemon,
  HealingReceipt,
  AttackSurfaceAnalyzer,
  DifferentialAttackSurfaceReport,
  ZkComplianceEngine,
  MerkleTree,
  COMPLIANCE_STANDARDS,
  EdgeRuntimeAnalyzer,
  EdgeFinding,
  EDGE_SECURITY_RULES,
  EdgeRuntimeType,
  MicroVmFuzzingDaemon,
  MicroVmSandbox,
  FuzzReceipt,
  FuzzStatus,
  FuzzPayloadMutator,
  MpcTaintAuditor,
  MpcTaintShare,
  MpcBoundaryDescriptor,
  MpcTaintReceipt,
  ShamirTaintSharing,
  GaloisFieldMath,
  TaintLevel,
  taintLevelToValue,
  valueToTaintLevel,
  EnclaveAttestationEngine,
  HardwareAttestationQuote,
  EnclaveAttestationReceipt,
  EnclaveType,
  AttestationStatus,
  computeReportData,
  computeCodebaseMeasurement,
  DifferentialSbomGenerator,
  DifferentialSbomReport,
  DriftReceipt,
  SbomComponent,
  SbomStandard,
  CodebaseDriftWatcher,
  ZeroDayRuleSynthesizer,
  AdvisoryIngestionEngine,
  NormalizedSecurityAdvisory,
  SynthesizedRuleReceipt,
  AdvisorySource,
  SINK_PATTERNS,
  PatchRefinementStatus,
  RefinementIterationReceipt,
  RefinedPatchReceipt,
  FuzzGuidedPatchRefiner,
  KmsProviderType,
  HardwareSecurityLevel,
  KmsAlgorithm,
  computeCrc32c,
  sha256Hex,
  KmsKeyDescriptor,
  KmsSignatureReceipt,
  KmsProvider,
  Pkcs11TokenProvider,
  AwsKmsProvider,
  GcpKmsProvider,
  AzureKeyVaultProvider,
  MockHsmProvider,
  KmsSigningBridge,
  PqcSecurityLevel,
  nttDilithium,
  invNttDilithium,
  polyMulDilithium,
  decomposeDilithium,
  makeHintDilithium,
  useHintDilithium,
  sampleInBallDilithium,
  power2RoundDilithium,
  nttKyber,
  invNttKyber,
  polyMulKyber,
  MlDsaEngine,
  MlKemEngine,
  HybridQuantumSafeReceipt,
  PqcAttestationEngine,
  SeccompAction,
  SyscallNumber,
  SyscallNameByNumber,
  LandlockAccessFs,
  LandlockMasks,
  SeccompFilterSimulator,
  LandlockRuleset,
  EbpfSyscallTracer,
  SandboxReceipt,
  AgentToolBoundaryVerifier,
  WasmSectionId,
  WasmOpcode,
  WasmMnemonicByOpcode,
  WasmViolationType,
  decodeVarUint,
  decodeVarInt,
  encodeVarUint,
  encodeVarInt,
  WasmBinaryParser,
  SymbolicWasmValue,
  WasmSymbolicVm,
  WasmFuzzReceipt,
  WasmSymbolicFuzzer,
  RFC6962_LEAF_PREFIX,
  RFC6962_NODE_PREFIX,
  CloudWitnessProvider,
  MerkleTransparencyTree,
  CloudWitnessNode,
  MultiCloudConsensusCoordinator,
  TransparencyReceipt,
  TransparencyLogEngine,
  StateMachineModel,
  HoareLogicVerifier,
  InvariantSynthesizer,
  WeakestPreconditionEvaluator,
  HoareProofReceipt,
  HoareVerificationStatus,
  InvariantCategory,
  extractStateMachine,
  STARK_PRIME,
  STARK_GENERATOR,
  fAdd,
  fSub,
  fMul,
  fPow,
  fInv,
  getRootOfUnity,
  MerkleTraceTree,
  ExecutionTrace,
  AirConstraintSystem,
  FriProtocol,
  ZkStarkEngine,
  StarkProofReceipt,
  ED25519_PRIME_Q,
  ED25519_ORDER_L,
  ED25519_D,
  ED25519_G,
  edwardsAdd,
  edwardsScalarMul,
  encodePointHex,
  FrostParticipantNode,
  FrostAggregator,
  ValidatorQuorum,
  ChainEnvelopeType,
  FrostSignatureReceipt,
  ObfuscationPatternType,
  computeShannonEntropy,
  ObfuscationPatternClassifier,
  AstEmbeddingVector,
  NeuroSymbolicConstraint,
  NeuroSymbolicReceipt,
  NeuroSymbolicSynthesizer,
  KernelPlatformType,
  KernelEventCategory,
  KernelThreatSeverity,
  KernelAuditEvent,
  KernelAuditStream,
  ProvenanceLedger,
  KernelAttestationReceipt,
  EbpfKernelAttestationBridge,
  ThreatSourceType,
  QuarantineStatus,
  ThreatIndicator,
  ThreatFeedAggregator,
  ExploitGraph,
  QuarantineReceipt,
  ThreatQuarantineEngine,
  AgentRole,
  ProposalType,
  ProposalStatus,
  VoteDecision,
  ConsensusProposal,
  ConsensusVote,
  SwarmAgent,
  SwarmConsensusReceipt,
  MultiAgentSwarmConsensus,
  BytecodeTargetType,
  IrOpcode,
  IrInstruction,
  BasicBlock,
  ControlFlowGraph,
  TypeReconstructor,
  DecompilerEquivalenceReceipt,
  PolyglotDecompiler,
  ZDX_FIELD_PRIME,
  ZdxDisclosureStatus,
  ZdxSeverity,
  ShamirThresholdKeyManager,
  ZdxDisclosure,
  ZdxReceipt,
  ZeroDayExchange,
  NeuronModelType,
  SpikeEncodingType,
  NeuromorphicAnomalyClass,
  SpikeEvent,
  LifNeuron,
  AstSpikeEncoder,
  SynapticWeightMatrix,
  NeuromorphicPredictionReceipt,
  NeuromorphicSnnPredictor,
  DaoVoteMechanism,
  FleetPolicyType,
  DaoProposalStatus,
  DaoMemberNode,
  FleetPolicyProposal,
  QuadraticVotingEngine,
  FleetImmunizationReceipt,
  FleetImmunizationManager,
  EntropySourceType,
  HealthTestStatus,
  MonobitFrequencyTest,
  RunsTest,
  MinEntropyEstimator,
  ContinuousHealthTest,
  EntropyPoolWhitener,
  TrueRandomnessAttestationReceipt,
  QuantumEntropyHarvester,
  AuctionPhase,
  AuctionModel,
  ZkVulnerabilityCommitment,
  AuctionBid,
  ZkVulnerabilityAuctionEngine,
  AuctionSettlementReceipt,
  HolographicVectorSpace,
  HolographicItemMemory,
  HolographicTaintTensor,
  HolographicCompressionReceipt,
  VectorDistribution,
  inPlaceFft,
  KernelHookType,
  MicroPatchStatus,
  SecurityMicroPatchError,
  EbpfOpcode,
  EbpfBytecodeInstruction,
  EbpfMicroPatchSynthesizer,
  SelfAssemblingPatchManager,
  KernelPatchReceipt,
  PoincareBallSpace,
  HyperbolicAstEmbedding,
  RiemannianTaintManifold,
  ManifoldTaintGeometryReceipt,
  deterministicFloats,
  MemoryCorruptionType,
  HealingAction,
  SlabState,
  VirtualStackFrame,
  ShadowStackTracker,
  HeapSlabManager,
  LiveStackRelocator,
  MemoryHealingReceipt,
  RuntimeMemoryHealingEngine,
  BountyState,
  BountyContract,
  BountyCommitment,
  MultiProverQuorum,
  BountySettlementReceipt,
  BountyEscrowEngine,
  computePqcCommitment,
  TemporalNodeType,
  HyperEdgeRelationType,
  RaceHazardType,
  TemporalAttentionReceipt,
  TemporalHyperGraphEngine,
  dotProduct,
  EnclavePlatformType,
  ZK_RELAY_PRIME,
  ZK_RELAY_GEN_G,
  ZK_RELAY_GEN_H,
  EnclaveEvidence,
  MultiCloudRelayReceipt,
  CrossCloudAttestationRelay,
  GossipMessageType,
  PeerStatus,
  ThreatSignatureAlert,
  MeshMicroPatch,
  ImmuneMeshReceipt,
  ImmuneMeshPeer,
  ImmuneMeshNetwork,
  StdpNeuronType,
  PlasticityMode,
  StdpSpikeEvent,
  SynapticConnection,
  StdpLearningReceipt,
  NeuromorphicStdpTaintLearner,
  RollupType,
  RollupProofFamily,
  BN254_SCALAR_FIELD,
  getRollupProofFamily,
  RollupStateCommitment,
  CrossRollupMessageProof,
  CrossRollupAttestationReceipt,
  RecursiveSnarkVerifier,
  CrossRollupStateBridge,
  RangeZone,
  RangeNodeType,
  SwarmFaction,
  RangeNode,
  RedSwarmAgent,
  BlueSwarmAgent,
  CyberRangeSimulationReceipt,
  CyberRangeSimulator,
  MemoryCellState,
  NeighborhoodType,
  CellularCorruptionType,
  MemoryCell,
  CellularAutomataGrid,
  CellularRepairReceipt,
  CellularMemoryHealingEngine,
  AdvisoryConsensusStatus,
  AdvisorySeverity,
  SecurityAdvisory,
  LatticeBlindingTicket,
  OracleProverNode,
  OracleConsensusReceipt,
  QuantumOracleConsensusNetwork,
  BN254_MODULUS,
  JitOpcode,
  JitInstruction,
  JitBytecodeProgram,
  AstSemanticEvaluator,
  ZkJitEquivalenceReceipt,
  ZkJitEquivalenceProver,
  NeuronDynamics,
  TemporalOperator,
  CognitiveAgentRole,
  NeutralizationAction,
  SpikeTrain,
  TemporalSymbolicFormula,
  CognitiveAgent,
  CognitiveReasoningReceipt,
  NeuromorphicCognitiveCore,
  EnclaveArchitecture,
  TeeAttestationStatus,
  IntelTdxReport,
  AmdSevSnpReport,
  ArmCcaReport,
  AppleSepReport,
  FabricAttestationReceipt,
  HeterogeneousEnclaveFabric,
  ProofStepType,
  ProofStatus,
  InductiveProofStep,
  InductiveProofObligation,
  InductiveProofSynthesizer,
  LedgerMerkleTree,
  LedgerBlock,
  ProofLedgerReceipt,
  ZkVerificationLedger,
  DiffusionNodeType,
  SideEffectType,
  DiffusionVerificationStatus,
  SpatioTemporalGraphNode,
  DiffusionEdge,
  SpatioTemporalGraph,
  MicroPatch,
  DiffusionVerificationReceipt,
  DiffusionWaveSimulator,
  MicroPatchDiffusionVerifier,
  CloudProvider,
  FederatedProposalStatus,
  VoteChoice,
  FederatedProposalType,
  FederatedMember,
  ZkVoteBallot,
  GovernanceProposal,
  GovernanceExecutionReceipt,
  ZkFederatedGovernanceDAO,
  LatticeCryptoParams,
  EncryptedTaintState,
  LatticePolynomial,
  LatticeCiphertext,
  LatticeKeypair,
  EncryptedAstNode,
  EncryptedEvaluationReceipt,
  EncryptedTaintEvaluator,
  PhotonPolarizationBasis,
  PolarizationState,
  QkdStatus,
  TelemetrySecurityLevel,
  QuantumChannelSimulator,
  QkdProtocolSimulator,
  QkdTelemetryReceipt,
  QkdTelemetryAuditEngine,
  TwinStabilityState,
  ContainmentAction,
  SyscallCategory,
  DigitalTwinStateVector,
  CyberPhysicalTwinReceipt,
  CyberPhysicalTwinEngine,
  computeCategoryEntropy,
  RollupStatus,
  TaintReachabilityStatus,
  BeaverTriple,
  MpcWorkerNode,
  BlindTaintRollupReceipt,
  BlindTaintRollupEngine,
  AnyonModelType,
  TopologicalCharge,
  BraidOperatorType,
  PHI_GOLDEN_RATIO,
  AnyonComplex,
  BraidGenerator,
  AnyonStrand,
  TopologicalBraidRegister,
  AnyonBraidReceipt,
  AnyonBraidTaintEngine,
  SideChannelSensorType,
  HardwareAttestationStatus,
  NIST_TVLA_THRESHOLD,
  MemsTelemetrySample,
  MemsBaselineProfile,
  MemsAttestationReceipt,
  MemsSideChannelBridge,
  SHAMIR_PRIME_MODULUS,
  LiquidityPoolAction,
  VulnerabilityRiskTier,
  RISK_MULTIPLIERS,
  SecretShare,
  VulnerabilityPatchAsset,
  LiquidityPoolReceipt,
  VulnerabilityLiquidityPool,
  OpticalWavelength,
  PhotonicComponentType,
  SPEED_OF_LIGHT,
  SILICON_GROUP_INDEX,
  PLANCK_CONSTANT,
  ELEMENTARY_CHARGE,
  PhotonicComplexNumber,
  MachZehnderInterferometer,
  SpatialLightModulator,
  PhotonicMesh,
  PhotonicMatrixMultiplier,
  PhotonicTaintReceipt,
  PhotonicTaintAccelerator,
  ConsensusPhase,
  ValidatorRole,
  MerkleStateNode,
  MerkleStateTransition,
  ByzantineVoteMessage,
  ByzantineValidatorNode,
  ByzantineConsensusReceipt,
  ByzantineCodebaseConsensusEngine,
  computeLeafHash,
  computeParentHash,
  LatticeSnarkParams,
  LatticePoly,
  LatticeR1csCircuit,
  LatticeSnarkProver,
  LatticeSnarkVerifier,
  LatticeSnarkReceipt,
  LatticeZkVerificationBridge,
  AstNodeType,
  AnnealingScheduleType,
  DEFAULT_TROTTER_SLICES,
  DEFAULT_ANNEALING_STEPS,
  DEFAULT_INITIAL_TRANSVERSE_FIELD,
  DEFAULT_TEMPERATURE,
  DEFAULT_SANITIZER_PENALTY,
  DEFAULT_TARGET_INCENTIVE,
  AstGraphNode,
  AstGraphEdge,
  IsingModel,
  AstIsingMapper,
  QuantumAnnealer,
  ExploitPathMinimizer,
  QuantumAnnealingReceipt,
  SlashingFaultType,
  ValidatorSlashingStatus,
  DEFAULT_EQUIVOCATION_SLASH_RATE,
  DEFAULT_WHISTLEBLOWER_BOUNTY_RATE,
  DEFAULT_INSURANCE_POOL_RATE,
  BN254_SLASHING_FIELD,
  ValidatorRecord,
  SlashingProofCircuit,
  SecurityInsurancePool,
  CrossChainStateSlasher,
  CrossChainSlashingReceipt,
  ReservoirThreatVerdict,
  AstMutationEventType,
  DEFAULT_INPUT_DIM,
  DEFAULT_RESERVOIR_SIZE,
  DEFAULT_SPECTRAL_RADIUS,
  DEFAULT_LEAKING_RATE,
  DEFAULT_SPARSITY,
  DEFAULT_RIDGE_REGULARIZATION,
  AstMutationEvent,
  ReservoirMath,
  AstFeatureEncoder,
  ReservoirNetwork,
  NeuromorphicReservoirAnalyzer,
  ReservoirTransientReceipt
};

export class JsTsScanner {
  constructor(options = {}) {
    this.options = options;
    this.ruleManager = new RuleManager();
    const scaOpts = options.sca || options.scaOptions || {};
    this.scaEngine = options.scaEngine || new ScaEngine({
      extendedCatalog: options.extendedCatalog,
      enableExtendedCatalog: options.enableExtendedCatalog,
      ...scaOpts
    });

    if (options.cache instanceof AstCache) {
      this.astCache = options.cache;
    } else if (options.enableCache || options.cache) {
      this.astCache = new AstCache(options.cacheOptions || {});
    } else {
      this.astCache = null;
    }

    if (options.rulesDsl) {
      this.loadDslRules(options.rulesDsl);
    }
  }

  /**
   * Loads custom DSL rules from a file, directory, or array and registers them.
   * @param {string|string[]|DslRule|DslRule[]} rulesDsl
   */
  loadDslRules(rulesDsl) {
    const loader = new DslRuleLoader();
    const targets = Array.isArray(rulesDsl) ? rulesDsl : [rulesDsl];

    for (const target of targets) {
      if (typeof target === 'string') {
        const resolved = path.resolve(target);
        if (fs.existsSync(resolved)) {
          const stats = fs.statSync(resolved);
          const rules = stats.isDirectory()
            ? loader.loadFromDirectory(resolved)
            : loader.loadFromFile(resolved);
          loader.registerRules(this.ruleManager, rules);
        }
      } else if (target instanceof DslRule) {
        this.ruleManager.register(target);
      } else if (typeof target === 'object' && target !== null) {
        const rule = new DslRule(target);
        this.ruleManager.register(rule);
      }
    }
  }

  scanCode(sourceCode, filename = 'inline.js', options = {}) {
    if (options.rulesDsl) {
      this.loadDslRules(options.rulesDsl);
    }

    const minSeverity = options.minSeverity || this.options.minSeverity || 'LOW';
    const useCache = options.useCache !== undefined
      ? Boolean(options.useCache)
      : Boolean(this.astCache);

    if (useCache) {
      if (!this.astCache) {
        this.astCache = new AstCache(options.cacheOptions || this.options.cacheOptions || {});
      }

      const cached = this.astCache.get(sourceCode, filename);
      if (cached) {
        const ast = cached.ast;
        const taintEngine = cached.taintEngine || cached.taintInfo;
        const findings = this.ruleManager.runAll({
          ast,
          sourceCode,
          filename,
          taintEngine,
          minSeverity
        });
        return findings;
      }

      let tokens;
      let ast;
      if (options.useWasm !== undefined || this.options.useWasm !== undefined) {
        const hybrid = new HybridAstParser({
          useWasm: options.useWasm !== undefined ? options.useWasm : this.options.useWasm,
          wasmPath: options.wasmPath || this.options.wasmPath
        });
        tokens = hybrid.tokenize(sourceCode, filename);
        ast = hybrid.parse(sourceCode, filename);
      } else {
        const lexer = new JsTsLexer(sourceCode, filename);
        tokens = lexer.tokenize();
        const parser = new JsTsAstParser(tokens, filename);
        ast = parser.parse();
      }

      const taintEngine = new JsTsTaintEngine(ast, filename);
      taintEngine.run();

      this.astCache.set(sourceCode, filename, {
        ast,
        tokens,
        taintInfo: taintEngine,
        taintEngine
      });

      const findings = this.ruleManager.runAll({
        ast,
        sourceCode,
        filename,
        taintEngine,
        minSeverity
      });

      return findings;
    }

    let tokens;
    let ast;
    if (options.useWasm !== undefined || this.options.useWasm !== undefined) {
      const hybrid = new HybridAstParser({
        useWasm: options.useWasm !== undefined ? options.useWasm : this.options.useWasm,
        wasmPath: options.wasmPath || this.options.wasmPath
      });
      tokens = hybrid.tokenize(sourceCode, filename);
      ast = hybrid.parse(sourceCode, filename);
    } else {
      const lexer = new JsTsLexer(sourceCode, filename);
      tokens = lexer.tokenize();
      const parser = new JsTsAstParser(tokens, filename);
      ast = parser.parse();
    }

    const taintEngine = new JsTsTaintEngine(ast, filename);
    taintEngine.run();

    const findings = this.ruleManager.runAll({
      ast,
      sourceCode,
      filename,
      taintEngine,
      minSeverity
    });

    return findings;
  }

  scanFile(filePath, options = {}) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`File not found: ${filePath}`);
    }
    const source = fs.readFileSync(filePath, 'utf8');
    return this.scanCode(source, filePath, options);
  }

  scanDirectory(targetDir, options = {}) {
    const startTime = Date.now();
    const skipSca = Boolean(options.skipSca);
    const scaOnly = Boolean(options.scaOnly);
    const minSeverity = options.minSeverity || 'LOW';

    if (options.rulesDsl) {
      this.loadDslRules(options.rulesDsl);
    }

    let sastFindings = [];
    let scaFindings = [];

    // 1. Run SAST unless scaOnly is specified
    if (!scaOnly) {
      if (options.interFile || options.wholeProject || options.monorepo) {
        const projectResult = this.scanProject(targetDir, { ...options, minSeverity, skipSca: true });
        sastFindings = projectResult.sastFindings;
      } else {
        const codeFiles = this.collectCodeFiles(targetDir);
        for (const file of codeFiles) {
          try {
            const findings = this.scanFile(file, { ...options, minSeverity });
            sastFindings.push(...findings);
          } catch {
            // Continue scanning remaining files
          }
        }
      }
      sastFindings = this.ruleManager.deduplicateAndSort(sastFindings);
    }

    // 2. Run SCA unless skipSca is specified
    if (!skipSca) {
      scaFindings = this.scaEngine.scanDirectory(targetDir);
    }

    const durationMs = Date.now() - startTime;
    return {
      targetPath: targetDir,
      durationMs,
      sastFindings,
      scaFindings,
      totalFindings: sastFindings.length + scaFindings.length,
      passed: sastFindings.length + scaFindings.length === 0
    };
  }

  async scanDirectoryParallel(targetDir, options = {}) {
    const pool = new WorkerPoolScanner({
      rulesDsl: options.rulesDsl || this.options.rulesDsl,
      minSeverity: options.minSeverity || this.options.minSeverity,
      cache: this.astCache,
      ...this.options,
      ...options
    });
    try {
      return await pool.scanDirectory(targetDir, options);
    } finally {
      await pool.dispose();
    }
  }

  scanProject(projectDir, options = {}) {
    const startTime = Date.now();
    const fullDir = path.resolve(projectDir);
    const graph = new InterFileTaintGraph({ projectRoot: fullDir, ...options });
    const files = this.collectCodeFiles(fullDir);

    for (const file of files) {
      try {
        const source = fs.readFileSync(file, 'utf8');
        graph.addFile(file, source);
      } catch {}
    }

    const sastFindings = this.ruleManager.deduplicateAndSort(graph.scanWholeProject(this));
    const scaFindings = options.skipSca ? [] : this.scaEngine.scanDirectory(fullDir);
    const durationMs = Date.now() - startTime;

    return {
      targetPath: fullDir,
      durationMs,
      sastFindings,
      scaFindings,
      totalFindings: sastFindings.length + scaFindings.length,
      passed: sastFindings.length + scaFindings.length === 0,
      isMonorepo: graph.resolver.isMonorepo,
      packageCount: graph.resolver.packageMap.size,
      fileCount: files.length
    };
  }

  scanMonorepo(projectDir, options = {}) {
    return this.scanProject(projectDir, { monorepo: true, ...options });
  }

  collectCodeFiles(dir) {
    const results = [];
    const validExts = new Set(['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts']);
    const ignoreDirs = new Set(['node_modules', '.git', 'target', 'dist', 'build', '.next', '.cache', 'coverage']);

    const walk = (cur) => {
      if (!fs.existsSync(cur)) return;
      const entries = fs.readdirSync(cur, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          if (!ignoreDirs.has(entry.name)) walk(full);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (validExts.has(ext)) results.push(full);
        }
      }
    };

    if (!fs.existsSync(dir)) return results;
    if (fs.statSync(dir).isDirectory()) {
      walk(dir);
    } else {
      results.push(dir);
    }
    return results;
  }

  async healFile(filePath, options = {}) {
    const daemon = new SelfHealingDaemon({
      scanner: this,
      ...this.options,
      ...options
    });
    return await daemon.healFile(filePath, options);
  }

  async healDirectory(dirPath, options = {}) {
    const daemon = new SelfHealingDaemon({
      scanner: this,
      ...this.options,
      ...options
    });
    return await daemon.healDirectory(dirPath, options);
  }

  analyzeAttackSurface(target, options = {}) {
    const analyzer = new AttackSurfaceAnalyzer(options);
    if (typeof target === 'string') {
      const resolved = path.resolve(target);
      if (fs.existsSync(resolved)) {
        const stat = fs.statSync(resolved);
        if (stat.isDirectory()) {
          return analyzer.analyzeDirectory(resolved, options);
        } else {
          const content = fs.readFileSync(resolved, 'utf8');
          return analyzer.analyzeSource(content, resolved);
        }
      }
      return analyzer.analyzeSource(target, options.filename || 'inline.js');
    }
    throw new Error('Target must be a file path, directory path, or source code string');
  }

  async generateZkProof(targetDir, options = {}) {
    const engine = new ZkComplianceEngine({ scanner: this, ...this.options, ...options });
    return await engine.generateProof(targetDir, options);
  }

  verifyZkProof(proof) {
    return ZkComplianceEngine.verifyProof(proof);
  }

  analyzeEdgeRuntime(target, options = {}) {
    const analyzer = new EdgeRuntimeAnalyzer({ ...this.options, ...options });
    if (typeof target === 'string') {
      const resolved = path.resolve(target);
      if (fs.existsSync(resolved)) {
        const stat = fs.statSync(resolved);
        if (stat.isDirectory()) {
          return analyzer.analyzeDirectory(resolved, options);
        } else {
          const content = fs.readFileSync(resolved, 'utf8');
          return analyzer.analyzeSource(content, resolved, options);
        }
      }
      return analyzer.analyzeSource(target, options.filename || 'worker.js', options);
    }
    throw new Error('Target must be a file path, directory path, or source code string');
  }

  fuzzFinding(finding, sourceCode, options = {}) {
    const daemon = new MicroVmFuzzingDaemon({ ...this.options, ...options });
    return daemon.fuzzFinding(finding, sourceCode, options);
  }

  runFuzzCampaign(findings = [], sourceCode = '', options = {}) {
    const daemon = new MicroVmFuzzingDaemon({ ...this.options, ...options });
    return daemon.runFuzzCampaign(findings, sourceCode, options);
  }

  auditMpcTaint(serviceDescriptors, targetParam, options = {}) {
    const auditor = new MpcTaintAuditor({ ...this.options, ...options });
    return auditor.auditFlow(serviceDescriptors, targetParam, options);
  }

  generateEnclaveAttestation(scanResult, options = {}) {
    const engine = new EnclaveAttestationEngine({ ...this.options, ...options });
    return engine.generateQuote(scanResult, options);
  }

  verifyEnclaveAttestation(quote, verificationCriteria = {}) {
    const engine = new EnclaveAttestationEngine(this.options);
    return engine.verifyQuote(quote, verificationCriteria);
  }

  generateSbom(targetDir, options = {}) {
    const generator = new DifferentialSbomGenerator({ projectRoot: targetDir || process.cwd(), ...this.options, ...options });
    return generator.generateSbom(targetDir, options);
  }

  computeSbomDrift(baselineSbom, currentSbom, options = {}) {
    const generator = new DifferentialSbomGenerator(this.options);
    return generator.computeDrift(baselineSbom, currentSbom, options);
  }

  watchCodebaseDrift(targetDir, onDrift, options = {}) {
    const watcher = new CodebaseDriftWatcher(targetDir, { onDrift, ...this.options, ...options });
    watcher.start();
    return watcher;
  }

  synthesizeZeroDayRule(advisory, options = {}) {
    const synth = new ZeroDayRuleSynthesizer({ ...this.options, ...options });
    return synth.synthesizeRule(advisory, options);
  }

  verifySynthesizedRule(ruleConfig, options = {}) {
    const synth = new ZeroDayRuleSynthesizer({ ...this.options, ...options });
    return synth.verifySynthesizedRule(ruleConfig, options);
  }

  refinePatch(sourceCode, finding, options = {}) {
    const refiner = new FuzzGuidedPatchRefiner({ scanner: this, ...this.options, ...options });
    return refiner.refinePatch(sourceCode, finding, options);
  }

  refineFilePatches(filePath, options = {}) {
    const refiner = new FuzzGuidedPatchRefiner({ scanner: this, ...this.options, ...options });
    return refiner.refineFilePatches(filePath, options);
  }

  getKmsBridge(options = {}) {
    if (!this.kmsBridge || (options && Object.keys(options).length > 0)) {
      const bridge = new KmsSigningBridge({ ...this.options, ...options });
      if (!this.kmsBridge) this.kmsBridge = bridge;
      return bridge;
    }
    return this.kmsBridge;
  }

  signAttestationKms(payload, options = {}) {
    const bridge = this.getKmsBridge(options);
    return bridge.signPayload(payload, options);
  }

  verifyAttestationKms(payload, receipt, options = {}) {
    const bridge = this.getKmsBridge(options);
    return bridge.verifyReceipt(payload, receipt, options);
  }

  auditKmsKeyProvenance(keyId, options = {}) {
    const bridge = this.getKmsBridge(options);
    return bridge.auditKeyProvenance(keyId, options?.provider);
  }

  getPqcEngine(options = {}) {
    if (!this.pqcEngine || (options && Object.keys(options).length > 0)) {
      const engine = new PqcAttestationEngine({ ...this.options, ...options });
      if (!this.pqcEngine) this.pqcEngine = engine;
      return engine;
    }
    return this.pqcEngine;
  }

  signAttestationPqc(payload, classicalPrivateKeyPem, pqcPrivateKey, options = {}) {
    const engine = this.getPqcEngine(options);
    return engine.signAttestation(payload, classicalPrivateKeyPem, pqcPrivateKey);
  }

  verifyAttestationPqc(payload, receipt, classicalPublicKeyPem, pqcPublicKey, options = {}) {
    const engine = this.getPqcEngine(options);
    return engine.verifyAttestation(payload, receipt, classicalPublicKeyPem, pqcPublicKey);
  }

  verifyAgentToolBoundary(toolName, params = {}, options = {}) {
    const verifier = new AgentToolBoundaryVerifier({ ...this.options, ...options });
    return verifier.verifyToolCall(toolName, params);
  }

  fuzzWasmBinary(wasmTarget, options = {}) {
    const fuzzer = new WasmSymbolicFuzzer({ ...this.options, ...options });
    return fuzzer.fuzz(wasmTarget);
  }

  appendTransparencyLog(payload, metadata = {}, options = {}) {
    const engine = new TransparencyLogEngine({ ...this.options, ...options });
    return engine.appendReceipt(payload, metadata);
  }

  verifyTransparencyLog(receipt, options = {}) {
    const engine = new TransparencyLogEngine({ ...this.options, ...options });
    return engine.verifyReceipt(receipt);
  }

  verifyStateMachine(sourceCodeOrModel, options = {}) {
    const model = typeof sourceCodeOrModel === 'string'
      ? extractStateMachine(sourceCodeOrModel, options)
      : sourceCodeOrModel;
    const verifier = new HoareLogicVerifier({ ...this.options, ...options });
    return verifier.verify(model);
  }

  proveStarkTrace(traceData, publicInputs = {}, options = {}) {
    const engine = new ZkStarkEngine({ ...this.options, ...options });
    return engine.proveTrace(traceData, publicInputs);
  }

  verifyStarkProof(receipt, options = {}) {
    const engine = new ZkStarkEngine({ ...this.options, ...options });
    return engine.verifyReceipt(receipt);
  }

  signAttestationFrost(message, options = {}) {
    const quorum = new ValidatorQuorum({ ...this.options, ...options });
    return quorum.signAttestation(message, options);
  }

  verifyAttestationFrost(receipt, options = {}) {
    const quorum = new ValidatorQuorum({ ...this.options, ...options });
    return quorum.verifyReceipt(receipt);
  }

  synthesizeNeuroSmtConstraints(sourceCodeOrAst, options = {}) {
    const engine = new NeuroSymbolicSynthesizer({ ...this.options, ...options });
    return engine.synthesizeConstraints(sourceCodeOrAst, options);
  }

  verifyNeuroSmtReachability(sourceCodeOrAst, options = {}) {
    const engine = new NeuroSymbolicSynthesizer({ ...this.options, ...options });
    return engine.verifyTaintReachability(sourceCodeOrAst, options);
  }

  recordKernelAuditEvent(eventData, options = {}) {
    if (!this.kernelBridge || (options && Object.keys(options).length > 0)) {
      this.kernelBridge = new EbpfKernelAttestationBridge({ ...this.options, ...options });
    }
    return this.kernelBridge.recordEvent(eventData);
  }

  sealKernelAttestation(findings = [], options = {}) {
    if (!this.kernelBridge || (options && Object.keys(options).length > 0)) {
      this.kernelBridge = new EbpfKernelAttestationBridge({ ...this.options, ...options });
    }
    return this.kernelBridge.sealAttestation(findings);
  }

  ingestThreatFeed(payload, sourceType, options = {}) {
    if (!this.threatEngine || (options && Object.keys(options).length > 0)) {
      this.threatEngine = new ThreatQuarantineEngine({ ...this.options, ...options });
    }
    return this.threatEngine.aggregator.ingest(payload, sourceType);
  }

  buildExploitGraph(projectData = {}, options = {}) {
    if (!this.threatEngine || (options && Object.keys(options).length > 0)) {
      this.threatEngine = new ThreatQuarantineEngine({ ...this.options, ...options });
    }
    return this.threatEngine.buildExploitGraph(projectData);
  }

  synthesizeQuarantinePatch(indicator, sourceCode, options = {}) {
    if (!this.threatEngine || (options && Object.keys(options).length > 0)) {
      this.threatEngine = new ThreatQuarantineEngine({ ...this.options, ...options });
    }
    return this.threatEngine.synthesizeQuarantinePatch(indicator, sourceCode, options);
  }

  createSwarmConsensus(options = {}) {
    return new MultiAgentSwarmConsensus({ ...this.options, ...options });
  }

  runSwarmDeliberation(proposalData, context = {}, options = {}) {
    const swarm = options.swarm || MultiAgentSwarmConsensus.createDefaultSwarm();
    const proposal = swarm.submitProposal(proposalData);
    return swarm.runDeliberationRound(proposal.id, context);
  }

  decompilePolyglotBytecode(inputTarget, options = {}) {
    const decompiler = new PolyglotDecompiler();
    return decompiler.decompile(inputTarget, options);
  }

  initZeroDayExchange() {
    if (!this.zdxExchange) {
      this.zdxExchange = new ZeroDayExchange();
    }
    return this.zdxExchange;
  }

  disperseZeroDayPatch(disclosureData, subscriberNodes = []) {
    const exchange = this.initZeroDayExchange();
    for (const node of subscriberNodes) {
      exchange.subscribeNode(node.id, node.packageName);
    }
    const disclosure = exchange.submitDisclosure(disclosureData);
    return { exchange, disclosure };
  }

  predictNeuromorphicZeroDay(sourceCodeOrAst, options = {}) {
    if (!this.neuromorphicPredictor || (options && Object.keys(options).length > 0)) {
      this.neuromorphicPredictor = new NeuromorphicSnnPredictor({ ...this.options, ...options });
    }
    return this.neuromorphicPredictor.predict(sourceCodeOrAst, options);
  }

  createSecurityDao(options = {}) {
    return new FleetImmunizationManager({ ...this.options, ...options });
  }

  immunizeFleetPolicy(proposalData, options = {}) {
    const fleet = options.fleet || FleetImmunizationManager.createDefaultFleet();
    const proposal = fleet.submitProposal(proposalData);
    return { fleet, proposal };
  }

  harvestQuantumEntropy(byteLength = 32, options = {}) {
    const harvester = new QuantumEntropyHarvester({ ...this.options, ...options });
    return harvester.harvest(byteLength, options);
  }

  createVulnerabilityAuction(options = {}) {
    return new ZkVulnerabilityAuctionEngine({ ...this.options, ...options });
  }

  compressHolographicTaint(taintResults = [], callGraph = null, options = {}) {
    const tensor = new HolographicTaintTensor({ ...this.options, ...options });
    return tensor.compressProject(taintResults, callGraph);
  }

  createKernelPatchManager(options = {}) {
    return new SelfAssemblingPatchManager({ ...this.options, ...options });
  }

  synthesizeKernelMicroPatch(finding, options = {}) {
    const manager = options.manager || this.createKernelPatchManager(options);
    const patch = manager.synthesizePatch(finding, options);
    const receipt = manager.activatePatch(patch.patchId);
    return { manager, patch, receipt };
  }

  analyzeTemporalTaintHypergraph(traceEvents, options = {}) {
    const engine = new TemporalHyperGraphEngine({ ...this.options, ...options });
    if (Array.isArray(traceEvents) && traceEvents.length > 0) {
      engine.ingestAsyncTrace(traceEvents);
    }
    return engine.analyze(options);
  }

  createAttestationRelay(options = {}) {
    return new CrossCloudAttestationRelay({ ...this.options, ...options });
  }

  createImmuneMesh(options = {}) {
    return new ImmuneMeshNetwork({ ...this.options, ...options });
  }

  disperseMeshPatch(patchData, peerOptions = {}) {
    const network = peerOptions.network || this.createImmuneMesh(peerOptions);
    const patch = patchData instanceof MeshMicroPatch ? patchData : new MeshMicroPatch(patchData);
    const receipt = network.dispersePatchAndAttest(patch);
    return { network, patch, receipt };
  }

  createStdpLearner(options = {}) {
    return new NeuromorphicStdpTaintLearner({ ...this.options, ...options });
  }

  adaptSinkAttentionStdp(spikeStream, options = {}) {
    const learner = options.learner || this.createStdpLearner(options);
    if (Array.isArray(spikeStream) && spikeStream.length > 0) {
      learner.ingestSpikeStream(spikeStream);
    }
    const receipt = learner.generateReceipt(options.baselineMap || {});
    return { learner, receipt };
  }

  createCrossRollupBridge(options = {}) {
    return new CrossRollupStateBridge({ ...this.options, ...options });
  }

  relayRollupAttestation(messageProof, options = {}) {
    const bridge = options.bridge || this.createCrossRollupBridge(options);
    return bridge.relayAttestation(messageProof, options);
  }

  createCyberRange(options = {}) {
    return new CyberRangeSimulator({ ...this.options, ...options });
  }

  runCyberRangeSimulation(rounds = 3, options = {}) {
    const range = options.range || this.createCyberRange(options);
    if (!options.customTopology) {
      range.initializeDefaultTopology();
    }
    const receipt = range.runSimulation(rounds);
    return { range, receipt };
  }

  createCellularHealingEngine(options = {}) {
    return new CellularMemoryHealingEngine({ ...this.options, ...options });
  }

  healMemoryCellular(options = {}) {
    const engine = options.engine || this.createCellularHealingEngine(options);
    if (options.corruption) {
      engine.injectCorruption(options.corruption);
    }
    const receipt = engine.runUntilConvergence(options.maxEpochs || 25);
    return { engine, receipt };
  }

  createOracleNetwork(options = {}) {
    return new QuantumOracleConsensusNetwork({ ...this.options, ...options });
  }

  attestAdvisoryConsensus(advisoryData, options = {}) {
    const network = options.network || this.createOracleNetwork(options);
    const advisory = advisoryData instanceof SecurityAdvisory ? advisoryData : new SecurityAdvisory(advisoryData);
    const blindingKey = options.blindingKey || '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    network.submitBlindedAdvisory(advisory, blindingKey);
    network.gatherProverAttestations(advisory.advisoryId);
    const receipt = network.finalizeConsensus(advisory.advisoryId, blindingKey);
    return { network, advisory, receipt };
  }

  createJitProver(options = {}) {
    return new ZkJitEquivalenceProver({ ...this.options, ...options });
  }

  proveJitEquivalence(functionName, jsExpr, jitProgram, variables = ['x', 'y'], options = {}) {
    const prover = options.prover || this.createJitProver(options);
    const receipt = prover.proveEquivalence(functionName, jsExpr, jitProgram, variables);
    return { prover, receipt };
  }

  createCognitiveCore(options = {}) {
    return new NeuromorphicCognitiveCore({ ...this.options, ...options });
  }

  reasonAndNeutralize(traceData, options = {}) {
    const core = options.core || this.createCognitiveCore(options);
    const receipt = core.reasonAndNeutralize(traceData, options);
    return { core, receipt };
  }

  createEnclaveFabric(options = {}) {
    return new HeterogeneousEnclaveFabric({ ...this.options, ...options });
  }

  attestEnclaveFabric(reports = [], options = {}) {
    const fabric = options.fabric || this.createEnclaveFabric(options);
    const receipt = fabric.attestHeterogeneousFleet(reports, options);
    return { fabric, receipt };
  }

  createProofLedger(options = {}) {
    return new ZkVerificationLedger({ ...this.options, ...options });
  }

  synthesizeAndCommitProof(findingOrPatch, options = {}) {
    const synthesizer = options.synthesizer || new InductiveProofSynthesizer(options);
    const proof = synthesizer.synthesizeProof(findingOrPatch);
    const ledger = options.ledger || this.createProofLedger(options);
    const receipt = ledger.commitProof(proof, options.autoFlush ?? true);
    return { synthesizer, proof, ledger, receipt };
  }

  createDiffusionVerifier(options = {}) {
    return new MicroPatchDiffusionVerifier({ ...this.options, ...options });
  }

  verifyMicroPatchDiffusion(patchData, options = {}) {
    const verifier = options.verifier || this.createDiffusionVerifier(options);
    const graph = options.graph || verifier.buildGraph(options.nodes, options.edges);
    const patch = patchData instanceof MicroPatch ? patchData : new MicroPatch(patchData);
    const receipt = verifier.verifyPatch(graph, patch);
    return { verifier, graph, patch, receipt };
  }

  createGovernanceDAO(options = {}) {
    return new ZkFederatedGovernanceDAO({ ...this.options, ...options });
  }

  proposeAndExecuteGovernance(proposalData, ballots = [], options = {}) {
    const dao = options.dao || this.createGovernanceDAO(options);
    const proposal = proposalData instanceof GovernanceProposal ? proposalData : new GovernanceProposal(proposalData);
    dao.createProposal(proposal);
    for (const b of ballots) {
      const ballotObj = b instanceof ZkVoteBallot ? b : new ZkVoteBallot(b);
      dao.castVote(ballotObj);
    }
    const receipt = dao.tallyAndExecute(proposal.proposalId);
    return { dao, proposal, receipt };
  }

  createLatticeEvaluator(options = {}) {
    return new EncryptedTaintEvaluator({ ...this.options, ...options });
  }

  evaluateEncryptedAstTaint(traceNodes = [], traceEdges = [], options = {}) {
    const evaluator = options.evaluator || this.createLatticeEvaluator(options);
    if (traceNodes.length > 0) {
      evaluator.buildFromTrace(traceNodes, traceEdges);
    }
    const receipt = evaluator.evaluateHomomorphicTaint();
    return { evaluator, receipt };
  }

  createQkdAuditEngine(options = {}) {
    return new QkdTelemetryAuditEngine({ ...this.options, ...options });
  }

  simulateQkdTelemetry(telemetryData, options = {}) {
    const engine = options.engine || this.createQkdAuditEngine(options);
    return engine.distillKeyAndEncryptTelemetry(telemetryData, options);
  }

  createCyberPhysicalTwin(options = {}) {
    return new CyberPhysicalTwinEngine({ ...this.options, ...options });
  }

  syncCyberPhysicalTwin(snapshot = {}, options = {}) {
    const twin = options.twin || this.createCyberPhysicalTwin(options);
    twin.ingestTelemetry(snapshot);
    const receipt = twin.generateSnapshotReceipt();
    return { twin, receipt };
  }

  createBlindRollupEngine(options = {}) {
    return new BlindTaintRollupEngine({ ...this.options, ...options });
  }

  executeBlindTaintRollup(rollupParams, options = {}) {
    const engine = options.engine || this.createBlindRollupEngine(options);
    const result = engine.executeRollup(rollupParams);
    return { engine, ...result };
  }

  createAnyonBraidEngine(options = {}) {
    return new AnyonBraidTaintEngine({ ...this.options, ...options });
  }

  simulateAnyonBraidTaint(trace, options = {}) {
    const engine = options.engine || this.createAnyonBraidEngine(options);
    return engine.simulateAstTrace(trace);
  }

  createMemsBridge(options = {}) {
    return new MemsSideChannelBridge({ ...this.options, ...options });
  }

  attestHostHardware(samples = [], options = {}) {
    const bridge = options.bridge || this.createMemsBridge(options);
    if (options.trainingTraces && options.sensorType) {
      bridge.calibrateBaseline(options.sensorType, options.trainingTraces);
    }
    for (const s of samples) {
      bridge.ingestSample(s);
    }
    const receipt = bridge.attestHardwareIntegrity(options);
    return { bridge, receipt };
  }

  createLiquidityPool(options = {}) {
    return new VulnerabilityLiquidityPool({ ...this.options, ...options });
  }

  executeLiquiditySwap(poolParams, options = {}) {
    const pool = options.pool || this.createLiquidityPool(options);
    if (poolParams.action === LiquidityPoolAction.SWAP_BOUNTY_FOR_PATCH || poolParams.bountyIn) {
      return pool.swapBountyForPatch(poolParams.bountyIn, poolParams.minPatchOut || 0, poolParams.actor);
    } else if (poolParams.action === LiquidityPoolAction.SWAP_PATCH_FOR_BOUNTY || poolParams.patchIn) {
      return pool.swapPatchForBounty(poolParams.patchIn, poolParams.minBountyOut || 0, poolParams.actor);
    }
    throw new Error(`Unsupported liquidity swap parameters: ${JSON.stringify(poolParams)}`);
  }

  createPhotonicAccelerator(options = {}) {
    return new PhotonicTaintAccelerator({ ...this.options, ...options });
  }

  simulatePhotonicTaint(astTrace, options = {}) {
    return PhotonicTaintAccelerator.simulateTaintPropagation(astTrace, { ...this.options, ...options });
  }

  createByzantineConsensusEngine(options = {}) {
    return new ByzantineCodebaseConsensusEngine({ ...this.options, ...options });
  }

  async executeByzantineConsensus(transition, options = {}) {
    const engine = options.engine || this.createByzantineConsensusEngine(options);
    return engine.executeConsensusRound(transition, options);
  }

  createLatticeSnarkBridge(options = {}) {
    return new LatticeZkVerificationBridge({ ...this.options, ...options });
  }

  verifyLatticeSnarkPatch(patch, options = {}) {
    return LatticeZkVerificationBridge.verifySafePatchInvariant(patch, { ...this.options, ...options });
  }

  createQuantumAnnealer(options = {}) {
    return new QuantumAnnealer({ ...this.options, ...options });
  }

  minimizeExploitPath(astTrace, options = {}) {
    return ExploitPathMinimizer.minimize(astTrace, { ...this.options, ...options });
  }

  createStateSlasher(options = {}) {
    return new CrossChainStateSlasher({ ...this.options, ...options });
  }

  executeStateSlashing(evidence, options = {}) {
    const slasher = options.slasher || this.createStateSlasher(options);
    return slasher.executeSlashing(evidence);
  }

  createReservoirAnalyzer(options = {}) {
    return new NeuromorphicReservoirAnalyzer({ ...this.options, ...options });
  }

  analyzeReservoirStream(events, options = {}) {
    const analyzer = options.analyzer || this.createReservoirAnalyzer(options);
    return analyzer.evaluateTrace(events, options);
  }
}

export function createScanner(options = {}) {
  return new JsTsScanner(options);
}
