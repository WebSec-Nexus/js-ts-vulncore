# Security Policy

## Supported Versions

Security updates and patches are actively applied to the following release trains:

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `3.1.x` | :white_check_mark: | Current Active Release (Self-Healing Daemon, SMT Reachability Proofs, Attack Surface ASI, ZK Compliance NIZK) |
| `3.0.x` | :white_check_mark: | Active Release (Dynamic Symbolic Execution, SMT Solver, Zero-Harm PoC Sandbox, Semantic AST Bridge) |
| `2.1.x` | :white_check_mark: | Maintenance Release (Worker Pool, Pratt Wasm, Monorepo Telemetry) |
| `2.0.x` | :white_check_mark: | Maintenance Release (Monorepo Workspace, Whole-Project Call Graph, Taint Invariance) |
| `1.2.x` | :white_check_mark: | Maintenance Release (LSP, Remediation, Custom Rule DSL) |
| `1.1.x` | :white_check_mark: | Maintenance Release (Next.js 15, Fastify, Hono, AST Cache) |
| `1.0.x` | :white_check_mark: | Maintenance Release |
| `< 1.0.0` | :x: | Deprecated Pre-releases |

---

## Security Architecture & Invariants (Milestone 3.1)

`js-ts-vulncore` adheres to rigorous defense-in-depth principles across all subsystems:

1. **Autonomous Self-Healing with SMT & AST Proofs**:
   - Remediation synthesis is protected by a two-stage verification barrier: (1) Safe AST check guaranteeing zero syntax errors and zero security regressions, followed by (2) Symbolic execution path UNSAT verification proving that exploit payloads cannot reach dangerous sinks.
   - Every healing action produces an immutable `HealingReceipt` containing SHA-256 digests of the original, patched, and diff contents, along with the SMT proof certificate.
   - Version control operations use direct binary invocation (`execFileSync`) with explicit argument vectors, eliminating shell string interpolation and preventing OS command injection (CWE-78).

2. **Zero-Knowledge (ZK) Compliance Proofs & Merkle Audit Architecture**:
   - Non-Interactive Zero-Knowledge (NIZK) proofs demonstrate compliance with OWASP Top 10 (2026), PCI-DSS 4.0, SOC2 Type II, and ISO-27001 standards.
   - Proves compliance without leaking source code, file paths, AST nodes, or internal infrastructure details to public verifiers.
   - Full codebase integrity is anchored in a binary SHA-256 Merkle tree root (`codebaseMerkleRoot`).
   - Witness commitments use 256-bit cryptographically secure random blinding factors with Fiat-Shamir challenge recomputation (`FiatShamir-Merkle-NIZK`), ensuring 100% tamper detection and non-forgeability.

3. **Attack Surface Exposure Index (ASI) & Perimeter Invariance**:
   - Automated discovery of perimeter entry points across Express, Next.js 15 (Route Handlers & Server Actions), Fastify, Hono, WebSockets, and CLI/IPC interfaces.
   - Quantitative Exposure Index calculation incorporating authentication status, reachable dangerous sinks, parameter surface, and cyclomatic complexity.
   - Differential attack surface tracking (`DifferentialAttackSurfaceReport`) with regression alerts when unauthenticated exposure expands.

4. **Zero External Runtime Dependencies**:
   - Pure ESM architecture backed solely by Node.js standard built-ins (`node:crypto`, `node:worker_threads`, `node:fs`, `node:path`, `node:child_process`) and standalone Rust WebAssembly (Wasm 1.0) binaries.

5. **Memory Hygiene & Zeroize Wiping**:
   - Linear WebAssembly memory buffers allocated during tokenization and Pratt parsing are zeroized with zero bytes (`.fill(0)` in JavaScript and `core::ptr::write_bytes` in Rust) immediately prior to deallocation.
   - Worker thread pools strictly release task envelopes, pending promise callbacks, and worker handles.

6. **Input Sanitization, Bounds Checking & Safe Execution**:
   - File and directory paths from CLI arguments and API calls are strictly normalized via `path.resolve` with filesystem existence and regular file guards.
   - Debounce timeouts, concurrency counts, and array indices are strictly clamped within validated bounds.
   - No dynamic string interpolation is passed to OS shell interpreters.

7. **Zero-Zombie Task & Process Lifecycle**:
   - Clean lifecycle disposal across workers, watchers, and servers (`WorkerPoolScanner.terminate`, `SelfHealingDaemon.startWatcher().stop`, `MetricsExpositionServer.stop`).
   - Signal handlers (`SIGINT`, `SIGTERM`) clean up pending timers and watchers before process exit.

8. **Zero Secrets**:
   - No cryptographic keys, tokens, or plaintext credentials exist within source artifacts.

---

## Reporting a Vulnerability

The security and integrity of `js-ts-vulncore` are paramount. If you discover a security vulnerability or bypass in the taint engine, parser, self-healing daemon, SMT solver, or ZK compliance engine:

1. **Do NOT open a public GitHub issue.**
2. Report it privately on GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**.
3. Include:
   - A minimal reproducible code example (`.js` or `.ts`).
   - Expected behavior vs. actual behavior (e.g., false negative bypass, SMT unsoundness, or parser crash).
   - Any proposed patch or sanitizer enhancement.

We will acknowledge receipt within 24 hours and coordinate a coordinated disclosure timeline.
