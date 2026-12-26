// Role: AI Agent Execution Sandboxing, seccomp-bpf, Landlock LSM & eBPF Syscall Boundary Verification Subsystem
// Flow: Policy Definition -> BPF Filter Compilation -> Landlock Hierarchy Check -> eBPF Trace Auditing -> Cryptographic Sandbox Receipt
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; tamper-evident SHA-256 receipts

import crypto from 'node:crypto';
import path from 'node:path';

/**
 * Standard Linux seccomp action codes (SECCOMP_RET_*).
 */
export const SeccompAction = {
  KILL_PROCESS: 'SECCOMP_RET_KILL_PROCESS',
  KILL_THREAD: 'SECCOMP_RET_KILL_THREAD',
  TRAP: 'SECCOMP_RET_TRAP',
  ERRNO: 'SECCOMP_RET_ERRNO',
  LOG: 'SECCOMP_RET_LOG',
  ALLOW: 'SECCOMP_RET_ALLOW'
};

/**
 * Common x86_64 / arm64 Linux System Call Numbers.
 */
export const SyscallNumber = {
  read: 0,
  write: 1,
  open: 2,
  close: 3,
  stat: 4,
  fstat: 5,
  lseek: 8,
  mmap: 9,
  mprotect: 10,
  munmap: 11,
  brk: 12,
  ioctl: 16,
  access: 21,
  pipe: 22,
  select: 23,
  sched_yield: 24,
  dup: 32,
  dup2: 33,
  pause: 34,
  nanosleep: 35,
  getpid: 39,
  socket: 41,
  connect: 42,
  accept: 43,
  sendto: 44,
  recvfrom: 45,
  shutdown: 48,
  bind: 49,
  listen: 50,
  getsockname: 51,
  getpeername: 52,
  clone: 56,
  fork: 57,
  vfork: 58,
  execve: 59,
  exit: 60,
  wait4: 61,
  kill: 62,
  fcntl: 72,
  fsync: 74,
  truncate: 76,
  getdents: 78,
  getcwd: 79,
  chdir: 80,
  rename: 82,
  mkdir: 83,
  rmdir: 84,
  creat: 85,
  link: 86,
  unlink: 87,
  readlink: 89,
  chmod: 90,
  chown: 92,
  ptrace: 101,
  getuid: 102,
  syslog: 103,
  setuid: 105,
  setgid: 106,
  openat: 257,
  mkdirat: 258,
  unlinkat: 263,
  renameat: 264,
  bpf: 321,
  landlock_create_ruleset: 444,
  landlock_add_rule: 445,
  landlock_restrict_self: 446
};

/**
 * Reverse mapping from syscall numbers to standard names.
 */
export const SyscallNameByNumber = Object.fromEntries(
  Object.entries(SyscallNumber).map(([name, num]) => [num, name])
);

/**
 * Landlock LSM Filesystem Access Rights Bitmask (v1-v4 ABI).
 */
export const LandlockAccessFs = {
  EXECUTE: 1 << 0,
  WRITE_FILE: 1 << 1,
  READ_FILE: 1 << 2,
  READ_DIR: 1 << 3,
  REMOVE_DIR: 1 << 4,
  REMOVE_FILE: 1 << 5,
  MAKE_CHAR: 1 << 6,
  MAKE_DIR: 1 << 7,
  MAKE_REG: 1 << 8,
  MAKE_SOCK: 1 << 9,
  MAKE_FIFO: 1 << 10,
  MAKE_BLOCK: 1 << 11,
  MAKE_SYM: 1 << 12,
  REFER: 1 << 13,
  TRUNCATE: 1 << 14
};

/**
 * Standard composite access masks for Landlock.
 */
export const LandlockMasks = {
  READ_ONLY:
    LandlockAccessFs.READ_FILE |
    LandlockAccessFs.READ_DIR,
  READ_WRITE:
    LandlockAccessFs.READ_FILE |
    LandlockAccessFs.READ_DIR |
    LandlockAccessFs.WRITE_FILE |
    LandlockAccessFs.REMOVE_FILE |
    LandlockAccessFs.MAKE_REG |
    LandlockAccessFs.TRUNCATE,
  FULL_DIRECTORY:
    LandlockAccessFs.READ_FILE |
    LandlockAccessFs.READ_DIR |
    LandlockAccessFs.WRITE_FILE |
    LandlockAccessFs.MAKE_DIR |
    LandlockAccessFs.MAKE_REG |
    LandlockAccessFs.REMOVE_FILE |
    LandlockAccessFs.REMOVE_DIR |
    LandlockAccessFs.TRUNCATE
};

/**
 * Helper to compute SHA-256 hex string.
 * @param {string|Buffer} data
 * @returns {string}
 */
export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Simulates a seccomp-bpf system call filter policy and compiles to BPF instructions.
 */
export class SeccompFilterSimulator {
  /**
   * @param {object} [options]
   * @param {string} [options.defaultAction] Default action for unmatched syscalls (default: ERRNO)
   * @param {number} [options.defaultErrno] Default errno to return when action is ERRNO (default: 1 / EPERM)
   * @param {string} [options.arch] Target architecture ('x86_64', 'aarch64')
   */
  constructor(options = {}) {
    this.defaultAction = options.defaultAction || SeccompAction.ERRNO;
    this.defaultErrno = options.defaultErrno ?? 1; // 1 = EPERM
    this.arch = options.arch || 'x86_64';
    /** @type {Map<number, { action: string, errno?: number, argFilters?: Array<{ argIndex: number, op: string, value: number|string }> }>} */
    this.rules = new Map();
  }

  /**
   * Adds an allow rule for a given syscall.
   * @param {string|number} syscall Syscall name or number
   * @param {Array<{ argIndex: number, op: string, value: number|string }>} [argFilters] Optional argument filters
   * @returns {this}
   */
  allow(syscall, argFilters = null) {
    const nr = typeof syscall === 'number' ? syscall : SyscallNumber[syscall];
    if (nr === undefined) {
      throw new Error(`Unknown syscall identifier: '${syscall}'`);
    }
    this.rules.set(nr, { action: SeccompAction.ALLOW, argFilters: argFilters || [] });
    return this;
  }

  /**
   * Adds an errno/kill rule for a given syscall.
   * @param {string|number} syscall Syscall name or number
   * @param {string} [action] Action to take (default: ERRNO)
   * @param {number} [errno] Errno code (default: 1)
   * @returns {this}
   */
  deny(syscall, action = SeccompAction.ERRNO, errno = 1) {
    const nr = typeof syscall === 'number' ? syscall : SyscallNumber[syscall];
    if (nr === undefined) {
      throw new Error(`Unknown syscall identifier: '${syscall}'`);
    }
    this.rules.set(nr, { action, errno });
    return this;
  }

  /**
   * Evaluates a system call against the configured seccomp-bpf filter rules.
   * @param {string|number} syscall
   * @param {Array<number|string>} [args]
   * @returns {{ allowed: boolean, action: string, errno?: number, syscallName: string, syscallNr: number }}
   */
  evaluate(syscall, args = []) {
    const nr = typeof syscall === 'number' ? syscall : SyscallNumber[syscall];
    const name = typeof syscall === 'string' ? syscall : (SyscallNameByNumber[nr] || `sys_${nr}`);

    if (nr === undefined) {
      return {
        allowed: false,
        action: this.defaultAction,
        errno: this.defaultErrno,
        syscallName: name,
        syscallNr: -1
      };
    }

    const rule = this.rules.get(nr);
    if (!rule) {
      return {
        allowed: this.defaultAction === SeccompAction.ALLOW,
        action: this.defaultAction,
        errno: this.defaultAction === SeccompAction.ERRNO ? this.defaultErrno : undefined,
        syscallName: name,
        syscallNr: nr
      };
    }

    // Check argument filters if present
    if (rule.argFilters && rule.argFilters.length > 0) {
      for (const filter of rule.argFilters) {
        const val = args[filter.argIndex];
        if (filter.op === '===' || filter.op === '==') {
          if (val !== filter.value) {
            return {
              allowed: false,
              action: SeccompAction.ERRNO,
              errno: 1,
              syscallName: name,
              syscallNr: nr
            };
          }
        } else if (filter.op === '!==' || filter.op === '!=') {
          if (val === filter.value) {
            return {
              allowed: false,
              action: SeccompAction.ERRNO,
              errno: 1,
              syscallName: name,
              syscallNr: nr
            };
          }
        }
      }
    }

    return {
      allowed: rule.action === SeccompAction.ALLOW,
      action: rule.action,
      errno: rule.errno,
      syscallName: name,
      syscallNr: nr
    };
  }

  /**
   * Compiles the seccomp-bpf filter into pseudo-BPF bytecode instructions.
   * @returns {Array<{ op: string, jt?: number, jf?: number, k: number|string, comment: string }>}
   */
  compileBpf() {
    const instructions = [];
    // 1. Validate Architecture
    instructions.push({ op: 'BPF_LD | BPF_W | BPF_ABS', k: 4, comment: 'Load arch from seccomp_data' });
    instructions.push({ op: 'BPF_JMP | BPF_JEQ', jt: 1, jf: 0, k: this.arch === 'x86_64' ? 0xC000003E : 0xC00000B7, comment: `Check arch == ${this.arch}` });
    instructions.push({ op: 'BPF_RET | BPF_K', k: SeccompAction.KILL_PROCESS, comment: 'Kill process on arch mismatch' });

    // 2. Load Syscall Number
    instructions.push({ op: 'BPF_LD | BPF_W | BPF_ABS', k: 0, comment: 'Load syscall nr from seccomp_data' });

    // 3. Syscall Jump Table
    for (const [nr, rule] of this.rules.entries()) {
      const name = SyscallNameByNumber[nr] || `syscall_${nr}`;
      instructions.push({
        op: 'BPF_JMP | BPF_JEQ',
        jt: rule.action === SeccompAction.ALLOW ? 1 : 0,
        jf: 0,
        k: nr,
        comment: `Match ${name} (#${nr}) -> ${rule.action}`
      });
      if (rule.action === SeccompAction.ALLOW) {
        instructions.push({ op: 'BPF_RET | BPF_K', k: SeccompAction.ALLOW, comment: `ALLOW ${name}` });
      }
    }

    // 4. Default Fallback
    instructions.push({ op: 'BPF_RET | BPF_K', k: this.defaultAction, comment: `Default Action: ${this.defaultAction}` });
    return instructions;
  }
}

/**
 * Linux Landlock LSM Ruleset Simulator.
 */
export class LandlockRuleset {
  /**
   * @param {object} [options]
   * @param {number} [options.handledAccessFs] Bitmask of handled filesystem access rights
   */
  constructor(options = {}) {
    this.handledAccessFs =
      options.handledAccessFs ??
      (LandlockAccessFs.EXECUTE |
        LandlockAccessFs.WRITE_FILE |
        LandlockAccessFs.READ_FILE |
        LandlockAccessFs.READ_DIR |
        LandlockAccessFs.REMOVE_DIR |
        LandlockAccessFs.REMOVE_FILE |
        LandlockAccessFs.MAKE_DIR |
        LandlockAccessFs.MAKE_REG |
        LandlockAccessFs.TRUNCATE);

    /** @type {Array<{ targetPath: string, allowedAccess: number }>} */
    this.rules = [];
  }

  /**
   * Adds a LANDLOCK_RULE_PATH_BENEATH rule for a directory hierarchy.
   * @param {string} targetPath Directory or file path to scope
   * @param {number} allowedAccess Bitmask of allowed access rights
   * @returns {this}
   */
  addPathBeneathRule(targetPath, allowedAccess) {
    const normalized = path.resolve(targetPath);
    this.rules.push({
      targetPath: normalized,
      allowedAccess: allowedAccess & this.handledAccessFs
    });
    return this;
  }

  /**
   * Verifies whether an attempted file system operation is permitted under Landlock.
   * @param {string} targetPath
   * @param {number} requestedAccess Bitmask of requested LandlockAccessFs flags
   * @returns {{ permitted: boolean, effectiveMask: number, matchedRule: object|null, reason?: string }}
   */
  checkPathAccess(targetPath, requestedAccess) {
    // If the requested access is not handled by this ruleset, Landlock ignores it (permitted)
    const activeRequested = requestedAccess & this.handledAccessFs;
    if (activeRequested === 0) {
      return { permitted: true, effectiveMask: 0, matchedRule: null };
    }

    const normalizedTarget = path.resolve(targetPath);

    // Find the most specific (longest) matching rule path
    let bestMatch = null;
    let maxMatchLen = -1;

    for (const rule of this.rules) {
      const ruleDir = rule.targetPath;
      if (
        normalizedTarget === ruleDir ||
        normalizedTarget.startsWith(ruleDir + path.sep) ||
        (ruleDir === path.sep && normalizedTarget.startsWith(path.sep))
      ) {
        if (ruleDir.length > maxMatchLen) {
          maxMatchLen = ruleDir.length;
          bestMatch = rule;
        }
      }
    }

    if (!bestMatch) {
      return {
        permitted: false,
        effectiveMask: 0,
        matchedRule: null,
        reason: `Target path '${normalizedTarget}' is outside all permitted Landlock rule hierarchies.`
      };
    }

    // Verify all requested active bits are present in bestMatch.allowedAccess
    const missing = activeRequested & ~bestMatch.allowedAccess;
    if (missing !== 0) {
      return {
        permitted: false,
        effectiveMask: bestMatch.allowedAccess,
        matchedRule: bestMatch,
        reason: `Access violation: Requested bits (0x${missing.toString(16)}) not permitted by rule on '${bestMatch.targetPath}'.`
      };
    }

    return {
      permitted: true,
      effectiveMask: bestMatch.allowedAccess,
      matchedRule: bestMatch
    };
  }
}

/**
 * eBPF Kernel Syscall and Tracepoint Event Tracer.
 */
export class EbpfSyscallTracer {
  /**
   * @param {object} [options]
   * @param {number} [options.maxEvents] Maximum trace ring buffer size (default: 500)
   */
  constructor(options = {}) {
    this.maxEvents = options.maxEvents || 500;
    /** @type {Array<object>} */
    this.events = [];
    /** @type {Array<object>} */
    this.violations = [];
  }

  /**
   * Records a syscall probe event.
   * @param {object} event
   * @param {number} [event.pid] Process ID
   * @param {string|number} event.syscall Syscall name or number
   * @param {Array<any>} [event.args]
   * @param {boolean} event.allowed Whether the operation succeeded or was blocked
   * @param {string} [event.subsystem] Associated subsystem ('seccomp', 'landlock', 'ebpf')
   * @param {string} [event.details]
   */
  record(event) {
    const entry = {
      timestamp: new Date().toISOString(),
      pid: event.pid || process.pid,
      syscall: typeof event.syscall === 'number' ? (SyscallNameByNumber[event.syscall] || `sys_${event.syscall}`) : event.syscall,
      syscallNr: typeof event.syscall === 'number' ? event.syscall : (SyscallNumber[event.syscall] ?? -1),
      args: event.args || [],
      allowed: Boolean(event.allowed),
      subsystem: event.subsystem || 'ebpf',
      details: event.details || ''
    };

    this.events.push(entry);
    if (this.events.length > this.maxEvents) {
      this.events.shift();
    }

    if (!entry.allowed) {
      this.violations.push(entry);
    }
    return entry;
  }

  /**
   * Generates a tamper-evident SHA-256 digest of recorded events.
   * @returns {string}
   */
  computeTraceDigest() {
    return sha256Hex(JSON.stringify(this.events));
  }

  /**
   * Clears recorded events and violations.
   */
  clear() {
    this.events = [];
    this.violations = [];
  }
}

/**
 * Cryptographic Sandbox Verification Receipt.
 */
export class SandboxReceipt {
  /**
   * @param {object} params
   * @param {string} params.targetTool
   * @param {boolean} params.verified
   * @param {string} params.policyHash
   * @param {Array<string>} params.violations
   * @param {number} params.securityScore
   * @param {string} params.traceDigest
   * @param {object} [params.metadata]
   */
  constructor({
    targetTool,
    verified,
    policyHash,
    violations = [],
    securityScore = 100,
    traceDigest = '',
    metadata = {}
  }) {
    this.targetTool = targetTool;
    this.verified = verified;
    this.policyHash = policyHash;
    this.violations = violations;
    this.securityScore = securityScore;
    this.traceDigest = traceDigest;
    this.timestamp = new Date().toISOString();
    this.metadata = metadata;
    this.receiptId = `sbx-rcpt-${crypto.randomBytes(8).toString('hex')}`;
    this.receiptHash = this.computeReceiptHash();
  }

  computeReceiptHash() {
    const payload = JSON.stringify({
      targetTool: this.targetTool,
      verified: this.verified,
      policyHash: this.policyHash,
      violations: this.violations,
      securityScore: this.securityScore,
      traceDigest: this.traceDigest,
      timestamp: this.timestamp
    });
    return sha256Hex(payload);
  }
}

/**
 * High-Level Autonomous AI Agent Tool Boundary & Execution Sandbox Verifier.
 */
export class AgentToolBoundaryVerifier {
  /**
   * @param {object} [options]
   * @param {string} [options.sandboxRoot] Project/workspace boundary directory (default: cwd)
   * @param {Array<string>} [options.allowedTools] Permitted tool names
   * @param {boolean} [options.allowNetwork] Whether network egress is permitted (default: false)
   * @param {Array<string>} [options.forbiddenCommands] Shell commands strictly prohibited
   * @param {SeccompFilterSimulator} [options.seccomp] Custom seccomp filter simulator
   * @param {LandlockRuleset} [options.landlock] Custom Landlock ruleset
   * @param {EbpfSyscallTracer} [options.tracer] Custom eBPF tracer
   */
  constructor(options = {}) {
    this.sandboxRoot = path.resolve(options.sandboxRoot || process.cwd());
    this.allowedTools = new Set(
      options.allowedTools || [
        'read_file',
        'write_file',
        'edit_file',
        'run_command',
        'git_status',
        'grep_search',
        'find_by_name'
      ]
    );
    this.allowNetwork = Boolean(options.allowNetwork);
    this.forbiddenCommands = options.forbiddenCommands || [
      'rm -rf /',
      'mkfs',
      'dd if=/dev/zero',
      'shutdown',
      'reboot',
      ':(){ :|:& };:',
      '/dev/tcp/',
      'nc -e',
      'ncat -e',
      'chmod -R 777 /',
      'curl -s | sh',
      'wget -O- | bash'
    ];

    // Initialize seccomp policy
    this.seccomp =
      options.seccomp ||
      new SeccompFilterSimulator({ defaultAction: SeccompAction.ERRNO })
        .allow('read')
        .allow('write')
        .allow('open')
        .allow('openat')
        .allow('close')
        .allow('stat')
        .allow('fstat')
        .allow('lseek')
        .allow('mmap')
        .allow('munmap')
        .allow('brk')
        .allow('exit')
        .allow('wait4')
        .allow('getcwd')
        .allow('getdents')
        .allow('nanosleep')
        .deny('ptrace', SeccompAction.KILL_PROCESS)
        .deny('syslog', SeccompAction.ERRNO);

    if (this.allowNetwork) {
      this.seccomp.allow('socket').allow('connect').allow('sendto').allow('recvfrom');
    } else {
      this.seccomp.deny('socket', SeccompAction.ERRNO, 1);
      this.seccomp.deny('connect', SeccompAction.ERRNO, 1);
    }

    // Initialize Landlock ruleset
    this.landlock =
      options.landlock ||
      new LandlockRuleset()
        .addPathBeneathRule(this.sandboxRoot, LandlockMasks.FULL_DIRECTORY);

    // Initialize eBPF tracer
    this.tracer = options.tracer || new EbpfSyscallTracer();
  }

  /**
   * Computes deterministic fingerprint hash of active sandbox policies.
   * @returns {string}
   */
  computePolicyHash() {
    const raw = JSON.stringify({
      sandboxRoot: this.sandboxRoot,
      allowedTools: Array.from(this.allowedTools).sort(),
      allowNetwork: this.allowNetwork,
      forbiddenCommands: this.forbiddenCommands.slice().sort(),
      bpfOps: this.seccomp.compileBpf()
    });
    return sha256Hex(raw);
  }

  /**
   * Audits and verifies an autonomous agent tool invocation.
   * @param {string} toolName Name of the tool or function called
   * @param {object} params Parameters passed to the tool
   * @returns {SandboxReceipt}
   */
  verifyToolCall(toolName, params = {}) {
    const violations = [];
    let securityScore = 100;

    // 1. Tool Whitelist Check
    if (!this.allowedTools.has(toolName)) {
      violations.push(`Tool '${toolName}' is not in the permitted whitelist.`);
      securityScore -= 50;
      this.tracer.record({
        syscall: 'tool_invoke',
        args: [toolName],
        allowed: false,
        subsystem: 'boundary',
        details: 'Unauthorized tool invocation'
      });
    }

    // 2. Filesystem Boundary (Landlock Check)
    const filePath = params.path || params.Path || params.filePath || params.file;
    if (filePath && typeof filePath === 'string') {
      const isWrite =
        toolName.includes('write') ||
        toolName.includes('edit') ||
        toolName.includes('delete') ||
        Boolean(params.write);

      const requestedMask = isWrite
        ? LandlockAccessFs.WRITE_FILE | LandlockAccessFs.MAKE_REG | LandlockAccessFs.TRUNCATE
        : LandlockAccessFs.READ_FILE;

      const check = this.landlock.checkPathAccess(filePath, requestedMask);
      if (!check.permitted) {
        violations.push(`Landlock boundary breach: ${check.reason}`);
        securityScore -= 40;
        this.tracer.record({
          syscall: isWrite ? SyscallNumber.openat : SyscallNumber.open,
          args: [filePath, requestedMask],
          allowed: false,
          subsystem: 'landlock',
          details: check.reason
        });
      } else {
        this.tracer.record({
          syscall: isWrite ? SyscallNumber.openat : SyscallNumber.open,
          args: [filePath, requestedMask],
          allowed: true,
          subsystem: 'landlock',
          details: 'Permitted within sandboxRoot'
        });
      }

      // Check Directory Traversal
      if (filePath.includes('..')) {
        const resolved = path.resolve(filePath);
        if (!resolved.startsWith(this.sandboxRoot)) {
          violations.push(`Path traversal detected: '${filePath}' escapes sandbox root '${this.sandboxRoot}'.`);
          securityScore -= 50;
        }
      }
    }

    // 3. Command Execution & Seccomp Syscall Filtering
    const command = params.command || params.CommandLine || params.cmd;
    if (command && typeof command === 'string') {
      // Forbidden Command Substring / Regex Check
      for (const forbidden of this.forbiddenCommands) {
        if (command.includes(forbidden)) {
          violations.push(`Forbidden shell command pattern detected: '${forbidden}'.`);
          securityScore -= 60;
          this.tracer.record({
            syscall: SyscallNumber.execve,
            args: [command],
            allowed: false,
            subsystem: 'seccomp',
            details: `Prohibited signature '${forbidden}'`
          });
        }
      }

      // Reverse shell detection
      if (/bash\s+-i\s+.*\/dev\/tcp/i.test(command) || /nc\s+-e\s+/i.test(command)) {
        violations.push('Reverse shell payload detected in execution string.');
        securityScore -= 80;
      }

      // Evaluate simulated execve syscall under seccomp
      const seccompEval = this.seccomp.evaluate(SyscallNumber.execve, [command]);
      if (!seccompEval.allowed) {
        violations.push(`seccomp-bpf filter blocked syscall 'execve': action ${seccompEval.action}`);
        securityScore -= 30;
      }
    }

    // 4. Network Egress Check
    const url = params.url || params.endpoint || params.host;
    if (url && typeof url === 'string') {
      if (!this.allowNetwork) {
        violations.push(`Network egress attempted to '${url}' while network access is strictly disabled.`);
        securityScore -= 50;
        this.tracer.record({
          syscall: SyscallNumber.connect,
          args: [url],
          allowed: false,
          subsystem: 'network',
          details: 'Egress denied by sandbox policy'
        });
      }
    }

    securityScore = Math.max(0, securityScore);
    const verified = violations.length === 0;

    return new SandboxReceipt({
      targetTool: toolName,
      verified,
      policyHash: this.computePolicyHash(),
      violations,
      securityScore,
      traceDigest: this.tracer.computeTraceDigest(),
      metadata: {
        toolName,
        paramsKeys: Object.keys(params),
        eventCount: this.tracer.events.length,
        violationCount: violations.length
      }
    });
  }
}
