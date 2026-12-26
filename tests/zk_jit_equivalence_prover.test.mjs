import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ZkJitEquivalenceProver,
  JitBytecodeProgram,
  JitInstruction,
  JitOpcode,
  AstSemanticEvaluator,
  fieldAdd,
  fieldSub,
  fieldMul,
  BN254_MODULUS,
  ZkJitEquivalenceReceipt
} from '../src/jit_prover/zk_jit_equivalence_prover.mjs';

describe('Autonomous Zero-Knowledge Formal Equivalence Prover Suite', () => {
  it('performs exact BN254 finite field arithmetic', () => {
    const a = 100n;
    const b = 250n;
    assert.equal(fieldAdd(a, b), 350n);
    assert.equal(fieldSub(b, a), 150n);
    assert.equal(fieldMul(a, b), 25000n);

    // Modular underflow wrap
    const underflow = fieldSub(0n, 1n);
    assert.equal(underflow, BN254_MODULUS - 1n);
  });

  it('executes JIT bytecode program instructions correctly', () => {
    const program = new JitBytecodeProgram('calc_linear');
    // r0 = x, r1 = y
    // r2 = r0 * 2
    program.addInstruction(new JitInstruction({ opcode: JitOpcode.CONST, dest: 'r2', imm: 2n }));
    program.addInstruction(new JitInstruction({ opcode: JitOpcode.MUL, dest: 'r3', src1: 'r0', src2: 'r2' }));
    // r0 = r3 + r1
    program.addInstruction(new JitInstruction({ opcode: JitOpcode.ADD, dest: 'r0', src1: 'r3', src2: 'r1' }));
    program.addInstruction(new JitInstruction({ opcode: JitOpcode.RETURN, src1: 'r0' }));

    const res = program.execute({ r0: 10n, r1: 5n });
    assert.equal(res, 25n); // (10 * 2) + 5 = 25
  });

  it('evaluates AST semantic expressions and computes AST hash', () => {
    const val = AstSemanticEvaluator.evaluateExpression('x * 2 + y', { x: 10n, y: 5n });
    assert.equal(val, 25n);

    const hash = AstSemanticEvaluator.computeAstHash('const z = x * 2 + y;');
    assert.equal(hash.length, 64);
  });

  it('proves formal algebraic equivalence between AST and compliant JIT program', () => {
    const prover = new ZkJitEquivalenceProver({ samplePoints: 16 });

    // JS Expression: x * 3 + y
    const jsExpr = 'x * 3 + y';

    // JIT Program:
    // r2 = 3
    // r3 = r0 * r2
    // r0 = r3 + r1
    const jitProg = new JitBytecodeProgram('fast_math');
    jitProg.addInstruction(new JitInstruction({ opcode: JitOpcode.CONST, dest: 'r2', imm: 3n }));
    jitProg.addInstruction(new JitInstruction({ opcode: JitOpcode.MUL, dest: 'r3', src1: 'r0', src2: 'r2' }));
    jitProg.addInstruction(new JitInstruction({ opcode: JitOpcode.ADD, dest: 'r0', src1: 'r3', src2: 'r1' }));
    jitProg.addInstruction(new JitInstruction({ opcode: JitOpcode.RETURN, src1: 'r0' }));

    const receipt = prover.proveEquivalence('fast_math', jsExpr, jitProg, ['x', 'y']);

    assert.ok(receipt instanceof ZkJitEquivalenceReceipt);
    assert.equal(receipt.isEquivalent, true);
    assert.equal(receipt.verify(), true);
    assert.ok(receipt.samplePointsCount === 16);

    const report = receipt.formatReport();
    assert.ok(report.includes('FORMALLY PROVEN EQUIVALENT'));
    assert.ok(report.includes('Verified Valid  : true'));
  });

  it('detects divergence when JIT program has semantic drift / off-by-one bug', () => {
    const prover = new ZkJitEquivalenceProver({ samplePoints: 8 });

    // JS Expression: x + y
    const jsExpr = 'x + y';

    // Buggy JIT Program: returns (x + y) + 1
    const buggyProg = new JitBytecodeProgram('buggy_jit');
    buggyProg.addInstruction(new JitInstruction({ opcode: JitOpcode.ADD, dest: 'r2', src1: 'r0', src2: 'r1' }));
    buggyProg.addInstruction(new JitInstruction({ opcode: JitOpcode.CONST, dest: 'r3', imm: 1n }));
    buggyProg.addInstruction(new JitInstruction({ opcode: JitOpcode.ADD, dest: 'r0', src1: 'r2', src2: 'r3' }));
    buggyProg.addInstruction(new JitInstruction({ opcode: JitOpcode.RETURN, src1: 'r0' }));

    const receipt = prover.proveEquivalence('buggy_jit', jsExpr, buggyProg, ['x', 'y']);

    assert.equal(receipt.isEquivalent, false);
    assert.equal(receipt.verify(), true);

    const report = receipt.formatReport();
    assert.ok(report.includes('INEQUIVALENT / DIVERGENT'));
  });
});
