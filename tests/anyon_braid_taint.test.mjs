// Role: Topological Anyon Braid Taint Gate Unit & Integration Test Suite
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  Complex,
  AnyonModelType,
  TopologicalCharge,
  TopologicalBraidRegister,
  AnyonBraidReceipt,
  AnyonBraidTaintEngine,
  PHI_GOLDEN_RATIO
} from '../src/anyon/anyon_braid_taint.mjs';

test('Complex Number Arithmetic Suite', async (t) => {
  await t.test('performs basic complex operations correctly', () => {
    const a = new Complex(3, 4);
    const b = new Complex(1, -2);

    const sum = a.add(b);
    assert.equal(sum.re, 4);
    assert.equal(sum.im, 2);

    const diff = a.sub(b);
    assert.equal(diff.re, 2);
    assert.equal(diff.im, 6);

    const prod = a.mul(b);
    assert.equal(prod.re, 11);
    assert.equal(prod.im, -2);

    assert.equal(a.normSq(), 25);
    assert.equal(a.magnitude(), 5);
  });

  await t.test('handles complex division and Euler formula', () => {
    const a = new Complex(2, 4);
    const b = new Complex(2, 0);
    const quot = a.div(b);
    assert.equal(quot.re, 1);
    assert.equal(quot.im, 2);

    const expZero = Complex.expI(0);
    assert.equal(expZero.re, 1);
    assert.equal(expZero.im, 0);

    const expPi = Complex.expI(Math.PI);
    assert.ok(Math.abs(expPi.re + 1) < 1e-10);
    assert.ok(Math.abs(expPi.im) < 1e-10);
  });
});

test('Topological Braid Register & Anyon Physics Simulation', async (t) => {
  await t.test('initializes Fibonacci register with proper Hilbert space dimensions', () => {
    const reg4 = new TopologicalBraidRegister({ strandCount: 4, model: AnyonModelType.FIBONACCI });
    assert.equal(reg4.strandCount, 4);
    assert.equal(reg4.hilbertDim, 2); // F_2 = 2

    const reg5 = new TopologicalBraidRegister({ strandCount: 5, model: AnyonModelType.FIBONACCI });
    assert.equal(reg5.hilbertDim, 3); // F_3 = 3
  });

  await t.test('initializes Majorana zero mode register correctly', () => {
    const regMaj = new TopologicalBraidRegister({ strandCount: 4, model: AnyonModelType.MAJORANA_ZERO_MODE });
    assert.equal(regMaj.model, AnyonModelType.MAJORANA_ZERO_MODE);
    assert.equal(regMaj.hilbertDim, 2);
  });

  await t.test('applies braid operations and tracks writhe and Artin relations', () => {
    const reg = new TopologicalBraidRegister({ strandCount: 4, model: AnyonModelType.FIBONACCI });
    reg.injectTaint(1, 'userInput');

    reg.applyBraid(1, 1, 'AST_ASSIGN');
    reg.applyBraid(2, 1, 'AST_CALL');
    reg.applyBraid(1, -1, 'AST_INVERSE');

    assert.equal(reg.braidWords.length, 3);
    assert.equal(reg.computeWrithe(), 1); // 1 + 1 - 1 = 1
    assert.ok(reg.computeTopologicalFidelity() > 0.95);
    assert.equal(reg.verifyArtinRelations(), true);
  });

  await t.test('measures sink and produces verified AnyonBraidReceipt', () => {
    const reg = new TopologicalBraidRegister({ strandCount: 4 });
    reg.injectTaint(1, 'req.query.source');
    reg.applyBraid(1, 1, 'sanitize_check');
    reg.applyBraid(2, 1, 'db_query_sink');

    const receipt = reg.generateReceipt({
      sinkIndex: 3,
      targetAstNode: 'db.query(taintedParam)'
    });

    assert.ok(receipt);
    assert.ok(receipt.receiptId);
    assert.equal(receipt.isTainted, true);
    assert.equal(receipt.measuredCharge, TopologicalCharge.NON_ABELIAN_TAU);
    assert.ok(receipt.probabilityTau > 0);
    assert.equal(receipt.verifyIntegrity(), true);

    const summary = receipt.toFormattedSummary();
    assert.ok(summary.includes('ANYON BRAID TAINT RECEIPT'));
    assert.ok(summary.includes('FIBONACCI'));
    assert.ok(summary.includes('CRITICAL_TAINT_REACHABLE'));
  });
});

test('AnyonBraidTaintEngine High-Level Ingestion Suite', async (t) => {
  await t.test('simulates AST trace end-to-end', () => {
    const engine = new AnyonBraidTaintEngine();
    const trace = {
      source: 'untrusted_input',
      sink: 'eval_sink',
      steps: [
        { op: 'braid', left: 1, desc: 'VariableAssignment' },
        { op: 'braid', left: 2, desc: 'FunctionCallArgument' },
        { op: 'reverse', left: 1, desc: 'TemporaryClone' }
      ]
    };

    const { register, receipt } = engine.simulateAstTrace(trace);
    assert.ok(register);
    assert.ok(receipt);
    assert.equal(receipt.verifyIntegrity(), true);
    assert.ok(receipt.braidWordCount >= 3);
    assert.equal(receipt.isTainted, true);
  });
});
