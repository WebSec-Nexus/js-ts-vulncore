import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SmtVariable,
  SmtExpression,
  PathConstraint,
  SmtSolver,
  SymbolicPath,
  SymbolicExecutionEngine,
  JsTsLexer,
  JsTsAstParser
} from '../src/index.mjs';

test('SMT Solver Unit Tests: Linear Arithmetic & Boolean Logic', async (t) => {
  await t.test('solves simple integer inequality satisfying bounds', () => {
    const solver = new SmtSolver();
    const x = solver.declareVariable('x', 'integer');

    const constraints = [
      new PathConstraint(SmtExpression.gt(x, 10)),
      new PathConstraint(SmtExpression.lt(x, 20)),
    ];

    const result = solver.solve(constraints);
    assert.equal(result.sat, true);
    assert.ok(result.model.x > 10 && result.model.x < 20);
  });

  await t.test('detects contradictory arithmetic bounds as UNSAT with core', () => {
    const solver = new SmtSolver();
    const x = solver.declareVariable('x', 'integer');

    const constraints = [
      new PathConstraint(SmtExpression.gte(x, 100)),
      new PathConstraint(SmtExpression.lte(x, 50)),
    ];

    const result = solver.solve(constraints);
    assert.equal(result.sat, false);
    assert.ok(result.unsatCore.length > 0);
  });

  await t.test('handles boolean assignment and negation', () => {
    const solver = new SmtSolver();
    const isAdmin = solver.declareVariable('isAdmin', 'boolean');

    const constraints = [
      new PathConstraint(SmtExpression.eq(isAdmin, true)),
    ];

    const result = solver.solve(constraints);
    assert.equal(result.sat, true);
    assert.equal(result.model.isAdmin, true);
  });
});

test('SMT Solver Unit Tests: String Theory', async (t) => {
  await t.test('solves string constraints with prefix, contains, and suffix', () => {
    const solver = new SmtSolver();
    const token = solver.declareVariable('token', 'string');

    const constraints = [
      new PathConstraint(SmtExpression.startsWith(token, 'Bearer_')),
      new PathConstraint(SmtExpression.contains(token, 'admin')),
      new PathConstraint(SmtExpression.endsWith(token, '_v1')),
    ];

    const result = solver.solve(constraints);
    assert.equal(result.sat, true);
    const val = result.model.token;
    assert.ok(val.startsWith('Bearer_'));
    assert.ok(val.includes('admin'));
    assert.ok(val.endsWith('_v1'));
  });

  await t.test('detects contradictory string equality and not-equality', () => {
    const solver = new SmtSolver();
    const user = solver.declareVariable('user', 'string');

    const constraints = [
      new PathConstraint(SmtExpression.eq(user, 'root')),
      new PathConstraint(SmtExpression.neq(user, 'root')),
    ];

    const result = solver.solve(constraints);
    assert.equal(result.sat, false);
    assert.ok(result.unsatCore.length > 0);
  });
});

test('Symbolic Execution Engine AST Evaluation', async (t) => {
  await t.test('proves sink reachability on feasible branch and derives input model', () => {
    const code = `
      function handleRequest(role, level) {
        if (role === 'admin') {
          if (level > 5) {
            eval('doSensitiveWork()');
          }
        }
      }
    `;

    const lexer = new JsTsLexer(code, { filename: 'test.js' });
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens, code, { filename: 'test.js' });
    const ast = parser.parse();

    const engine = new SymbolicExecutionEngine();
    const evaluation = engine.evaluateFunction(ast, { targetSink: 'eval' });

    assert.equal(evaluation.sinkReachability.length, 1);
    const sinkInfo = evaluation.sinkReachability[0];
    assert.equal(sinkInfo.feasible, true);
    assert.equal(sinkInfo.concreteInputs.role, 'admin');
    assert.ok(sinkInfo.concreteInputs.level > 5);
  });

  await t.test('proves sink is unfeasible when branch guards are contradictory (False Positive Elimination)', () => {
    const code = `
      function handleRequest(x) {
        if (x > 100) {
          if (x < 50) {
            eval('unreachableDanger()');
          }
        }
      }
    `;

    const lexer = new JsTsLexer(code, { filename: 'test.js' });
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens, code, { filename: 'test.js' });
    const ast = parser.parse();

    const engine = new SymbolicExecutionEngine();
    const evaluation = engine.evaluateFunction(ast, { targetSink: 'eval' });

    assert.equal(evaluation.sinkReachability.length, 1);
    const sinkInfo = evaluation.sinkReachability[0];
    assert.equal(sinkInfo.feasible, false);
    assert.ok(sinkInfo.unsatReason.length > 0);
  });

  await t.test('proveTaintFeasibility method produces certificate', () => {
    const engine = new SymbolicExecutionEngine();
    const sourceNode = { name: 'userInput' };
    const sinkNode = { name: 'child_process.exec' };
    const branches = [
      { condition: { type: 'BinaryExpression', operator: '===', left: { type: 'Identifier', name: 'userInput' }, right: { type: 'Literal', value: 'secret' } }, expectedValue: true }
    ];

    const proof = engine.proveTaintFeasibility(sourceNode, sinkNode, branches);
    assert.equal(proof.feasible, true);
    assert.equal(proof.concretePayload.userInput, 'secret');
    assert.ok(proof.proofCertificate.startsWith('SAT:'));
  });
});
