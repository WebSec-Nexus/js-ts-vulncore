// Role: Unit Test Suite for JsTsTaintEngine
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { JsTsLexer } from '../src/core/js_ts_lexer.mjs';
import { JsTsAstParser } from '../src/core/js_ts_ast_parser.mjs';
import { JsTsTaintEngine } from '../src/core/taint_engine.mjs';

function runTaint(code) {
  const lexer = new JsTsLexer(code);
  const tokens = lexer.tokenize();
  const parser = new JsTsAstParser(tokens);
  const ast = parser.parse();
  const engine = new JsTsTaintEngine(ast);
  engine.run();
  return engine;
}

describe('JsTsTaintEngine Data Flow Propagation', () => {
  it('propagates taint from direct request object to variable', () => {
    const code = 'const username = req.body.username;';
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('username'), 'Expected username to be tainted');
    const taint = engine.taintedVars.get('username');
    assert.strictEqual(taint.isTainted, true);
    assert.strictEqual(taint.source, 'req.body.username');
  });

  it('propagates taint through destructuring assignments', () => {
    const code = 'const { user, query } = req;';
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('user'), 'Expected user to be tainted');
    assert.ok(engine.taintedVars.has('query'), 'Expected query to be tainted');
  });

  it('propagates taint through template literal interpolation', () => {
    const code = 'const input = req.query.cmd; const command = `echo ${input}`;';
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('input'));
    assert.ok(engine.taintedVars.has('command'));
  });

  it('clears taint when variable is reassigned to constant literal', () => {
    const code = 'let text = req.query.name; text = "safe constant";';
    const engine = runTaint(code);

    assert.strictEqual(engine.taintedVars.has('text'), false, 'Expected text taint to be purged');
  });

  it('marks sanitizers applied on tainted flow', () => {
    const code = 'const raw = req.query.html; const clean = DOMPurify.sanitize(raw);';
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('clean'));
    const taint = engine.taintedVars.get('clean');
    assert.ok(taint.sanitizers.includes('DOMPurify.sanitize'));
  });

  it('propagates taint through ternary expressions in consequent and alternate', () => {
    const code1 = 'const x = isAllowed ? req.query.input : "safe";';
    const engine1 = runTaint(code1);
    assert.ok(engine1.taintedVars.has('x'), 'Expected x to be tainted from consequent');

    const code2 = 'const y = isDenied ? "safe" : req.body.payload;';
    const engine2 = runTaint(code2);
    assert.ok(engine2.taintedVars.has('y'), 'Expected y to be tainted from alternate');
  });

  it('propagates taint through rest patterns and spread elements', () => {
    const code = 'const { id, ...details } = req.body; const [first, ...rest] = req.query.items; const copy = { ...req.body };';
    const engine = runTaint(code);

    assert.ok(engine.taintedVars.has('details'), 'Expected object rest to be tainted');
    assert.ok(engine.taintedVars.has('rest'), 'Expected array rest to be tainted');
    assert.ok(engine.taintedVars.has('copy'), 'Expected spread object to be tainted');
  });
});
