// Role: Unit Test Suite for JsTsLexer
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { JsTsLexer, TokenType } from '../src/core/js_ts_lexer.mjs';

describe('JsTsLexer Tokenizer Tests', () => {
  it('tokenizes keywords, identifiers, and literals', () => {
    const code = 'const count = 42; let message = "hello world";';
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();

    assert.strictEqual(tokens[0].type, TokenType.KEYWORD);
    assert.strictEqual(tokens[0].value, 'const');
    assert.strictEqual(tokens[1].type, TokenType.IDENTIFIER);
    assert.strictEqual(tokens[1].value, 'count');
    assert.strictEqual(tokens[2].type, TokenType.OPERATOR);
    assert.strictEqual(tokens[2].value, '=');
    assert.strictEqual(tokens[3].type, TokenType.LITERAL_NUMBER);
    assert.strictEqual(tokens[3].value, '42');
  });

  it('tokenizes template literals with nested expressions', () => {
    const code = '`User ${user.id} logged in`';
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();

    assert.strictEqual(tokens[0].type, TokenType.TEMPLATE_HEAD);
    assert.strictEqual(tokens[0].value, 'User ');
    assert.strictEqual(tokens[1].type, TokenType.IDENTIFIER);
    assert.strictEqual(tokens[1].value, 'user');
    assert.strictEqual(tokens[2].type, TokenType.OPERATOR);
    assert.strictEqual(tokens[2].value, '.');
    assert.strictEqual(tokens[3].type, TokenType.IDENTIFIER);
    assert.strictEqual(tokens[3].value, 'id');
    assert.strictEqual(tokens[4].type, TokenType.TEMPLATE_TAIL);
    assert.strictEqual(tokens[4].value, ' logged in');
  });

  it('tokenizes optional chaining and nullish coalescing', () => {
    const code = 'const val = obj?.prop ?? "default";';
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();

    const ops = tokens.filter((t) => t.type === TokenType.OPERATOR).map((t) => t.value);
    assert.ok(ops.includes('?.'));
    assert.ok(ops.includes('??'));
  });

  it('tokenizes private fields and unicode escapes', () => {
    const code = 'class A { #privateField = "\\u0041"; }';
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();

    const privToken = tokens.find((t) => t.value === '#privateField');
    assert.ok(privToken, 'Expected #privateField token');

    const strToken = tokens.find((t) => t.type === TokenType.LITERAL_STRING);
    assert.strictEqual(strToken.value, 'A');
  });

  it('correctly discriminates regex literals from division', () => {
    const code = 'const r = /([a-z]+)+/g; const d = 10 / 2;';
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();

    const reg = tokens.find((t) => t.type === TokenType.LITERAL_REGEXP);
    assert.ok(reg, 'Expected regex token');
    assert.strictEqual(reg.value, '/([a-z]+)+/g');

    const divOp = tokens.find((t) => t.type === TokenType.OPERATOR && t.value === '/');
    assert.ok(divOp, 'Expected division operator token');
  });

  it('tokenizes spread and rest operator (...) correctly', () => {
    const code = 'const copy = { ...obj }; const [a, ...rest] = arr;';
    const lexer = new JsTsLexer(code);
    const tokens = lexer.tokenize();

    const spreadOps = tokens.filter((t) => t.type === TokenType.OPERATOR && t.value === '...');
    assert.strictEqual(spreadOps.length, 2, 'Expected 2 spread operator (...) tokens');
  });
});
