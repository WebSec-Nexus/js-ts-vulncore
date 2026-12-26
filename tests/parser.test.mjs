// Role: Unit Test Suite for JsTsAstParser
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { JsTsLexer } from '../src/core/js_ts_lexer.mjs';
import { JsTsAstParser, NodeTypes } from '../src/core/js_ts_ast_parser.mjs';

function parseCode(code) {
  const lexer = new JsTsLexer(code);
  const tokens = lexer.tokenize();
  const parser = new JsTsAstParser(tokens);
  return parser.parse();
}

describe('JsTsAstParser AST Node Construction', () => {
  it('parses variable declarations with destructuring', () => {
    const code = 'const { user, query: { id } } = req.body;';
    const ast = parseCode(code);

    assert.strictEqual(ast.type, NodeTypes.PROGRAM);
    assert.strictEqual(ast.body[0].type, NodeTypes.VARIABLE_DECLARATION);
    const decl = ast.body[0].declarations[0];
    assert.strictEqual(decl.id.type, 'ObjectPattern');
    assert.strictEqual(decl.init.type, NodeTypes.MEMBER_EXPRESSION);
  });

  it('parses function declarations and arrow functions', () => {
    const code = 'function add(a, b) { return a + b; } const mul = (x, y) => x * y;';
    const ast = parseCode(code);

    assert.strictEqual(ast.body[0].type, NodeTypes.FUNCTION_DECLARATION);
    assert.strictEqual(ast.body[0].id.name, 'add');
    assert.strictEqual(ast.body[0].params.length, 2);

    const arrowDecl = ast.body[1].declarations[0];
    assert.strictEqual(arrowDecl.init.type, NodeTypes.ARROW_FUNCTION_EXPRESSION);
  });

  it('parses class declarations with methods and fields', () => {
    const code = `
      class SecurityController extends BaseController {
        static handle(req) {
          return req.body;
        }
      }
    `;
    const ast = parseCode(code);

    assert.strictEqual(ast.body[0].type, NodeTypes.CLASS_DECLARATION);
    assert.strictEqual(ast.body[0].id.name, 'SecurityController');
    assert.strictEqual(ast.body[0].methods[0].static, true);
    assert.strictEqual(ast.body[0].methods[0].key.name, 'handle');
  });

  it('parses JSX elements and attributes', () => {
    const code = '<UserBadge username={user.name} active={true} />';
    const ast = parseCode(code);

    const exprStmt = ast.body[0];
    assert.strictEqual(exprStmt.expression.type, NodeTypes.JSX_ELEMENT);
    assert.strictEqual(exprStmt.expression.name, 'UserBadge');
    assert.strictEqual(exprStmt.expression.attributes.length, 2);
  });

  it('strips TypeScript type annotations cleanly', () => {
    const code = 'const count: number = 10; function greet(name: string): string { return "Hi " + name; }';
    const ast = parseCode(code);

    assert.strictEqual(ast.body[0].type, NodeTypes.VARIABLE_DECLARATION);
    assert.strictEqual(ast.body[0].declarations[0].id.name, 'count');
    assert.strictEqual(ast.body[0].declarations[0].init.value, 10);

    const func = ast.body[1];
    assert.strictEqual(func.type, NodeTypes.FUNCTION_DECLARATION);
    assert.strictEqual(func.id.name, 'greet');
  });

  it('parses ternary conditional expressions and nested ternaries with right-associativity', () => {
    const code = 'const res = isValid ? accept() : fallback ? tryAgain() : reject();';
    const ast = parseCode(code);

    const decl = ast.body[0].declarations[0];
    assert.strictEqual(decl.init.type, NodeTypes.CONDITIONAL_EXPRESSION);
    assert.strictEqual(decl.init.test.name, 'isValid');
    assert.strictEqual(decl.init.consequent.type, NodeTypes.CALL_EXPRESSION);
    assert.strictEqual(decl.init.alternate.type, NodeTypes.CONDITIONAL_EXPRESSION);
    assert.strictEqual(decl.init.alternate.test.name, 'fallback');
  });

  it('parses nested JSX fragments containing arrow functions with destructuring defaults and spread props', () => {
    const code = '<Component prop={(x, { y = 1 }) => <Sub { ...x } />} />';
    const ast = parseCode(code);

    const expr = ast.body[0].expression;
    assert.strictEqual(expr.type, NodeTypes.JSX_ELEMENT);
    assert.strictEqual(expr.name, 'Component');
    const propAttr = expr.attributes[0];
    assert.strictEqual(propAttr.value.type, NodeTypes.ARROW_FUNCTION_EXPRESSION);
    assert.strictEqual(propAttr.value.params.length, 2);
    assert.strictEqual(propAttr.value.body.type, NodeTypes.JSX_ELEMENT);
    assert.strictEqual(propAttr.value.body.attributes[0].type, 'JSXSpreadAttribute');
  });

  it('parses rest elements in object and array destructuring patterns', () => {
    const code = 'const { id, ...details } = user; const [first, ...rest] = items;';
    const ast = parseCode(code);

    const objDecl = ast.body[0].declarations[0];
    assert.strictEqual(objDecl.id.properties[1].type, 'RestElement');
    assert.strictEqual(objDecl.id.properties[1].argument.name, 'details');

    const arrDecl = ast.body[1].declarations[0];
    assert.strictEqual(arrDecl.id.elements[1].type, 'RestElement');
    assert.strictEqual(arrDecl.id.elements[1].argument.name, 'rest');
  });
});
