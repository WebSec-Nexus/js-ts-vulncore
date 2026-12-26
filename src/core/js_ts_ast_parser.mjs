// Role: Pratt Precedence AST Parser for JavaScript, TypeScript, JSX & Modern ECMAScript
// Flow: Token Stream -> AST (24 Standard Node Types with Source Locations) -> Taint Engine
// Invariant: Zero external runtime dependencies; strips TypeScript annotations cleanly; robust against incomplete ASTs

import { TokenType } from './js_ts_lexer.mjs';

export const NodeTypes = {
  PROGRAM: 'Program',
  VARIABLE_DECLARATION: 'VariableDeclaration',
  VARIABLE_DECLARATOR: 'VariableDeclarator',
  FUNCTION_DECLARATION: 'FunctionDeclaration',
  FUNCTION_EXPRESSION: 'FunctionExpression',
  ARROW_FUNCTION_EXPRESSION: 'ArrowFunctionExpression',
  CLASS_DECLARATION: 'ClassDeclaration',
  METHOD_DEFINITION: 'MethodDefinition',
  BLOCK_STATEMENT: 'BlockStatement',
  RETURN_STATEMENT: 'ReturnStatement',
  EXPRESSION_STATEMENT: 'ExpressionStatement',
  IF_STATEMENT: 'IfStatement',
  SWITCH_STATEMENT: 'SwitchStatement',
  TRY_CATCH_STATEMENT: 'TryCatchStatement',
  CALL_EXPRESSION: 'CallExpression',
  MEMBER_EXPRESSION: 'MemberExpression',
  ASSIGNMENT_EXPRESSION: 'AssignmentExpression',
  BINARY_EXPRESSION: 'BinaryExpression',
  UNARY_EXPRESSION: 'UnaryExpression',
  ARRAY_LITERAL: 'ArrayLiteral',
  OBJECT_LITERAL: 'ObjectLiteral',
  PROPERTY: 'Property',
  TEMPLATE_LITERAL: 'TemplateLiteral',
  JSX_ELEMENT: 'JSXElement',
  NEW_EXPRESSION: 'NewExpression',
  CONDITIONAL_EXPRESSION: 'ConditionalExpression',
  IDENTIFIER: 'Identifier',
  LITERAL: 'Literal',
  IMPORT_DECLARATION: 'ImportDeclaration',
  EXPORT_NAMED_DECLARATION: 'ExportNamedDeclaration',
  EXPORT_ALL_DECLARATION: 'ExportAllDeclaration',
  EXPORT_DEFAULT_DECLARATION: 'ExportDefaultDeclaration'
};

const PRECEDENCE = {
  ASSIGNMENT: 1,      // =, +=, -=, ??=, etc.
  CONDITIONAL: 2,     // ? :
  LOGICAL_OR: 3,      // ||, ??
  LOGICAL_AND: 4,     // &&
  BITWISE_OR: 5,      // |
  BITWISE_XOR: 6,     // ^
  BITWISE_AND: 7,     // &
  EQUALITY: 8,        // ==, !=, ===, !==
  RELATIONAL: 9,      // <, <=, >, >=, instanceof, in
  SHIFT: 10,          // <<, >>, >>>
  ADDITIVE: 11,       // +, -
  MULTIPLICATIVE: 12, // *, /, %
  EXPONENTIATION: 13, // **
  CALL: 14,           // ()
  MEMBER: 15          // ., ?., []
};

export class JsTsAstParser {
  constructor(tokens, filename = '<anonymous>') {
    this.tokens = tokens;
    this.filename = filename;
    this.pos = 0;
    this.errors = [];
  }

  cur() {
    return this.tokens[this.pos] || { type: TokenType.EOF, value: '', line: 0, column: 0 };
  }

  peek(offset = 1) {
    return this.tokens[this.pos + offset] || { type: TokenType.EOF, value: '', line: 0, column: 0 };
  }

  advance() {
    const token = this.cur();
    this.pos++;
    return token;
  }

  match(type, value = null) {
    const t = this.cur();
    if (t.type === type && (value === null || t.value === value)) {
      return this.advance();
    }
    return null;
  }

  expect(type, value = null) {
    const token = this.match(type, value);
    if (!token) {
      const actual = this.cur();
      this.errors.push({
        type: 'SYNTAX_ERROR',
        message: `Expected ${type}${value ? ` '${value}'` : ''} but found ${actual.type} '${actual.value}'`,
        line: actual.line,
        column: actual.column
      });
      // Silently recover by creating a dummy token
      return { type, value: value || '', line: actual.line, column: actual.column };
    }
    return token;
  }

  parse() {
    const body = [];
    while (this.cur().type !== TokenType.EOF) {
      const stmt = this.parseStatement();
      if (stmt) body.push(stmt);
      else this.advance();
    }
    return {
      type: NodeTypes.PROGRAM,
      filename: this.filename,
      body,
      loc: { line: 1, column: 1 }
    };
  }

  parseStatement() {
    const t = this.cur();

    // TypeScript declarations to skip (interface, type, declare, namespace, enum)
    if (t.type === TokenType.KEYWORD && ['type', 'interface', 'declare', 'namespace', 'enum'].includes(t.value)) {
      this.skipTypeScriptDeclaration();
      return null;
    }

    // Export / Import skip / pass-through
    if (t.type === TokenType.KEYWORD && t.value === 'export') {
      const loc = { line: t.line, column: t.column };
      this.advance();
      let isDefault = false;
      if (this.cur().type === TokenType.KEYWORD && this.cur().value === 'default') {
        this.advance();
        isDefault = true;
      }
      // export * from './foo.mjs' OR export * as ns from './foo.mjs'
      if (this.cur().type === TokenType.OPERATOR && this.cur().value === '*') {
        this.advance();
        let exported = null;
        if (this.cur().value === 'as') {
          this.advance();
          if (this.cur().type === TokenType.IDENTIFIER) {
            exported = this.cur().value;
            this.advance();
          }
        }
        let source = '';
        if (this.cur().value === 'from') {
          this.advance();
        }
        if (this.cur().type === TokenType.LITERAL_STRING) {
          source = this.cur().value;
          this.advance();
        }
        this.match(TokenType.DELIMITER, ';');
        return {
          type: NodeTypes.EXPORT_ALL_DECLARATION,
          source,
          exported,
          isExported: true,
          loc
        };
      }
      if (this.cur().type === TokenType.DELIMITER && this.cur().value === '{') {
        this.advance();
        const specifiers = [];
        while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
          if (this.cur().type === TokenType.IDENTIFIER) {
            const local = this.cur().value;
            this.advance();
            let exported = local;
            if (this.cur().value === 'as') {
              this.advance();
              if (this.cur().type === TokenType.IDENTIFIER) {
                exported = this.cur().value;
                this.advance();
              }
            }
            specifiers.push({ local, exported, name: exported });
          } else {
            this.advance();
          }
          this.match(TokenType.DELIMITER, ',');
        }
        this.match(TokenType.DELIMITER, '}');
        let source = null;
        if (this.cur().value === 'from') {
          this.advance();
          if (this.cur().type === TokenType.LITERAL_STRING) {
            source = this.cur().value;
            this.advance();
          }
        }
        this.match(TokenType.DELIMITER, ';');
        return {
          type: NodeTypes.EXPORT_NAMED_DECLARATION,
          specifiers,
          source,
          isExported: true,
          loc
        };
      }
      const stmt = this.parseStatement();
      if (stmt) {
        stmt.isExported = true;
        stmt.exported = true;
        if (isDefault) {
          stmt.isDefault = true;
          stmt.default = true;
        }
      }
      return stmt;
    }

    if (t.type === TokenType.KEYWORD && t.value === 'import') {
      return this.parseImportStatement();
    }

    // Variable declaration: const, let, var
    if (t.type === TokenType.KEYWORD && ['const', 'let', 'var'].includes(t.value)) {
      return this.parseVariableDeclaration();
    }

    // Function declaration: function or async function
    if (
      (t.type === TokenType.KEYWORD && t.value === 'function') ||
      (t.type === TokenType.KEYWORD && t.value === 'async' && this.peek().value === 'function')
    ) {
      return this.parseFunctionDeclaration();
    }

    // Class declaration
    if (t.type === TokenType.KEYWORD && t.value === 'class') {
      return this.parseClassDeclaration();
    }

    // If statement
    if (t.type === TokenType.KEYWORD && t.value === 'if') {
      return this.parseIfStatement();
    }

    // Return statement
    if (t.type === TokenType.KEYWORD && t.value === 'return') {
      return this.parseReturnStatement();
    }

    // Try / Catch / Finally statement
    if (t.type === TokenType.KEYWORD && t.value === 'try') {
      return this.parseTryCatchStatement();
    }

    // Switch statement
    if (t.type === TokenType.KEYWORD && t.value === 'switch') {
      return this.parseSwitchStatement();
    }

    // Block statement { ... }
    if (t.type === TokenType.DELIMITER && t.value === '{') {
      return this.parseBlockStatement();
    }

    // Empty statement ;
    if (t.type === TokenType.DELIMITER && t.value === ';') {
      this.advance();
      return null;
    }

    // Expression statement
    const expr = this.parseExpression();
    if (this.match(TokenType.DELIMITER, ';')) {
      // consumed ;
    }
    return {
      type: NodeTypes.EXPRESSION_STATEMENT,
      expression: expr,
      loc: expr ? expr.loc : { line: t.line, column: t.column }
    };
  }

  skipTypeScriptDeclaration() {
    this.advance(); // consume keyword
    let braceDepth = 0;
    while (this.cur().type !== TokenType.EOF) {
      const c = this.cur();
      if (c.value === '{') braceDepth++;
      else if (c.value === '}') {
        braceDepth--;
        if (braceDepth <= 0) {
          this.advance();
          break;
        }
      } else if (braceDepth === 0 && (c.value === ';' || c.type === TokenType.KEYWORD)) {
        if (c.value === ';') this.advance();
        break;
      }
      this.advance();
    }
  }

  parseImportStatement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // consume 'import'
    const specifiers = [];
    let source = '';

    // TypeScript import type { ... }
    if (this.cur().value === 'type' && (this.peek().value === '{' || this.peek().value === '*' || this.peek().type === TokenType.IDENTIFIER)) {
      this.advance();
    }

    // Bare import: import './style.css';
    if (this.cur().type === TokenType.LITERAL_STRING) {
      source = this.cur().value;
      this.advance();
      this.match(TokenType.DELIMITER, ';');
      return {
        type: NodeTypes.IMPORT_DECLARATION,
        source,
        specifiers,
        loc
      };
    }

    // Default import: import def from './foo';
    if (this.cur().type === TokenType.IDENTIFIER && this.cur().value !== 'from') {
      const local = this.cur().value;
      this.advance();
      specifiers.push({
        type: 'ImportDefaultSpecifier',
        local,
        imported: 'default'
      });
      if (this.match(TokenType.DELIMITER, ',')) {
        // Can be followed by * as ns or { ... }
      }
    }

    // Namespace import: import * as ns from './foo';
    if (this.cur().type === TokenType.OPERATOR && this.cur().value === '*') {
      this.advance();
      if (this.cur().value === 'as') {
        this.advance();
      }
      if (this.cur().type === TokenType.IDENTIFIER) {
        const local = this.cur().value;
        this.advance();
        specifiers.push({
          type: 'ImportNamespaceSpecifier',
          local,
          imported: '*'
        });
      }
    } else if (this.cur().type === TokenType.DELIMITER && this.cur().value === '{') {
      // Named imports: import { a, b as c } from './foo';
      this.advance();
      while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
        if (this.cur().value === 'type') {
          this.advance();
        }
        if (this.cur().type === TokenType.IDENTIFIER) {
          const imported = this.cur().value;
          this.advance();
          let local = imported;
          if (this.cur().value === 'as') {
            this.advance();
            if (this.cur().type === TokenType.IDENTIFIER) {
              local = this.cur().value;
              this.advance();
            }
          }
          specifiers.push({
            type: 'ImportSpecifier',
            imported,
            local
          });
        } else {
          this.advance();
        }
        this.match(TokenType.DELIMITER, ',');
      }
      this.match(TokenType.DELIMITER, '}');
    }

    // from 'source'
    if (this.cur().value === 'from') {
      this.advance();
    }
    if (this.cur().type === TokenType.LITERAL_STRING) {
      source = this.cur().value;
      this.advance();
    } else {
      while (this.cur().type !== TokenType.EOF && this.cur().value !== ';') {
        if (this.cur().type === TokenType.LITERAL_STRING) {
          source = this.cur().value;
        }
        this.advance();
      }
    }
    this.match(TokenType.DELIMITER, ';');

    return {
      type: NodeTypes.IMPORT_DECLARATION,
      source,
      specifiers,
      loc
    };
  }

  parseVariableDeclaration() {
    const kindToken = this.advance(); // const, let, var
    const declarations = [];

    while (true) {
      const declarator = this.parseVariableDeclarator();
      if (declarator) declarations.push(declarator);

      if (this.match(TokenType.DELIMITER, ',')) {
        continue;
      }
      break;
    }

    this.match(TokenType.DELIMITER, ';');
    return {
      type: NodeTypes.VARIABLE_DECLARATION,
      kind: kindToken.value,
      declarations,
      loc: { line: kindToken.line, column: kindToken.column }
    };
  }

  parseVariableDeclarator() {
    const id = this.parseBindingPattern();
    this.skipTypeAnnotation();

    let init = null;
    if (this.match(TokenType.OPERATOR, '=')) {
      init = this.parseExpression();
    }

    return {
      type: NodeTypes.VARIABLE_DECLARATOR,
      id,
      init,
      loc: id ? id.loc : { line: this.cur().line, column: this.cur().column }
    };
  }

  parseBindingPattern() {
    const t = this.cur();
    if (t.value === '{') {
      // Destructuring object: const { a, b: c } = ...
      return this.parseObjectBindingPattern();
    }
    if (t.value === '[') {
      // Destructuring array: const [a, b] = ...
      return this.parseArrayBindingPattern();
    }
    if (t.type === TokenType.IDENTIFIER) {
      this.advance();
      return {
        type: NodeTypes.IDENTIFIER,
        name: t.value,
        loc: { line: t.line, column: t.column }
      };
    }
    this.advance();
    return { type: NodeTypes.IDENTIFIER, name: t.value || '_unknown', loc: { line: t.line, column: t.column } };
  }

  parseObjectBindingPattern() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // consume {
    const properties = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
      if (this.match(TokenType.OPERATOR, '...')) {
        const restId = this.parseBindingPattern();
        properties.push({ type: 'RestElement', argument: restId });
      } else {
        const key = this.cur().value;
        this.advance();
        let value = { type: NodeTypes.IDENTIFIER, name: key, loc };
        if (this.match(TokenType.OPERATOR, ':') || this.match(TokenType.DELIMITER, ':')) {
          value = this.parseBindingPattern();
        }
        let defaultValue = null;
        if (this.match(TokenType.OPERATOR, '=')) {
          defaultValue = this.parseExpression();
        }
        properties.push({
          type: NodeTypes.PROPERTY,
          key: { type: NodeTypes.IDENTIFIER, name: key },
          value,
          defaultValue,
          loc
        });
      }
      this.match(TokenType.DELIMITER, ',');
    }
    this.match(TokenType.DELIMITER, '}');
    return { type: 'ObjectPattern', properties, loc };
  }

  parseArrayBindingPattern() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // consume [
    const elements = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== ']') {
      if (this.match(TokenType.OPERATOR, '...')) {
        const restId = this.parseBindingPattern();
        elements.push({ type: 'RestElement', argument: restId });
      } else if (this.cur().value === ',') {
        elements.push(null);
      } else {
        elements.push(this.parseBindingPattern());
      }
      this.match(TokenType.DELIMITER, ',');
    }
    this.match(TokenType.DELIMITER, ']');
    return { type: 'ArrayPattern', elements, loc };
  }

  skipTypeAnnotation() {
    // Strips : Type, <T, U>, satisfies Type, as Type
    if (this.cur().value === ':') {
      this.advance(); // consume :
      let depth = 0;
      while (this.cur().type !== TokenType.EOF) {
        const val = this.cur().value;
        if (val === '<' || val === '(' || val === '{' || val === '[') depth++;
        else if (val === '>' || val === ')' || val === '}' || val === ']') {
          if (depth > 0) depth--;
          else break;
        } else if (depth === 0 && (val === '=' || val === ',' || val === ';' || val === ')' || val === '}')) {
          break;
        }
        this.advance();
      }
    }
  }

  parseFunctionDeclaration() {
    let isAsync = false;
    if (this.cur().value === 'async') {
      isAsync = true;
      this.advance();
    }
    const funcToken = this.advance(); // function
    let name = null;
    if (this.cur().type === TokenType.IDENTIFIER) {
      name = this.advance().value;
    }

    this.skipGenerics();
    const params = this.parseParameters();
    this.skipTypeAnnotation();
    const body = this.parseBlockStatement();

    return {
      type: NodeTypes.FUNCTION_DECLARATION,
      id: name ? { type: NodeTypes.IDENTIFIER, name } : null,
      async: isAsync,
      params,
      body,
      loc: { line: funcToken.line, column: funcToken.column }
    };
  }

  skipGenerics() {
    if (this.cur().value === '<') {
      this.advance();
      let depth = 1;
      while (this.cur().type !== TokenType.EOF && depth > 0) {
        if (this.cur().value === '<') depth++;
        else if (this.cur().value === '>') depth--;
        this.advance();
      }
    }
  }

  parseParameters() {
    this.expect(TokenType.DELIMITER, '(');
    const params = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== ')') {
      const p = this.parseBindingPattern();
      this.skipTypeAnnotation();
      if (this.match(TokenType.OPERATOR, '=')) {
        const def = this.parseExpression();
        params.push({ type: 'AssignmentPattern', left: p, right: def });
      } else {
        params.push(p);
      }
      this.match(TokenType.DELIMITER, ',');
    }
    this.expect(TokenType.DELIMITER, ')');
    return params;
  }

  parseClassDeclaration() {
    const classToken = this.advance(); // class
    let name = null;
    if (this.cur().type === TokenType.IDENTIFIER) {
      name = this.advance().value;
    }
    let superClass = null;
    if (this.match(TokenType.KEYWORD, 'extends')) {
      superClass = this.parseExpression();
    }
    if (this.match(TokenType.KEYWORD, 'implements')) {
      this.skipTypeScriptDeclaration();
    }

    this.expect(TokenType.DELIMITER, '{');
    const methods = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
      let isStatic = false;
      let isAsync = false;
      if (this.cur().value === 'static') {
        isStatic = true;
        this.advance();
      }
      if (this.cur().value === 'async') {
        isAsync = true;
        this.advance();
      }
      const mName = this.cur().value;
      const mLoc = { line: this.cur().line, column: this.cur().column };
      this.advance();
      if (this.cur().value === '(') {
        const params = this.parseParameters();
        this.skipTypeAnnotation();
        const body = this.parseBlockStatement();
        methods.push({
          type: NodeTypes.METHOD_DEFINITION,
          key: { type: NodeTypes.IDENTIFIER, name: mName },
          static: isStatic,
          async: isAsync,
          params,
          body,
          loc: mLoc
        });
      } else {
        // Class field: prop = val;
        this.skipTypeAnnotation();
        if (this.match(TokenType.OPERATOR, '=')) {
          this.parseExpression();
        }
        this.match(TokenType.DELIMITER, ';');
      }
    }
    this.expect(TokenType.DELIMITER, '}');

    return {
      type: NodeTypes.CLASS_DECLARATION,
      id: name ? { type: NodeTypes.IDENTIFIER, name } : null,
      superClass,
      methods,
      loc: { line: classToken.line, column: classToken.column }
    };
  }

  parseIfStatement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // if
    this.expect(TokenType.DELIMITER, '(');
    const test = this.parseExpression();
    this.expect(TokenType.DELIMITER, ')');
    const consequent = this.parseStatement();
    let alternate = null;
    if (this.match(TokenType.KEYWORD, 'else')) {
      alternate = this.parseStatement();
    }
    return {
      type: NodeTypes.IF_STATEMENT,
      test,
      consequent,
      alternate,
      loc
    };
  }

  parseReturnStatement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // return
    let argument = null;
    if (this.cur().value !== ';' && this.cur().value !== '}' && this.cur().type !== TokenType.EOF) {
      argument = this.parseExpression();
    }
    this.match(TokenType.DELIMITER, ';');
    return {
      type: NodeTypes.RETURN_STATEMENT,
      argument,
      loc
    };
  }

  parseTryCatchStatement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // try
    const block = this.parseBlockStatement();
    let handler = null;
    let finalizer = null;

    if (this.match(TokenType.KEYWORD, 'catch')) {
      let param = null;
      if (this.match(TokenType.DELIMITER, '(')) {
        param = this.parseBindingPattern();
        this.expect(TokenType.DELIMITER, ')');
      }
      const catchBlock = this.parseBlockStatement();
      handler = { type: 'CatchClause', param, body: catchBlock };
    }

    if (this.match(TokenType.KEYWORD, 'finally')) {
      finalizer = this.parseBlockStatement();
    }

    return {
      type: NodeTypes.TRY_CATCH_STATEMENT,
      block,
      handler,
      finalizer,
      loc
    };
  }

  parseSwitchStatement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // switch
    this.expect(TokenType.DELIMITER, '(');
    const discriminant = this.parseExpression();
    this.expect(TokenType.DELIMITER, ')');
    this.expect(TokenType.DELIMITER, '{');
    const cases = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
      if (this.match(TokenType.KEYWORD, 'case')) {
        const test = this.parseExpression();
        this.expect(TokenType.OPERATOR, ':');
        const consequent = [];
        while (this.cur().value !== 'case' && this.cur().value !== 'default' && this.cur().value !== '}') {
          const s = this.parseStatement();
          if (s) consequent.push(s);
        }
        cases.push({ type: 'SwitchCase', test, consequent });
      } else if (this.match(TokenType.KEYWORD, 'default')) {
        this.expect(TokenType.OPERATOR, ':');
        const consequent = [];
        while (this.cur().value !== 'case' && this.cur().value !== 'default' && this.cur().value !== '}') {
          const s = this.parseStatement();
          if (s) consequent.push(s);
        }
        cases.push({ type: 'SwitchCase', test: null, consequent });
      } else {
        this.advance();
      }
    }
    this.expect(TokenType.DELIMITER, '}');
    return {
      type: NodeTypes.SWITCH_STATEMENT,
      discriminant,
      cases,
      loc
    };
  }

  parseBlockStatement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.expect(TokenType.DELIMITER, '{');
    const body = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
      const stmt = this.parseStatement();
      if (stmt) body.push(stmt);
    }
    this.expect(TokenType.DELIMITER, '}');
    return {
      type: NodeTypes.BLOCK_STATEMENT,
      body,
      loc
    };
  }

  parseExpression(precedence = 0) {
    let left = this.parsePrimary();

    while (this.cur().type !== TokenType.EOF) {
      // TypeScript type cast assertions: expr as Type or expr satisfies Type
      if (this.cur().value === 'as' || this.cur().value === 'satisfies') {
        this.advance();
        this.skipTypeAnnotation();
        continue;
      }

      // Arrow function after identifier or parens: (a, b) => expr
      if (this.cur().value === '=>') {
        left = this.parseArrowFunction(left);
        continue;
      }

      // Member Access: .prop or ?.prop or [expr] or ?.[expr]
      if (this.cur().value === '.' || this.cur().value === '?.') {
        const isOptional = this.cur().value === '?.';
        this.advance();
        if (this.match(TokenType.DELIMITER, '[')) {
          const property = this.parseExpression();
          this.expect(TokenType.DELIMITER, ']');
          left = {
            type: NodeTypes.MEMBER_EXPRESSION,
            object: left,
            property,
            computed: true,
            optional: isOptional,
            loc: left.loc
          };
          continue;
        }
        const propToken = this.advance();
        left = {
          type: NodeTypes.MEMBER_EXPRESSION,
          object: left,
          property: { type: NodeTypes.IDENTIFIER, name: propToken.value, loc: { line: propToken.line, column: propToken.column } },
          computed: false,
          optional: isOptional,
          loc: left.loc
        };
        continue;
      }

      if (this.cur().value === '[') {
        this.advance();
        const property = this.parseExpression();
        this.expect(TokenType.DELIMITER, ']');
        left = {
          type: NodeTypes.MEMBER_EXPRESSION,
          object: left,
          property,
          computed: true,
          optional: false,
          loc: left.loc
        };
        continue;
      }

      // Function Call: func(args)
      if (this.cur().value === '(') {
        left = this.parseCallExpression(left);
        continue;
      }

      // Ternary / Conditional Expression: test ? consequent : alternate
      if (this.cur().value === '?') {
        const opPrec = PRECEDENCE.CONDITIONAL;
        if (opPrec <= precedence) break;
        this.advance(); // consume ?
        const consequent = this.parseExpression(0);
        if (this.cur().value === ':') {
          this.advance(); // consume :
        }
        const alternate = this.parseExpression(opPrec - 1);
        left = {
          type: NodeTypes.CONDITIONAL_EXPRESSION,
          test: left,
          consequent,
          alternate,
          loc: left.loc
        };
        continue;
      }

      // Binary / Logical / Assignment Operators
      const op = this.cur().value;
      const opPrec = this.getOperatorPrecedence(op);
      if (opPrec <= precedence) break;

      this.advance(); // consume operator

      if (this.isAssignmentOperator(op)) {
        const right = this.parseExpression(opPrec - 1);
        left = {
          type: NodeTypes.ASSIGNMENT_EXPRESSION,
          operator: op,
          left,
          right,
          loc: left.loc
        };
      } else {
        const right = this.parseExpression(opPrec);
        left = {
          type: NodeTypes.BINARY_EXPRESSION,
          operator: op,
          left,
          right,
          loc: left.loc
        };
      }
    }

    return left;
  }

  parsePrimary() {
    const t = this.cur();

    // Literal String
    if (t.type === TokenType.LITERAL_STRING) {
      this.advance();
      return { type: NodeTypes.LITERAL, value: t.value, raw: JSON.stringify(t.value), loc: { line: t.line, column: t.column } };
    }

    // Literal Number
    if (t.type === TokenType.LITERAL_NUMBER) {
      this.advance();
      return { type: NodeTypes.LITERAL, value: Number(t.value), raw: t.value, loc: { line: t.line, column: t.column } };
    }

    // Literal Boolean
    if (t.type === TokenType.LITERAL_BOOLEAN) {
      this.advance();
      return { type: NodeTypes.LITERAL, value: t.value, raw: String(t.value), loc: { line: t.line, column: t.column } };
    }

    // Literal Null
    if (t.type === TokenType.LITERAL_NULL) {
      this.advance();
      return { type: NodeTypes.LITERAL, value: null, raw: 'null', loc: { line: t.line, column: t.column } };
    }

    // Literal RegExp
    if (t.type === TokenType.LITERAL_REGEXP) {
      this.advance();
      return { type: NodeTypes.LITERAL, value: t.value, raw: t.value, isRegExp: true, loc: { line: t.line, column: t.column } };
    }

    // Template Literal (Single string without substitution)
    if (t.type === TokenType.TEMPLATE_NO_SUBST) {
      this.advance();
      return {
        type: NodeTypes.TEMPLATE_LITERAL,
        quasis: [{ value: t.value, raw: t.value }],
        expressions: [],
        loc: { line: t.line, column: t.column }
      };
    }

    // Template Literal with substitution: `head ${expr} tail`
    if (t.type === TokenType.TEMPLATE_HEAD) {
      return this.parseTemplateWithSubst();
    }

    // New Expression: new Constructor(args)
    if (t.value === 'new') {
      const loc = { line: t.line, column: t.column };
      this.advance(); // consume new
      let callee = this.parsePrimary();
      while (this.cur().value === '.' || this.cur().value === '?.') {
        const isOptional = this.cur().value === '?.';
        this.advance();
        const propToken = this.advance();
        callee = {
          type: NodeTypes.MEMBER_EXPRESSION,
          object: callee,
          property: { type: NodeTypes.IDENTIFIER, name: propToken.value, loc: { line: propToken.line, column: propToken.column } },
          computed: false,
          optional: isOptional,
          loc: callee.loc
        };
      }
      let args = [];
      if (this.cur().value === '(') {
        const call = this.parseCallExpression(callee);
        args = call.arguments;
      }
      return {
        type: NodeTypes.NEW_EXPRESSION,
        callee,
        arguments: args,
        loc
      };
    }

    // Unary Operators: !, +, -, ~, typeof, void, delete, await
    if (['!', '+', '-', '~', 'typeof', 'void', 'delete', 'await'].includes(t.value)) {
      const opToken = this.advance();
      const argument = this.parseExpression(PRECEDENCE.MEMBER);
      return {
        type: NodeTypes.UNARY_EXPRESSION,
        operator: opToken.value,
        argument,
        prefix: true,
        loc: { line: opToken.line, column: opToken.column }
      };
    }

    // Grouping Parens or Arrow Function params: (a, b) => ...
    if (t.value === '(') {
      const loc = { line: t.line, column: t.column };
      this.advance();
      if (this.cur().value === ')') {
        this.advance();
        if (this.cur().value === '=>') {
          return this.parseArrowFunction({ type: 'EmptyParamList', loc });
        }
        return { type: 'EmptyParen', loc };
      }

      const elements = [];
      while (this.cur().type !== TokenType.EOF && this.cur().value !== ')') {
        elements.push(this.parseExpression());
        if (this.match(TokenType.DELIMITER, ',')) {
          continue;
        }
        break;
      }
      this.expect(TokenType.DELIMITER, ')');

      if (this.cur().value === '=>') {
        return this.parseArrowFunction(elements);
      }
      if (elements.length === 1) {
        return elements[0];
      }
      return {
        type: 'SequenceExpression',
        expressions: elements,
        loc
      };
    }

    // Array Literal: [a, b, c]
    if (t.value === '[') {
      return this.parseArrayLiteral();
    }

    // Object Literal: { a: 1, b: 2 }
    if (t.value === '{') {
      return this.parseObjectLiteral();
    }

    // JSX Element or Fragment: <Component prop={val}>...</Component> or <div /> or <>...</>
    if (t.value === '<' && (this.peek().value === '>' || this.isIdentifierStart(this.peek().value[0] || ''))) {
      return this.parseJSXElement();
    }

    // Identifiers & Keywords
    if (t.type === TokenType.IDENTIFIER || t.type === TokenType.KEYWORD) {
      // Inline arrow function: x => expr
      if (this.peek().value === '=>') {
        const param = this.advance();
        return this.parseArrowFunction({
          type: NodeTypes.IDENTIFIER,
          name: param.value,
          loc: { line: param.line, column: param.column }
        });
      }
      this.advance();
      return {
        type: NodeTypes.IDENTIFIER,
        name: t.value,
        loc: { line: t.line, column: t.column }
      };
    }

    // Fallback: advance and return generic identifier
    this.advance();
    return { type: NodeTypes.IDENTIFIER, name: t.value || '_fallback', loc: { line: t.line, column: t.column } };
  }

  parseTemplateWithSubst() {
    const head = this.advance(); // TEMPLATE_HEAD
    const quasis = [{ value: head.value, raw: head.value }];
    const expressions = [];

    while (this.cur().type !== TokenType.EOF) {
      const expr = this.parseExpression();
      expressions.push(expr);

      if (this.cur().type === TokenType.TEMPLATE_MIDDLE) {
        const mid = this.advance();
        quasis.push({ value: mid.value, raw: mid.value });
      } else if (this.cur().type === TokenType.TEMPLATE_TAIL) {
        const tail = this.advance();
        quasis.push({ value: tail.value, raw: tail.value });
        break;
      } else {
        break;
      }
    }

    return {
      type: NodeTypes.TEMPLATE_LITERAL,
      quasis,
      expressions,
      loc: { line: head.line, column: head.column }
    };
  }

  parseArrayLiteral() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // consume [
    const elements = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== ']') {
      if (this.match(TokenType.OPERATOR, '...')) {
        const argument = this.parseExpression();
        elements.push({ type: 'SpreadElement', argument });
      } else if (this.cur().value === ',') {
        elements.push(null);
      } else {
        elements.push(this.parseExpression());
      }
      this.match(TokenType.DELIMITER, ',');
    }
    this.expect(TokenType.DELIMITER, ']');
    return {
      type: NodeTypes.ARRAY_LITERAL,
      elements,
      loc
    };
  }

  parseObjectLiteral() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // consume {
    const properties = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== '}') {
      if (this.match(TokenType.OPERATOR, '...')) {
        const argument = this.parseExpression();
        properties.push({ type: 'SpreadElement', argument });
      } else {
        const propLoc = { line: this.cur().line, column: this.cur().column };
        let key = null;
        let computed = false;
        if (this.match(TokenType.DELIMITER, '[')) {
          key = this.parseExpression();
          this.expect(TokenType.DELIMITER, ']');
          computed = true;
        } else {
          const kToken = this.advance();
          key = { type: NodeTypes.IDENTIFIER, name: kToken.value, loc: propLoc };
        }

        let value = key;
        let defaultValue = null;
        if (this.match(TokenType.OPERATOR, ':') || this.match(TokenType.DELIMITER, ':')) {
          value = this.parseExpression();
        } else if (this.match(TokenType.OPERATOR, '=')) {
          defaultValue = this.parseExpression();
          value = { type: 'AssignmentPattern', left: key, right: defaultValue, loc: propLoc };
        } else if (this.cur().value === '(') {
          // Method shorthand: foo() { ... }
          const params = this.parseParameters();
          const body = this.parseBlockStatement();
          value = { type: NodeTypes.FUNCTION_EXPRESSION, params, body, loc: propLoc };
        }

        properties.push({
          type: NodeTypes.PROPERTY,
          key,
          value,
          defaultValue,
          computed,
          loc: propLoc
        });
      }
      this.match(TokenType.DELIMITER, ',');
    }
    this.expect(TokenType.DELIMITER, '}');
    return {
      type: NodeTypes.OBJECT_LITERAL,
      properties,
      loc
    };
  }

  parseCallExpression(callee) {
    const loc = callee.loc;
    this.advance(); // consume (
    const args = [];
    while (this.cur().type !== TokenType.EOF && this.cur().value !== ')') {
      if (this.match(TokenType.OPERATOR, '...')) {
        const arg = this.parseExpression();
        args.push({ type: 'SpreadElement', argument: arg });
      } else {
        args.push(this.parseExpression());
      }
      this.match(TokenType.DELIMITER, ',');
    }
    this.expect(TokenType.DELIMITER, ')');
    return {
      type: NodeTypes.CALL_EXPRESSION,
      callee,
      arguments: args,
      loc
    };
  }

  parseArrowFunction(left) {
    this.expect(TokenType.OPERATOR, '=>');
    let params = [];
    let isAsync = false;
    if (left.type === NodeTypes.CALL_EXPRESSION && left.callee?.name === 'async') {
      isAsync = true;
      params = left.arguments || [];
    } else if (left.type === NodeTypes.IDENTIFIER) {
      params = [left];
    } else if (left.type === 'SequenceExpression') {
      params = left.expressions;
    } else if (left.type === 'ArrayPattern') {
      params = left.elements;
    } else if (left.type === 'EmptyParamList') {
      params = [];
    } else if (Array.isArray(left)) {
      params = left;
    } else {
      params = [left];
    }

    let body = null;
    if (this.cur().value === '{') {
      body = this.parseBlockStatement();
    } else {
      body = this.parseExpression();
    }

    return {
      type: NodeTypes.ARROW_FUNCTION_EXPRESSION,
      params,
      body,
      async: isAsync,
      loc: left.loc
    };
  }

  parseJSXElement() {
    const loc = { line: this.cur().line, column: this.cur().column };
    this.advance(); // consume <
    if (this.cur().value === '>') {
      this.advance(); // consume > of <>
      while (this.cur().type !== TokenType.EOF) {
        if (this.cur().value === '<' && this.peek().value === '/') {
          this.advance(); // <
          this.advance(); // /
          this.match(TokenType.OPERATOR, '>') || this.match(TokenType.DELIMITER, '>');
          break;
        }
        this.advance();
      }
      return {
        type: NodeTypes.JSX_ELEMENT,
        name: 'Fragment',
        attributes: [],
        loc
      };
    }

    const tagToken = this.advance();
    const tagName = tagToken.value;
    const attributes = [];

    while (
      this.cur().type !== TokenType.EOF &&
      this.cur().value !== '>' &&
      this.cur().value !== '/>' &&
      !(this.cur().value === '/' && this.peek().value === '>')
    ) {
      if (this.cur().value === '{') {
        // Spread attribute: {...props}
        this.advance();
        if (this.match(TokenType.OPERATOR, '...')) {
          attributes.push({ type: 'JSXSpreadAttribute', argument: this.parseExpression() });
        }
        this.expect(TokenType.DELIMITER, '}');
      } else {
        const attrName = this.advance().value;
        let attrValue = null;
        if (this.match(TokenType.OPERATOR, '=')) {
          if (this.cur().value === '{') {
            this.advance();
            attrValue = this.parseExpression();
            this.expect(TokenType.DELIMITER, '}');
          } else {
            attrValue = this.parsePrimary();
          }
        }
        attributes.push({
          type: 'JSXAttribute',
          name: attrName,
          value: attrValue
        });
      }
    }

    let isSelfClosing = this.match(TokenType.OPERATOR, '/>');
    if (!isSelfClosing && this.cur().value === '/' && this.peek().value === '>') {
      this.advance(); // /
      this.advance(); // >
      isSelfClosing = true;
    }
    if (!isSelfClosing) {
      this.expect(TokenType.OPERATOR, '>');
      // Skip children until closing tag
      while (this.cur().type !== TokenType.EOF) {
        if (this.cur().value === '<' && this.peek().value === '/') {
          this.advance(); // <
          this.advance(); // /
          while (this.cur().type !== TokenType.EOF && this.cur().value !== '>') {
            this.advance();
          }
          this.match(TokenType.OPERATOR, '>');
          break;
        }
        this.advance();
      }
    }

    return {
      type: NodeTypes.JSX_ELEMENT,
      name: tagName,
      attributes,
      loc
    };
  }

  getOperatorPrecedence(op) {
    if (['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '??=', '||=', '&&='].includes(op)) return PRECEDENCE.ASSIGNMENT;
    if (['||', '??'].includes(op)) return PRECEDENCE.LOGICAL_OR;
    if (op === '&&') return PRECEDENCE.LOGICAL_AND;
    if (op === '|') return PRECEDENCE.BITWISE_OR;
    if (op === '^') return PRECEDENCE.BITWISE_XOR;
    if (op === '&') return PRECEDENCE.BITWISE_AND;
    if (['===', '!==', '==', '!='].includes(op)) return PRECEDENCE.EQUALITY;
    if (['<', '<=', '>', '>=', 'instanceof', 'in'].includes(op)) return PRECEDENCE.RELATIONAL;
    if (['<<', '>>', '>>>'].includes(op)) return PRECEDENCE.SHIFT;
    if (['+', '-'].includes(op)) return PRECEDENCE.ADDITIVE;
    if (['*', '/', '%'].includes(op)) return PRECEDENCE.MULTIPLICATIVE;
    if (op === '**') return PRECEDENCE.EXPONENTIATION;
    return 0;
  }

  isAssignmentOperator(op) {
    return ['=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '??=', '||=', '&&='].includes(op);
  }

  isIdentifierStart(ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$';
  }
}
