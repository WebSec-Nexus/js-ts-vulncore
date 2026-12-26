// Role: Pure ESM High-Performance JavaScript & TypeScript Lexer/Tokenizer
// Flow: Source Code String -> Token Stream with Source Positions & Types -> AST Parser
// Invariant: Zero external runtime dependencies; supports JS, JSX, TS, TSX, modern ECMAScript idioms

export const TokenType = {
  KEYWORD: 'KEYWORD',
  IDENTIFIER: 'IDENTIFIER',
  LITERAL_STRING: 'LITERAL_STRING',
  LITERAL_NUMBER: 'LITERAL_NUMBER',
  LITERAL_BOOLEAN: 'LITERAL_BOOLEAN',
  LITERAL_NULL: 'LITERAL_NULL',
  LITERAL_REGEXP: 'LITERAL_REGEXP',
  TEMPLATE_HEAD: 'TEMPLATE_HEAD',
  TEMPLATE_MIDDLE: 'TEMPLATE_MIDDLE',
  TEMPLATE_TAIL: 'TEMPLATE_TAIL',
  TEMPLATE_NO_SUBST: 'TEMPLATE_NO_SUBST',
  JSX_TAG_START: 'JSX_TAG_START',
  JSX_TAG_END: 'JSX_TAG_END',
  JSX_TAG_CLOSE: 'JSX_TAG_CLOSE',
  JSX_TEXT: 'JSX_TEXT',
  OPERATOR: 'OPERATOR',
  DELIMITER: 'DELIMITER',
  COMMENT: 'COMMENT',
  EOF: 'EOF'
};

const KEYWORDS = new Set([
  'async', 'await', 'break', 'case', 'catch', 'class', 'const', 'continue',
  'debugger', 'default', 'delete', 'do', 'else', 'export', 'extends', 'finally',
  'for', 'function', 'if', 'import', 'in', 'instanceof', 'let', 'new', 'return',
  'super', 'switch', 'this', 'throw', 'try', 'typeof', 'var', 'void', 'while',
  'with', 'yield', 'type', 'interface', 'enum', 'namespace', 'declare',
  'implements', 'private', 'protected', 'public', 'readonly', 'as', 'satisfies', 'is'
]);

export class Token {
  constructor(type, value, line, column, start, end) {
    this.type = type;
    this.value = value;
    this.line = line;
    this.column = column;
    this.start = start;
    this.end = end;
  }
}

export class JsTsLexer {
  constructor(source, filename = '<anonymous>') {
    this.source = source;
    this.filename = filename;
    this.pos = 0;
    this.line = 1;
    this.column = 1;
    this.len = source.length;
    this.templateDepth = [];
    this.tokens = [];
  }

  tokenize() {
    this.tokens = [];
    while (this.pos < this.len) {
      this.skipWhitespace();
      if (this.pos >= this.len) break;

      const ch = this.source[this.pos];
      const startLine = this.line;
      const startCol = this.column;
      const startPos = this.pos;

      // Comments: // or /* */
      if (ch === '/' && this.peek() === '/') {
        this.skipLineComment();
        continue;
      }
      if (ch === '/' && this.peek() === '*') {
        this.skipBlockComment();
        continue;
      }

      // Strings: '...' or "..."
      if (ch === '"' || ch === "'") {
        this.tokens.push(this.readString(ch, startLine, startCol, startPos));
        continue;
      }

      // Template literals: `...`
      if (ch === '`') {
        this.readTemplateLiteral(startLine, startCol, startPos);
        continue;
      }

      // Template expression closing: } when inside a template interpolation
      if (ch === '}' && this.templateDepth.length > 0 && this.templateDepth[this.templateDepth.length - 1] === 0) {
        this.advance();
        this.readTemplateContinuation(startLine, startCol, startPos);
        continue;
      }

      // Numbers: digits, 0x..., 0b..., 0o...
      if (this.isDigit(ch) || (ch === '.' && this.isDigit(this.peek()))) {
        this.tokens.push(this.readNumber(startLine, startCol, startPos));
        continue;
      }

      // Identifiers / Keywords / Private properties (#prop)
      if (this.isIdentifierStart(ch) || ch === '#') {
        this.tokens.push(this.readIdentifierOrKeyword(startLine, startCol, startPos));
        continue;
      }

      // Regular Expression Literal vs Division Operator
      if (ch === '/' && this.canBeRegExp()) {
        const regToken = this.readRegExp(startLine, startCol, startPos);
        if (regToken) {
          this.tokens.push(regToken);
          continue;
        }
      }

      // Multi-character Operators & Delimiters
      const opToken = this.readOperatorOrDelimiter(startLine, startCol, startPos);
      if (opToken) {
        this.tokens.push(opToken);
        continue;
      }

      // Unhandled single character fallback
      this.advance();
      this.tokens.push(new Token(TokenType.DELIMITER, ch, startLine, startCol, startPos, this.pos));
    }

    this.tokens.push(new Token(TokenType.EOF, '', this.line, this.column, this.pos, this.pos));
    return this.tokens;
  }

  canBeRegExp() {
    if (this.tokens.length === 0) return true;
    const prev = this.tokens[this.tokens.length - 1];
    if (prev.type === TokenType.KEYWORD) {
      return ['return', 'case', 'throw', 'else', 'yield', 'await', 'delete', 'typeof', 'void'].includes(prev.value);
    }
    if (prev.type === TokenType.OPERATOR || prev.type === TokenType.DELIMITER) {
      return ['(', '[', '{', ',', ';', ':', '=', '!', '&', '|', '?', '+', '-', '*', '%', '^', '~'].includes(prev.value);
    }
    return false;
  }

  readRegExp(startLine, startCol, startPos) {
    let p = this.pos + 1;
    let inClass = false;
    let escaped = false;
    while (p < this.len) {
      const c = this.source[p];
      if (c === '\n' || c === '\r') return null; // Newline cannot be in regex literal
      if (escaped) {
        escaped = false;
      } else if (c === '\\') {
        escaped = true;
      } else if (c === '[') {
        inClass = true;
      } else if (c === ']' && inClass) {
        inClass = false;
      } else if (c === '/' && !inClass) {
        p++; // consume closing /
        while (p < this.len && /[a-z]/i.test(this.source[p])) {
          p++;
        }
        const val = this.source.slice(startPos, p);
        this.pos = p;
        this.column += (p - startPos);
        return new Token(TokenType.LITERAL_REGEXP, val, startLine, startCol, startPos, this.pos);
      }
      p++;
    }
    return null;
  }

  readString(quote, startLine, startCol, startPos) {
    this.advance(); // consume opening quote
    let str = '';
    while (this.pos < this.len) {
      const ch = this.source[this.pos];
      if (ch === quote) {
        this.advance();
        break;
      }
      if (ch === '\\') {
        this.advance();
        if (this.pos < this.len) {
          const esc = this.source[this.pos];
          if (esc === 'n') str += '\n';
          else if (esc === 'r') str += '\r';
          else if (esc === 't') str += '\t';
          else if (esc === '\\') str += '\\';
          else if (esc === quote) str += quote;
          else if (esc === 'u') {
            // Unicode escape \u0041 or \u{1F600}
            const u = this.readUnicodeEscape();
            str += u;
            continue;
          } else {
            str += esc;
          }
          this.advance();
        }
      } else {
        str += ch;
        this.advance();
      }
    }
    return new Token(TokenType.LITERAL_STRING, str, startLine, startCol, startPos, this.pos);
  }

  readUnicodeEscape() {
    this.advance(); // consume 'u'
    if (this.source[this.pos] === '{') {
      this.advance();
      let hex = '';
      while (this.pos < this.len && this.source[this.pos] !== '}') {
        hex += this.source[this.pos];
        this.advance();
      }
      if (this.source[this.pos] === '}') this.advance();
      const code = parseInt(hex, 16);
      return Number.isNaN(code) ? '' : String.fromCodePoint(code);
    } else {
      const hex = this.source.slice(this.pos, this.pos + 4);
      this.pos += Math.min(4, this.len - this.pos);
      this.column += 4;
      const code = parseInt(hex, 16);
      return Number.isNaN(code) ? '' : String.fromCharCode(code);
    }
  }

  readTemplateLiteral(startLine, startCol, startPos) {
    this.advance(); // consume `
    let text = '';
    while (this.pos < this.len) {
      const ch = this.source[this.pos];
      if (ch === '`') {
        this.advance();
        this.tokens.push(new Token(TokenType.TEMPLATE_NO_SUBST, text, startLine, startCol, startPos, this.pos));
        return;
      }
      if (ch === '$' && this.peek() === '{') {
        this.advance(); // consume $
        this.advance(); // consume {
        this.templateDepth.push(0);
        this.tokens.push(new Token(TokenType.TEMPLATE_HEAD, text, startLine, startCol, startPos, this.pos));
        return;
      }
      if (ch === '\\') {
        this.advance();
        if (this.pos < this.len) {
          text += this.source[this.pos];
          this.advance();
        }
      } else {
        text += ch;
        this.advance();
      }
    }
    this.tokens.push(new Token(TokenType.TEMPLATE_NO_SUBST, text, startLine, startCol, startPos, this.pos));
  }

  readTemplateContinuation(startLine, startCol, startPos) {
    let text = '';
    while (this.pos < this.len) {
      const ch = this.source[this.pos];
      if (ch === '`') {
        this.advance();
        this.templateDepth.pop();
        this.tokens.push(new Token(TokenType.TEMPLATE_TAIL, text, startLine, startCol, startPos, this.pos));
        return;
      }
      if (ch === '$' && this.peek() === '{') {
        this.advance();
        this.advance();
        this.tokens.push(new Token(TokenType.TEMPLATE_MIDDLE, text, startLine, startCol, startPos, this.pos));
        return;
      }
      if (ch === '\\') {
        this.advance();
        if (this.pos < this.len) {
          text += this.source[this.pos];
          this.advance();
        }
      } else {
        text += ch;
        this.advance();
      }
    }
    this.templateDepth.pop();
    this.tokens.push(new Token(TokenType.TEMPLATE_TAIL, text, startLine, startCol, startPos, this.pos));
  }

  readNumber(startLine, startCol, startPos) {
    let numStr = '';
    if (this.source[this.pos] === '0' && ['x', 'X', 'b', 'B', 'o', 'O'].includes(this.peek())) {
      numStr += this.source[this.pos] + this.peek();
      this.advance();
      this.advance();
      while (this.pos < this.len && /[0-9a-fA-F_]/.test(this.source[this.pos])) {
        if (this.source[this.pos] !== '_') numStr += this.source[this.pos];
        this.advance();
      }
      return new Token(TokenType.LITERAL_NUMBER, numStr, startLine, startCol, startPos, this.pos);
    }

    let hasDot = false;
    while (this.pos < this.len) {
      const ch = this.source[this.pos];
      if (this.isDigit(ch)) {
        numStr += ch;
        this.advance();
      } else if (ch === '.' && !hasDot && this.isDigit(this.peek())) {
        hasDot = true;
        numStr += ch;
        this.advance();
      } else if (ch === '_') {
        this.advance();
      } else if (ch === 'n' && this.tokens.length > 0) {
        // BigInt literal
        numStr += 'n';
        this.advance();
        break;
      } else {
        break;
      }
    }
    return new Token(TokenType.LITERAL_NUMBER, numStr, startLine, startCol, startPos, this.pos);
  }

  readIdentifierOrKeyword(startLine, startCol, startPos) {
    let name = '';
    if (this.source[this.pos] === '#') {
      name += '#';
      this.advance();
    }
    while (this.pos < this.len && this.isIdentifierPart(this.source[this.pos])) {
      name += this.source[this.pos];
      this.advance();
    }

    if (name === 'true' || name === 'false') {
      return new Token(TokenType.LITERAL_BOOLEAN, name === 'true', startLine, startCol, startPos, this.pos);
    }
    if (name === 'null') {
      return new Token(TokenType.LITERAL_NULL, null, startLine, startCol, startPos, this.pos);
    }
    if (KEYWORDS.has(name)) {
      return new Token(TokenType.KEYWORD, name, startLine, startCol, startPos, this.pos);
    }
    return new Token(TokenType.IDENTIFIER, name, startLine, startCol, startPos, this.pos);
  }

  readOperatorOrDelimiter(startLine, startCol, startPos) {
    const multiOps = [
      '>>>=' , '===', '!==', '>>>', '<<=', '>>=', '**=', '&&=', '||=', '??=',
      '...',
      '<=', '>=', '==', '!=', '++', '--', '<<', '>>', '**', '&&', '||', '??',
      '?.', '=>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '/>', '</'
    ];

    for (const op of multiOps) {
      if (this.source.startsWith(op, this.pos)) {
        this.pos += op.length;
        this.column += op.length;
        return new Token(TokenType.OPERATOR, op, startLine, startCol, startPos, this.pos);
      }
    }

    const singleOps = '+-*/%&|^~!=<>?:.';
    const ch = this.source[this.pos];
    if (singleOps.includes(ch)) {
      this.advance();
      return new Token(TokenType.OPERATOR, ch, startLine, startCol, startPos, this.pos);
    }

    const delimiters = '(){}[],;';
    if (delimiters.includes(ch)) {
      if (ch === '{' && this.templateDepth.length > 0) {
        this.templateDepth[this.templateDepth.length - 1]++;
      } else if (ch === '}' && this.templateDepth.length > 0 && this.templateDepth[this.templateDepth.length - 1] > 0) {
        this.templateDepth[this.templateDepth.length - 1]--;
      }
      this.advance();
      return new Token(TokenType.DELIMITER, ch, startLine, startCol, startPos, this.pos);
    }

    return null;
  }

  skipWhitespace() {
    while (this.pos < this.len) {
      const ch = this.source[this.pos];
      if (ch === ' ' || ch === '\t') {
        this.pos++;
        this.column++;
      } else if (ch === '\n') {
        this.pos++;
        this.line++;
        this.column = 1;
      } else if (ch === '\r') {
        this.pos++;
        if (this.pos < this.len && this.source[this.pos] === '\n') {
          this.pos++;
        }
        this.line++;
        this.column = 1;
      } else {
        break;
      }
    }
  }

  skipLineComment() {
    while (this.pos < this.len && this.source[this.pos] !== '\n' && this.source[this.pos] !== '\r') {
      this.advance();
    }
  }

  skipBlockComment() {
    this.advance(); // consume /
    this.advance(); // consume *
    while (this.pos < this.len) {
      if (this.source[this.pos] === '*' && this.peek() === '/') {
        this.advance();
        this.advance();
        break;
      }
      this.advance();
    }
  }

  advance() {
    const ch = this.source[this.pos];
    this.pos++;
    if (ch === '\n') {
      this.line++;
      this.column = 1;
    } else {
      this.column++;
    }
  }

  peek(offset = 1) {
    const target = this.pos + offset;
    return target < this.len ? this.source[target] : '';
  }

  isDigit(ch) {
    return ch >= '0' && ch <= '9';
  }

  isIdentifierStart(ch) {
    return (
      (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      ch === '_' ||
      ch === '$'
    );
  }

  isIdentifierPart(ch) {
    return (
      this.isIdentifierStart(ch) ||
      this.isDigit(ch)
    );
  }
}
