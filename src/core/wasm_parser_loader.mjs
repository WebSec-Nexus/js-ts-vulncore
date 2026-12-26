// Role: WebAssembly / Rust Pratt Parser Hybrid Loader & Runtime Engine
// Flow: Source Text -> Wasm Accelerated Tokenization/Parsing -> Fallback Native AST -> Taint Engine
// Invariant: Zero external runtime dependencies; pure ESM; Node.js >= 18.0.0; 100% exact parity with JsTsLexer & JsTsAstParser

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JsTsLexer, TokenType, Token } from './js_ts_lexer.mjs';
import { JsTsAstParser, NodeTypes } from './js_ts_ast_parser.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_WASM_PATH = path.resolve(__dirname, '../wasm/pratt_parser.wasm');

const WASM_TOKEN_TYPES = [
  TokenType.KEYWORD,          // 0
  TokenType.IDENTIFIER,       // 1
  TokenType.LITERAL_STRING,   // 2
  TokenType.LITERAL_NUMBER,   // 3
  TokenType.LITERAL_BOOLEAN,  // 4
  TokenType.LITERAL_NULL,     // 5
  TokenType.LITERAL_REGEXP,   // 6
  TokenType.TEMPLATE_HEAD,    // 7
  TokenType.TEMPLATE_MIDDLE,  // 8
  TokenType.TEMPLATE_TAIL,    // 9
  TokenType.TEMPLATE_NO_SUBST,// 10
  TokenType.JSX_TAG_START,    // 11
  TokenType.JSX_TAG_END,      // 12
  TokenType.JSX_TAG_CLOSE,    // 13
  TokenType.JSX_TEXT,         // 14
  TokenType.OPERATOR,         // 15
  TokenType.DELIMITER,        // 16
  TokenType.COMMENT,          // 17
  TokenType.EOF               // 18
];

/**
 * Checks if the WebAssembly environment is supported and the binary is available.
 * @param {string} [customPath]
 * @returns {boolean}
 */
export function isWasmSupported(customPath) {
  if (
    typeof WebAssembly === 'undefined' ||
    typeof WebAssembly.Instance !== 'function' ||
    typeof WebAssembly.Module !== 'function'
  ) {
    return false;
  }
  const wasmPath = customPath ? path.resolve(customPath) : DEFAULT_WASM_PATH;
  try {
    return fs.existsSync(wasmPath);
  } catch {
    return false;
  }
}

/**
 * Compiles and instantiates the Pratt Parser WebAssembly module.
 * @param {string|Buffer|Uint8Array} [wasmPathOrBuffer]
 * @param {WebAssembly.Imports} [importObject={}]
 * @returns {WebAssembly.Instance}
 */
export function loadWasmModule(wasmPathOrBuffer, importObject = {}) {
  let bytes;
  if (!wasmPathOrBuffer) {
    if (!fs.existsSync(DEFAULT_WASM_PATH)) {
      throw new Error(`WebAssembly binary not found at default location: ${DEFAULT_WASM_PATH}`);
    }
    bytes = fs.readFileSync(DEFAULT_WASM_PATH);
  } else if (typeof wasmPathOrBuffer === 'string') {
    const resolved = path.resolve(wasmPathOrBuffer);
    if (!fs.existsSync(resolved)) {
      throw new Error(`WebAssembly binary not found at: ${resolved}`);
    }
    bytes = fs.readFileSync(resolved);
  } else if (Buffer.isBuffer(wasmPathOrBuffer) || wasmPathOrBuffer instanceof Uint8Array) {
    bytes = wasmPathOrBuffer;
  } else if (wasmPathOrBuffer instanceof WebAssembly.Instance) {
    return wasmPathOrBuffer;
  } else {
    throw new TypeError('Invalid wasmPathOrBuffer argument. Expected file path string, Buffer, or Uint8Array.');
  }

  const module = new WebAssembly.Module(bytes);
  return new WebAssembly.Instance(module, importObject);
}

/**
 * Fast string unescaper matching native JsTsLexer escape rules.
 * @param {string} raw
 * @param {string} quote
 * @returns {string}
 */
function unescapeJsString(raw, quote) {
  let str = '';
  let i = 1;
  const len = raw.length - 1;
  while (i < len) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < len) {
      i++;
      const esc = raw[i];
      if (esc === 'n') str += '\n';
      else if (esc === 'r') str += '\r';
      else if (esc === 't') str += '\t';
      else if (esc === '\\') str += '\\';
      else if (esc === quote) str += quote;
      else if (esc === 'u') {
        i++;
        if (raw[i] === '{') {
          i++;
          let hex = '';
          while (i < len && raw[i] !== '}') {
            hex += raw[i];
            i++;
          }
          const code = parseInt(hex, 16);
          str += Number.isNaN(code) ? '' : String.fromCodePoint(code);
        } else {
          const hex = raw.slice(i, i + 4);
          i += 3;
          const code = parseInt(hex, 16);
          str += Number.isNaN(code) ? '' : String.fromCharCode(code);
        }
      } else {
        str += esc;
      }
    } else {
      str += ch;
    }
    i++;
  }
  return str;
}

/**
 * Fast template literal unescaper matching native JsTsLexer template rules.
 * @param {string} raw
 * @param {boolean} isHeadOrMiddle
 * @returns {string}
 */
function unescapeTemplateText(raw, isHeadOrMiddle) {
  const startOffset = 1; // skip leading ` or }
  const endOffset = isHeadOrMiddle
    ? (raw.endsWith('${') ? raw.length - 2 : raw.length)
    : (raw.endsWith('`') ? raw.length - 1 : raw.length);
  const slice = raw.slice(startOffset, endOffset);

  let text = '';
  for (let i = 0; i < slice.length; i++) {
    if (slice[i] === '\\' && i + 1 < slice.length) {
      i++;
      text += slice[i];
    } else {
      text += slice[i];
    }
  }
  return text;
}

/**
 * WasmPrattParser: High-throughput tokenization & parsing with memory management.
 */
export class WasmPrattParser {
  /**
   * @param {WebAssembly.Instance|string|Buffer|Uint8Array|object} [target]
   */
  constructor(target) {
    if (target && typeof target === 'object' && target.exports) {
      this.instance = target;
    } else if (typeof target === 'string' || Buffer.isBuffer(target) || target instanceof Uint8Array) {
      this.instance = loadWasmModule(target);
    } else if (target && typeof target === 'object' && (target.wasmPath || target.wasmBuffer)) {
      this.instance = loadWasmModule(target.wasmBuffer || target.wasmPath);
    } else {
      this.instance = loadWasmModule();
    }

    this.exports = this.instance.exports;
    this.memory = this.exports.memory;

    if (!this.exports.alloc || !this.exports.dealloc || !this.exports.wasm_version) {
      throw new Error('WebAssembly module missing required exports: alloc, dealloc, wasm_version');
    }
  }

  /**
   * Allocates buffer in Wasm memory.
   * @param {number} size
   * @returns {number} pointer
   */
  alloc(size) {
    return this.exports.alloc(size);
  }

  /**
   * Deallocates buffer in Wasm memory.
   * @param {number} ptr
   * @param {number} size
   */
  dealloc(ptr, size) {
    this.exports.dealloc(ptr, size);
  }

  /**
   * Returns Wasm version (e.g. 0x0201 for M2.1).
   * @returns {number}
   */
  wasmVersion() {
    return this.exports.wasm_version();
  }

  /**
   * High-speed bracket balance and match scanner.
   * @param {string} source
   * @returns {Array<{ open: number, close: number, kind: string, depth: number }>}
   */
  matchBrackets(source) {
    const srcBuf = Buffer.from(source, 'utf8');
    const srcLen = srcBuf.length;
    if (srcLen === 0) return [];

    const srcPtr = this.alloc(srcLen);
    new Uint8Array(this.memory.buffer, srcPtr, srcLen).set(srcBuf);

    const maxPairs = Math.max(64, srcLen);
    const outBytes = maxPairs * 4 * 4;
    const outPtr = this.alloc(outBytes);

    try {
      const pairCount = this.exports.match_brackets(srcPtr, srcLen, outPtr, maxPairs);
      const out32 = new Uint32Array(this.memory.buffer, outPtr, pairCount * 4);
      const pairs = [];
      const kindMap = { 1: '()', 2: '[]', 3: '{}' };

      for (let i = 0; i < pairCount; i++) {
        const open = out32[i * 4];
        const close = out32[i * 4 + 1];
        const kindId = out32[i * 4 + 2];
        const depth = out32[i * 4 + 3];
        pairs.push({
          open,
          close,
          kind: kindMap[kindId] || '()',
          depth
        });
      }
      return pairs;
    } finally {
      // Memory hygiene & zeroize wiping: wipe memory buffers before deallocation
      if (srcLen > 0) {
        new Uint8Array(this.memory.buffer, srcPtr, srcLen).fill(0);
      }
      this.dealloc(srcPtr, srcLen);
      new Uint8Array(this.memory.buffer, outPtr, outBytes).fill(0);
      this.dealloc(outPtr, outBytes);
    }
  }

  /**
   * High-throughput fast token scanning via WebAssembly.
   * Produces tokens with 100% exact parity with JsTsLexer.
   * @param {string} source
   * @returns {Token[]}
   */
  fastScanTokens(source) {
    const srcBuf = Buffer.from(source, 'utf8');
    const srcLen = srcBuf.length;

    const srcPtr = this.alloc(Math.max(1, srcLen));
    if (srcLen > 0) {
      new Uint8Array(this.memory.buffer, srcPtr, srcLen).set(srcBuf);
    }

    const maxTokens = Math.max(128, srcLen * 2 + 10);
    const outBytes = maxTokens * 6 * 4;
    const outPtr = this.alloc(outBytes);

    try {
      const count = this.exports.fast_scan_tokens(srcPtr, srcLen, outPtr, maxTokens);
      const out32 = new Uint32Array(this.memory.buffer, outPtr, count * 6);
      const tokens = [];

      for (let i = 0; i < count; i++) {
        const typeCode = out32[i * 6];
        const start = out32[i * 6 + 1];
        const end = out32[i * 6 + 2];
        const line = out32[i * 6 + 3];
        const column = out32[i * 6 + 4];
        const extra = out32[i * 6 + 5];

        const type = WASM_TOKEN_TYPES[typeCode] || TokenType.EOF;
        let value;

        if (type === TokenType.LITERAL_BOOLEAN) {
          value = extra === 1;
        } else if (type === TokenType.LITERAL_NULL) {
          value = null;
        } else if (type === TokenType.EOF) {
          value = '';
        } else if (type === TokenType.LITERAL_STRING) {
          const raw = source.slice(start, end);
          value = extra === 1 ? unescapeJsString(raw, raw[0]) : raw.slice(1, -1);
        } else if (type === TokenType.TEMPLATE_HEAD || type === TokenType.TEMPLATE_MIDDLE) {
          const raw = source.slice(start, end);
          value = unescapeTemplateText(raw, true);
        } else if (type === TokenType.TEMPLATE_TAIL || type === TokenType.TEMPLATE_NO_SUBST) {
          const raw = source.slice(start, end);
          value = unescapeTemplateText(raw, false);
        } else {
          value = source.slice(start, end);
        }

        tokens.push(new Token(type, value, line, column, start, end));
      }

      return tokens;
    } finally {
      // Memory hygiene & zeroize wiping: wipe memory buffers before deallocation
      if (srcLen > 0) {
        new Uint8Array(this.memory.buffer, srcPtr, srcLen).fill(0);
      }
      this.dealloc(srcPtr, Math.max(1, srcLen));
      new Uint8Array(this.memory.buffer, outPtr, outBytes).fill(0);
      this.dealloc(outPtr, outBytes);
    }
  }

  /**
   * Tokenizes source code using Wasm acceleration.
   * @param {string} source
   * @param {string} [filename='<anonymous>']
   * @returns {Token[]}
   */
  tokenize(source, filename = '<anonymous>') {
    return this.fastScanTokens(source);
  }

  /**
   * Parses source code into AST with 100% exact parity with JsTsAstParser.
   * @param {string} source
   * @param {string} [filename='<anonymous>']
   * @returns {object} AST Program
   */
  parse(source, filename = '<anonymous>') {
    const tokens = this.tokenize(source, filename);
    const parser = new JsTsAstParser(tokens, filename);
    return parser.parse();
  }
}

/**
 * HybridAstParser: Feature-flagged parser loader with graceful fallback.
 * When useWasm is true (or auto when Wasm is available), attempts Wasm acceleration;
 * if Wasm is unavailable or fails, gracefully falls back to native ESM JsTsAstParser & JsTsLexer.
 */
export class HybridAstParser {
  /**
   * @param {object} [options={}]
   * @param {boolean} [options.useWasm]
   * @param {string} [options.wasmPath]
   * @param {Buffer|Uint8Array} [options.wasmBuffer]
   */
  constructor(options = {}) {
    this.options = { ...options };
    this.wasmPath = options.wasmPath || DEFAULT_WASM_PATH;
    this.wasmParser = null;
    this.mode = 'native';

    const requestedWasm = options.useWasm;
    const isExplicitlyDisabled = requestedWasm === false;

    if (!isExplicitlyDisabled) {
      try {
        if (options.wasmBuffer) {
          this.wasmParser = new WasmPrattParser(options.wasmBuffer);
          this.mode = 'wasm';
        } else if (isWasmSupported(this.wasmPath)) {
          this.wasmParser = new WasmPrattParser(this.wasmPath);
          this.mode = 'wasm';
        } else if (requestedWasm === true) {
          // Explicitly requested but not supported on disk, fallback to native
          this.mode = 'native';
        }
      } catch (err) {
        // Graceful fallback: do not crash on invalid wasm binary or init failure
        this.wasmParser = null;
        this.mode = 'native';
      }
    }
  }

  /**
   * Current execution mode ('wasm' | 'native')
   * @returns {string}
   */
  get activeMode() {
    return this.wasmParser ? 'wasm' : 'native';
  }

  /**
   * Tokenizes source code with hybrid acceleration and graceful fallback.
   * @param {string} source
   * @param {string} [filename='<anonymous>']
   * @returns {Token[]}
   */
  tokenize(source, filename = '<anonymous>') {
    if (this.wasmParser) {
      try {
        return this.wasmParser.tokenize(source, filename);
      } catch (err) {
        // Fallback to native lexer
        const lexer = new JsTsLexer(source, filename);
        return lexer.tokenize();
      }
    }
    const lexer = new JsTsLexer(source, filename);
    return lexer.tokenize();
  }

  /**
   * Parses source code into AST with hybrid acceleration and graceful fallback.
   * @param {string} source
   * @param {string} [filename='<anonymous>']
   * @returns {object} AST Program
   */
  parse(source, filename = '<anonymous>') {
    if (this.wasmParser) {
      try {
        return this.wasmParser.parse(source, filename);
      } catch (err) {
        // Fallback to native parser
        const lexer = new JsTsLexer(source, filename);
        const tokens = lexer.tokenize();
        const parser = new JsTsAstParser(tokens, filename);
        return parser.parse();
      }
    }
    const lexer = new JsTsLexer(source, filename);
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens, filename);
    return parser.parse();
  }
}
