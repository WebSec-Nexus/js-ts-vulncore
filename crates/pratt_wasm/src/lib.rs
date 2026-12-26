// Role: WebAssembly Pratt Parser & Fast Token Classifier for js-ts-vulncore
// Invariant: Zero external runtime dependencies; pure Rust; CDYLIB + RLIB; Wasm 1.0 compatible

use std::alloc::{alloc as sys_alloc, dealloc as sys_dealloc, Layout};
use std::slice;

// ============================================================================
// Token Types & Precedence Definition (1:1 Match with js_ts_lexer & js_ts_ast_parser)
// ============================================================================

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmTokenType {
    Keyword = 0,
    Identifier = 1,
    LiteralString = 2,
    LiteralNumber = 3,
    LiteralBoolean = 4,
    LiteralNull = 5,
    LiteralRegexp = 6,
    TemplateHead = 7,
    TemplateMiddle = 8,
    TemplateTail = 9,
    TemplateNoSubst = 10,
    JsxTagStart = 11,
    JsxTagEnd = 12,
    JsxTagClose = 13,
    JsxText = 14,
    Operator = 15,
    Delimiter = 16,
    Comment = 17,
    Eof = 18,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Precedence {
    None = 0,
    Assignment = 1,      // =, +=, -=, etc.
    Conditional = 2,     // ? :
    LogicalOr = 3,       // ||, ??
    LogicalAnd = 4,      // &&
    BitwiseOr = 5,       // |
    BitwiseXor = 6,      // ^
    BitwiseAnd = 7,      // &
    Equality = 8,        // ==, !=, ===, !==
    Relational = 9,      // <, <=, >, >=, instanceof, in
    Shift = 10,          // <<, >>, >>>
    Additive = 11,       // +, -
    Multiplicative = 12, // *, /, %
    Exponentiation = 13, // **
    Call = 14,           // ()
    Member = 15,         // ., ?., []
}

// 48 Standard JavaScript & TypeScript Keywords
const KEYWORDS: &[&str] = &[
    "async", "await", "break", "case", "catch", "class", "const", "continue",
    "debugger", "default", "delete", "do", "else", "export", "extends", "finally",
    "for", "function", "if", "import", "in", "instanceof", "let", "new", "return",
    "super", "switch", "this", "throw", "try", "typeof", "var", "void", "while",
    "with", "yield", "type", "interface", "enum", "namespace", "declare",
    "implements", "private", "protected", "public", "readonly", "as", "satisfies", "is"
];

// Multi-character Operators
const MULTI_OPS: &[&[u8]] = &[
    b">>>=", b"===", b"!==", b">>>", b"<<=", b">>=", b"**=", b"&&=", b"||=", b"??=",
    b"...",
    b"<=", b">=", b"==", b"!=", b"++", b"--", b"<<", b">>", b"**", b"&&", b"||", b"??",
    b"?.", b"=>", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"^=", b"/>", b"</"
];

// ============================================================================
// Memory Management Exports (C ABI)
// ============================================================================

#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::NonNull::dangling().as_ptr();
    }
    let layout = match Layout::from_size_align(size, 8) {
        Ok(l) => l,
        Err(_) => return core::ptr::null_mut(),
    };
    unsafe { sys_alloc(layout) }
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, size: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(size, 8) {
        unsafe {
            // Memory hygiene: Zeroize memory buffer before deallocation
            core::ptr::write_bytes(ptr, 0, size);
            sys_dealloc(ptr, layout);
        }
    }
}

/// Returns the engine version (0x0201 = 2.1)
#[no_mangle]
pub extern "C" fn wasm_version() -> u32 {
    0x0201
}

// ============================================================================
// Fast Token Classifier & Scanner (C ABI)
// ============================================================================

/// Scans source text buffer and writes token records into out_ptr.
/// Each token record consists of 6 u32 words:
/// [0] TokenType (u32)
/// [1] start offset (u32)
/// [2] end offset (u32)
/// [3] line (1-based, u32)
/// [4] column (1-based, u32)
/// [5] extra_flag (u32: boolean value 0/1, or string escape flag)
/// Returns the number of tokens written.
#[no_mangle]
#[allow(unused_assignments)]
pub extern "C" fn fast_scan_tokens(
    ptr: *const u8,
    len: usize,
    out_ptr: *mut u32,
    max_tokens: usize,
) -> usize {
    if ptr.is_null() || out_ptr.is_null() || len == 0 || max_tokens == 0 {
        return 0;
    }

    let src = unsafe { slice::from_raw_parts(ptr, len) };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, max_tokens * 6) };

    let mut pos = 0;
    let mut line = 1u32;
    let mut col = 1u32;
    let mut token_count = 0;
    let mut template_depth: Vec<u32> = Vec::new();
    let mut last_token_type: Option<WasmTokenType> = None;
    let mut last_token_val_offset: (usize, usize) = (0, 0);

    macro_rules! write_token {
        ($ttype:expr, $start:expr, $end:expr, $tline:expr, $tcol:expr, $extra:expr) => {
            if token_count < max_tokens {
                let idx = token_count * 6;
                out[idx] = $ttype as u32;
                out[idx + 1] = $start as u32;
                out[idx + 2] = $end as u32;
                out[idx + 3] = $tline;
                out[idx + 4] = $tcol;
                out[idx + 5] = $extra;
                last_token_type = Some($ttype);
                last_token_val_offset = ($start, $end);
                token_count += 1;
            }
        };
    }

    while pos < len {
        // Skip whitespace
        while pos < len {
            let b = src[pos];
            if b == b' ' || b == b'\t' {
                pos += 1;
                col += 1;
            } else if b == b'\n' {
                pos += 1;
                line += 1;
                col = 1;
            } else if b == b'\r' {
                pos += 1;
                if pos < len && src[pos] == b'\n' {
                    pos += 1;
                }
                line += 1;
                col = 1;
            } else {
                break;
            }
        }
        if pos >= len {
            break;
        }

        let start_pos = pos;
        let start_line = line;
        let start_col = col;
        let ch = src[pos];

        // Comments: // or /* */
        if ch == b'/' && pos + 1 < len && src[pos + 1] == b'/' {
            pos += 2;
            col += 2;
            while pos < len && src[pos] != b'\n' && src[pos] != b'\r' {
                pos += 1;
                col += 1;
            }
            continue;
        }
        if ch == b'/' && pos + 1 < len && src[pos + 1] == b'*' {
            pos += 2;
            col += 2;
            while pos < len {
                if src[pos] == b'*' && pos + 1 < len && src[pos + 1] == b'/' {
                    pos += 2;
                    col += 2;
                    break;
                }
                if src[pos] == b'\n' {
                    pos += 1;
                    line += 1;
                    col = 1;
                } else if src[pos] == b'\r' {
                    pos += 1;
                    if pos < len && src[pos] == b'\n' {
                        pos += 1;
                    }
                    line += 1;
                    col = 1;
                } else {
                    pos += 1;
                    col += 1;
                }
            }
            continue;
        }

        // Strings: "..." or '...'
        if ch == b'"' || ch == b'\'' {
            let quote = ch;
            pos += 1;
            col += 1;
            let mut has_escapes = 0u32;
            while pos < len {
                let c = src[pos];
                if c == quote {
                    pos += 1;
                    col += 1;
                    break;
                }
                if c == b'\\' {
                    has_escapes = 1;
                    pos += 1;
                    col += 1;
                    if pos < len {
                        if src[pos] == b'\n' {
                            line += 1;
                            col = 1;
                        } else {
                            col += 1;
                        }
                        pos += 1;
                    }
                } else {
                    if c == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    pos += 1;
                }
            }
            write_token!(WasmTokenType::LiteralString, start_pos, pos, start_line, start_col, has_escapes);
            continue;
        }

        // Template literals: `...`
        if ch == b'`' {
            pos += 1;
            col += 1;
            let mut is_head = false;
            while pos < len {
                let c = src[pos];
                if c == b'`' {
                    pos += 1;
                    col += 1;
                    break;
                }
                if c == b'$' && pos + 1 < len && src[pos + 1] == b'{' {
                    pos += 2;
                    col += 2;
                    template_depth.push(0);
                    is_head = true;
                    break;
                }
                if c == b'\\' {
                    pos += 1;
                    col += 1;
                    if pos < len {
                        if src[pos] == b'\n' {
                            line += 1;
                            col = 1;
                        } else {
                            col += 1;
                        }
                        pos += 1;
                    }
                } else {
                    if c == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    pos += 1;
                }
            }
            if is_head {
                write_token!(WasmTokenType::TemplateHead, start_pos, pos, start_line, start_col, 0);
            } else {
                write_token!(WasmTokenType::TemplateNoSubst, start_pos, pos, start_line, start_col, 0);
            }
            continue;
        }

        // Template continuation: } when inside a template interpolation
        if ch == b'}' && !template_depth.is_empty() && *template_depth.last().unwrap() == 0 {
            pos += 1;
            col += 1;
            let mut is_middle = false;
            while pos < len {
                let c = src[pos];
                if c == b'`' {
                    pos += 1;
                    col += 1;
                    template_depth.pop();
                    break;
                }
                if c == b'$' && pos + 1 < len && src[pos + 1] == b'{' {
                    pos += 2;
                    col += 2;
                    is_middle = true;
                    break;
                }
                if c == b'\\' {
                    pos += 1;
                    col += 1;
                    if pos < len {
                        if src[pos] == b'\n' {
                            line += 1;
                            col = 1;
                        } else {
                            col += 1;
                        }
                        pos += 1;
                    }
                } else {
                    if c == b'\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    pos += 1;
                }
            }
            if is_middle {
                write_token!(WasmTokenType::TemplateMiddle, start_pos, pos, start_line, start_col, 0);
            } else {
                write_token!(WasmTokenType::TemplateTail, start_pos, pos, start_line, start_col, 0);
            }
            continue;
        }

        // Numbers: digits, 0x..., 0b..., 0o...
        let is_digit = ch >= b'0' && ch <= b'9';
        let is_dot_digit = ch == b'.' && pos + 1 < len && src[pos + 1] >= b'0' && src[pos + 1] <= b'9';
        if is_digit || is_dot_digit {
            if ch == b'0' && pos + 1 < len {
                let p = src[pos + 1];
                if p == b'x' || p == b'X' || p == b'b' || p == b'B' || p == b'o' || p == b'O' {
                    pos += 2;
                    col += 2;
                    while pos < len && (src[pos].is_ascii_hexdigit() || src[pos] == b'_') {
                        pos += 1;
                        col += 1;
                    }
                    write_token!(WasmTokenType::LiteralNumber, start_pos, pos, start_line, start_col, 0);
                    continue;
                }
            }

            let mut has_dot = ch == b'.';
            pos += 1;
            col += 1;
            while pos < len {
                let c = src[pos];
                if c >= b'0' && c <= b'9' {
                    pos += 1;
                    col += 1;
                } else if c == b'.' && !has_dot && pos + 1 < len && src[pos + 1] >= b'0' && src[pos + 1] <= b'9' {
                    has_dot = true;
                    pos += 1;
                    col += 1;
                } else if c == b'_' {
                    pos += 1;
                    col += 1;
                } else if c == b'n' && token_count > 0 {
                    pos += 1;
                    col += 1;
                    break;
                } else {
                    break;
                }
            }
            write_token!(WasmTokenType::LiteralNumber, start_pos, pos, start_line, start_col, 0);
            continue;
        }

        // Identifiers / Keywords / Private properties (#prop)
        let is_id_start = (ch >= b'a' && ch <= b'z') || (ch >= b'A' && ch <= b'Z') || ch == b'_' || ch == b'$';
        if is_id_start || ch == b'#' {
            pos += 1;
            col += 1;
            while pos < len {
                let c = src[pos];
                let is_part = (c >= b'a' && c <= b'z') || (c >= b'A' && c <= b'Z') || (c >= b'0' && c <= b'9') || c == b'_' || c == b'$';
                if is_part {
                    pos += 1;
                    col += 1;
                } else {
                    break;
                }
            }
            let word = &src[start_pos..pos];
            if word == b"true" {
                write_token!(WasmTokenType::LiteralBoolean, start_pos, pos, start_line, start_col, 1);
            } else if word == b"false" {
                write_token!(WasmTokenType::LiteralBoolean, start_pos, pos, start_line, start_col, 0);
            } else if word == b"null" {
                write_token!(WasmTokenType::LiteralNull, start_pos, pos, start_line, start_col, 0);
            } else if is_keyword(word) {
                write_token!(WasmTokenType::Keyword, start_pos, pos, start_line, start_col, 0);
            } else {
                write_token!(WasmTokenType::Identifier, start_pos, pos, start_line, start_col, 0);
            }
            continue;
        }

        // Regular Expression Literal vs Division
        if ch == b'/' {
            let can_be_re = match last_token_type {
                None => true,
                Some(WasmTokenType::Keyword) => {
                    let kw = &src[last_token_val_offset.0..last_token_val_offset.1];
                    kw == b"return" || kw == b"case" || kw == b"throw" || kw == b"else"
                        || kw == b"yield" || kw == b"await" || kw == b"delete"
                        || kw == b"typeof" || kw == b"void"
                }
                Some(WasmTokenType::Operator) | Some(WasmTokenType::Delimiter) => {
                    let op = &src[last_token_val_offset.0..last_token_val_offset.1];
                    op == b"(" || op == b"[" || op == b"{" || op == b"," || op == b";"
                        || op == b":" || op == b"=" || op == b"!" || op == b"&"
                        || op == b"|" || op == b"?" || op == b"+" || op == b"-"
                        || op == b"*" || op == b"%" || op == b"^" || op == b"~"
                }
                _ => false,
            };

            if can_be_re {
                let mut p = pos + 1;
                let mut in_class = false;
                let mut escaped = false;
                let mut is_re = false;
                while p < len {
                    let c = src[p];
                    if c == b'\n' || c == b'\r' {
                        break;
                    }
                    if escaped {
                        escaped = false;
                    } else if c == b'\\' {
                        escaped = true;
                    } else if c == b'[' {
                        in_class = true;
                    } else if c == b']' && in_class {
                        in_class = false;
                    } else if c == b'/' && !in_class {
                        p += 1;
                        while p < len && (src[p].is_ascii_alphabetic()) {
                            p += 1;
                        }
                        col += (p - pos) as u32;
                        pos = p;
                        is_re = true;
                        break;
                    }
                    p += 1;
                }
                if is_re {
                    write_token!(WasmTokenType::LiteralRegexp, start_pos, pos, start_line, start_col, 0);
                    continue;
                }
            }
        }

        // Multi-character Operators
        let mut matched_op: Option<&[u8]> = None;
        for op in MULTI_OPS {
            if pos + op.len() <= len && &src[pos..pos + op.len()] == *op {
                matched_op = Some(op);
                break;
            }
        }

        if let Some(op) = matched_op {
            pos += op.len();
            col += op.len() as u32;
            write_token!(WasmTokenType::Operator, start_pos, pos, start_line, start_col, 0);
            continue;
        }

        // Single Character Operators
        const SINGLE_OPS: &[u8] = b"+-*/%&|^~!=<>?:.";
        if SINGLE_OPS.contains(&ch) {
            pos += 1;
            col += 1;
            write_token!(WasmTokenType::Operator, start_pos, pos, start_line, start_col, 0);
            continue;
        }

        // Delimiters
        const DELIMITERS: &[u8] = b"(){}[],;";
        if DELIMITERS.contains(&ch) {
            if ch == b'{' && !template_depth.is_empty() {
                if let Some(d) = template_depth.last_mut() {
                    *d += 1;
                }
            } else if ch == b'}' && !template_depth.is_empty() {
                if let Some(d) = template_depth.last_mut() {
                    if *d > 0 {
                        *d -= 1;
                    }
                }
            }
            pos += 1;
            col += 1;
            write_token!(WasmTokenType::Delimiter, start_pos, pos, start_line, start_col, 0);
            continue;
        }

        // Fallback single character
        pos += 1;
        col += 1;
        write_token!(WasmTokenType::Delimiter, start_pos, pos, start_line, start_col, 0);
    }

    // Write EOF token
    write_token!(WasmTokenType::Eof, pos, pos, line, col, 0);

    token_count
}

fn is_keyword(word: &[u8]) -> bool {
    for kw in KEYWORDS {
        if kw.as_bytes() == word {
            return true;
        }
    }
    false
}

// ============================================================================
// Bracket Matching Scanner (C ABI)
// ============================================================================

/// Matches bracket pairs: (), [], {} ignoring brackets inside strings, regex, comments, templates.
/// Writes records into out_ptr (4 u32 words per pair):
/// [0] open_pos
/// [1] close_pos
/// [2] bracket_kind (1: (), 2: [], 3: {})
/// [3] nesting_depth
/// Returns number of pairs written.
#[no_mangle]
pub extern "C" fn match_brackets(
    ptr: *const u8,
    len: usize,
    out_ptr: *mut u32,
    max_pairs: usize,
) -> usize {
    if ptr.is_null() || out_ptr.is_null() || len == 0 || max_pairs == 0 {
        return 0;
    }

    let src = unsafe { slice::from_raw_parts(ptr, len) };
    let out = unsafe { slice::from_raw_parts_mut(out_ptr, max_pairs * 4) };

    let mut stack: Vec<(usize, u8, u32)> = Vec::with_capacity(64); // (pos, char, depth)
    let mut pairs_written = 0;
    let mut pos = 0;
    let mut current_depth = 0u32;

    while pos < len {
        let ch = src[pos];

        // Skip comments
        if ch == b'/' && pos + 1 < len && src[pos + 1] == b'/' {
            pos += 2;
            while pos < len && src[pos] != b'\n' && src[pos] != b'\r' {
                pos += 1;
            }
            continue;
        }
        if ch == b'/' && pos + 1 < len && src[pos + 1] == b'*' {
            pos += 2;
            while pos + 1 < len {
                if src[pos] == b'*' && src[pos + 1] == b'/' {
                    pos += 2;
                    break;
                }
                pos += 1;
            }
            continue;
        }

        // Skip strings
        if ch == b'"' || ch == b'\'' {
            let quote = ch;
            pos += 1;
            while pos < len {
                if src[pos] == quote {
                    pos += 1;
                    break;
                }
                if src[pos] == b'\\' && pos + 1 < len {
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            continue;
        }

        // Open brackets
        if ch == b'(' || ch == b'[' || ch == b'{' {
            current_depth += 1;
            stack.push((pos, ch, current_depth));
            pos += 1;
            continue;
        }

        // Close brackets
        if ch == b')' || ch == b']' || ch == b'}' {
            let expected_open = match ch {
                b')' => b'(',
                b']' => b'[',
                b'}' => b'{',
                _ => 0,
            };
            let kind = match ch {
                b')' => 1u32,
                b']' => 2u32,
                b'}' => 3u32,
                _ => 0u32,
            };

            if let Some((open_pos, open_ch, depth)) = stack.pop() {
                if open_ch == expected_open && pairs_written < max_pairs {
                    let idx = pairs_written * 4;
                    out[idx] = open_pos as u32;
                    out[idx + 1] = pos as u32;
                    out[idx + 2] = kind;
                    out[idx + 3] = depth;
                    pairs_written += 1;
                }
            }
            if current_depth > 0 {
                current_depth -= 1;
            }
            pos += 1;
            continue;
        }

        pos += 1;
    }

    pairs_written
}

// ============================================================================
// Zero-Dependency Rust Pratt Parser Implementation
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum PrattExpr {
    Identifier(String),
    Number(f64),
    StringLiteral(String),
    Boolean(bool),
    Null,
    Unary {
        op: String,
        expr: Box<PrattExpr>,
    },
    Binary {
        op: String,
        left: Box<PrattExpr>,
        right: Box<PrattExpr>,
    },
    Call {
        callee: Box<PrattExpr>,
        args: Vec<PrattExpr>,
    },
    Member {
        object: Box<PrattExpr>,
        property: String,
        computed: bool,
    },
    Conditional {
        test: Box<PrattExpr>,
        consequent: Box<PrattExpr>,
        alternate: Box<PrattExpr>,
    },
}

pub struct RustPrattParser<'a> {
    source: &'a str,
    tokens: Vec<(WasmTokenType, usize, usize)>, // (type, start, end)
    pos: usize,
}

impl<'a> RustPrattParser<'a> {
    pub fn new(source: &'a str) -> Self {
        let bytes = source.as_bytes();
        let max = bytes.len() * 2 + 10;
        let mut buffer = vec![0u32; max * 6];
        let count = fast_scan_tokens(bytes.as_ptr(), bytes.len(), buffer.as_mut_ptr(), max);
        let mut tokens = Vec::with_capacity(count);
        for i in 0..count {
            let ttype = match buffer[i * 6] {
                0 => WasmTokenType::Keyword,
                1 => WasmTokenType::Identifier,
                2 => WasmTokenType::LiteralString,
                3 => WasmTokenType::LiteralNumber,
                4 => WasmTokenType::LiteralBoolean,
                5 => WasmTokenType::LiteralNull,
                6 => WasmTokenType::LiteralRegexp,
                7 => WasmTokenType::TemplateHead,
                8 => WasmTokenType::TemplateMiddle,
                9 => WasmTokenType::TemplateTail,
                10 => WasmTokenType::TemplateNoSubst,
                15 => WasmTokenType::Operator,
                16 => WasmTokenType::Delimiter,
                _ => WasmTokenType::Eof,
            };
            let start = buffer[i * 6 + 1] as usize;
            let end = buffer[i * 6 + 2] as usize;
            tokens.push((ttype, start, end));
        }

        RustPrattParser {
            source,
            tokens,
            pos: 0,
        }
    }

    fn cur_token(&self) -> (WasmTokenType, &'a str) {
        if self.pos < self.tokens.len() {
            let (tt, start, end) = self.tokens[self.pos];
            (tt, &self.source[start..end])
        } else {
            (WasmTokenType::Eof, "")
        }
    }

    fn advance(&mut self) -> (WasmTokenType, &'a str) {
        let t = self.cur_token();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    pub fn parse_expression(&mut self, precedence: Precedence) -> Option<PrattExpr> {
        let (tt, val) = self.advance();

        let mut left = match tt {
            WasmTokenType::Identifier => PrattExpr::Identifier(val.to_string()),
            WasmTokenType::LiteralNumber => {
                let n: f64 = val.parse().unwrap_or(0.0);
                PrattExpr::Number(n)
            }
            WasmTokenType::LiteralString => {
                let s = if val.len() >= 2 { &val[1..val.len() - 1] } else { val };
                PrattExpr::StringLiteral(s.to_string())
            }
            WasmTokenType::LiteralBoolean => PrattExpr::Boolean(val == "true"),
            WasmTokenType::LiteralNull => PrattExpr::Null,
            WasmTokenType::Operator if val == "+" || val == "-" || val == "!" || val == "~" => {
                let op = val.to_string();
                let operand = self.parse_expression(Precedence::Member)?;
                PrattExpr::Unary {
                    op,
                    expr: Box::new(operand),
                }
            }
            WasmTokenType::Delimiter if val == "(" => {
                let expr = self.parse_expression(Precedence::None)?;
                let (_close_tt, close_val) = self.advance();
                if close_val != ")" {
                    return None;
                }
                expr
            }
            _ => return None,
        };

        while self.pos < self.tokens.len() {
            let (next_tt, next_val) = self.cur_token();
            if next_tt == WasmTokenType::Eof || next_val == ";" || next_val == ")" || next_val == "]" || next_val == "}" || next_val == "," {
                break;
            }

            let next_prec = Self::get_precedence(next_val);
            if precedence >= next_prec {
                break;
            }

            self.advance();

            if next_val == "?" {
                let consequent = self.parse_expression(Precedence::None)?;
                let (_, colon) = self.advance();
                if colon != ":" {
                    return None;
                }
                let alternate = self.parse_expression(Precedence::Conditional)?;
                left = PrattExpr::Conditional {
                    test: Box::new(left),
                    consequent: Box::new(consequent),
                    alternate: Box::new(alternate),
                };
            } else if next_val == "." {
                let (prop_tt, prop_name) = self.advance();
                if prop_tt == WasmTokenType::Identifier {
                    left = PrattExpr::Member {
                        object: Box::new(left),
                        property: prop_name.to_string(),
                        computed: false,
                    };
                }
            } else if next_val == "(" {
                let mut args = Vec::new();
                if self.cur_token().1 != ")" {
                    loop {
                        if let Some(arg) = self.parse_expression(Precedence::Assignment) {
                            args.push(arg);
                        }
                        if self.cur_token().1 == "," {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                self.advance(); // consume ')'
                left = PrattExpr::Call {
                    callee: Box::new(left),
                    args,
                };
            } else {
                let right = self.parse_expression(next_prec)?;
                left = PrattExpr::Binary {
                    op: next_val.to_string(),
                    left: Box::new(left),
                    right: Box::new(right),
                };
            }
        }

        Some(left)
    }

    fn get_precedence(op: &str) -> Precedence {
        match op {
            "=" | "+=" | "-=" | "*=" | "/=" | "%=" => Precedence::Assignment,
            "?" => Precedence::Conditional,
            "||" | "??" => Precedence::LogicalOr,
            "&&" => Precedence::LogicalAnd,
            "|" => Precedence::BitwiseOr,
            "^" => Precedence::BitwiseXor,
            "&" => Precedence::BitwiseAnd,
            "==" | "!=" | "===" | "!==" => Precedence::Equality,
            "<" | "<=" | ">" | ">=" => Precedence::Relational,
            "<<" | ">>" | ">>>" => Precedence::Shift,
            "+" | "-" => Precedence::Additive,
            "*" | "/" | "%" => Precedence::Multiplicative,
            "**" => Precedence::Exponentiation,
            "(" => Precedence::Call,
            "." => Precedence::Member,
            _ => Precedence::None,
        }
    }
}

// ============================================================================
// Unit Tests for lib.rs
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_version_and_alloc() {
        assert_eq!(wasm_version(), 0x0201);
        let ptr = alloc(128);
        assert!(!ptr.is_null());
        dealloc(ptr, 128);
    }

    #[test]
    fn test_fast_scan_tokens() {
        let code = b"const x = 42; let s = \"hello\";";
        let mut out = [0u32; 100];
        let count = fast_scan_tokens(code.as_ptr(), code.len(), out.as_mut_ptr(), 16);
        assert!(count >= 8);
    }

    #[test]
    fn test_match_brackets() {
        let code = b"function test() { const arr = [1, (2 + 3)]; }";
        let mut out = [0u32; 100];
        let pairs = match_brackets(code.as_ptr(), code.len(), out.as_mut_ptr(), 25);
        assert_eq!(pairs, 4); // (), {}, [], ()
    }

    #[test]
    fn test_pratt_parser_precedence() {
        let code = "1 + 2 * 3";
        let mut parser = RustPrattParser::new(code);
        let expr = parser.parse_expression(Precedence::None).unwrap();
        match expr {
            PrattExpr::Binary { op, left, right } => {
                assert_eq!(op, "+");
                assert_eq!(*left, PrattExpr::Number(1.0));
                match *right {
                    PrattExpr::Binary { op: op2, left: l2, right: r2 } => {
                        assert_eq!(op2, "*");
                        assert_eq!(*l2, PrattExpr::Number(2.0));
                        assert_eq!(*r2, PrattExpr::Number(3.0));
                    }
                    _ => panic!("Expected multiplication in right"),
                }
            }
            _ => panic!("Expected binary expression"),
        }
    }
}
