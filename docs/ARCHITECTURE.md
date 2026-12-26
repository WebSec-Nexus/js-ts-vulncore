# Architectural Specification: js-ts-vulncore

**Status**: Production Standard (v1.0.0)  
**Target Environment**: Node.js >= 18.0.0 (ECMAScript Modules)  
**Dependencies**: 0 External Runtime Dependencies

---

## 1. System Philosophy & First Principles

`js-ts-vulncore` provides a rigorous, deterministic SAST & SCA audit harness without relying on bulky external parsers (e.g. `@babel/parser`, `acorn`, `esprima`, or `typescript`).

The system is constructed around four zero-overhead invariants:
1. **Zero External Runtime Dependencies**: Entire parsing, AST construction, taint tracking, and SCA evaluation execute exclusively using standard Node.js primitives (`node:fs`, `node:path`, `node:crypto`).
2. **Deterministic Pratt Precedence Parsing**: A 14-level operator binding engine resolves nested arrow expressions, optional chaining (`?.`), nullish coalescing (`??`), and TypeScript annotations with linear token scanning efficiency.
3. **Property-Aware Taint Propagation**: Data taint flows not only through simple variables, but across object destructuring (`const { query } = req`), property accesses (`req.body.user`), template literal interpolations, and call return summaries.
4. **Offline Multi-Format Supply Chain Auditing**: Lockfiles across npm, pnpm, and yarn formats are resolved offline against a high-severity CVE knowledge catalog with precise SemVer 2.0.0 range validation.

---

## 2. Core Subsystems

```
┌─────────────────────────────────────────────────────────────┐
│                    js-ts-vulncore CLI & API                 │
└──────────────┬──────────────────────────────┬───────────────┘
               │                              │
    ┌──────────▼────────────┐      ┌──────────▼────────────┐
    │     SAST Subsystem    │      │     SCA Subsystem     │
    └──────────┬────────────┘      └──────────┬────────────┘
               │                              │
     ┌─────────┴─────────┐          ┌─────────┴─────────┐
     │ JsTsLexer         │          │ MultiLockfile     │
     │ JsTsAstParser     │          │ SemVer Evaluator  │
     │ JsTsTaintEngine   │          │ NpmAdvisoryKb     │
     │ RuleManager       │          │ ScaEngine         │
     └─────────┬─────────┘          └─────────┬─────────┘
               │                              │
               └──────────────┬───────────────┘
                              │
               ┌──────────────▼───────────────┐
               │    Reporting & Telemetry     │
               │   (Markdown, SARIF, JSON)    │
               └──────────────────────────────┘
```

### 2.1. Lexical Stream Analysis (`JsTsLexer`)
- **Location**: `src/core/js_ts_lexer.mjs`
- **Responsibilities**:
  - Scans JavaScript, TypeScript, JSX, and TSX raw source code.
  - Generates a linear token stream containing 11 token classifications (`KEYWORD`, `IDENTIFIER`, `OPERATOR`, `DELIMITER`, `LITERAL_STRING`, `LITERAL_NUMBER`, `LITERAL_BOOLEAN`, `LITERAL_NULL`, `LITERAL_REGEXP`, `TEMPLATE_*`, `COMMENT`).
  - Implements lexical lookahead to disambiguate regex literals (`/pattern/g`) from division operators (`a / b`) based on the preceding token context.
  - Recognizes multi-character operators (`===`, `!==`, `??=`, `?.`, `/>`, `</`, `=>`).

### 2.2. Pratt Precedence AST Parser (`JsTsAstParser`)
- **Location**: `src/core/js_ts_ast_parser.mjs`
- **Responsibilities**:
  - Implements Vaughn Pratt's top-down operator precedence algorithm.
  - Synthesizes 25 distinct AST node types (`Program`, `VariableDeclaration`, `FunctionDeclaration`, `ClassDeclaration`, `CallExpression`, `NewExpression`, `MemberExpression`, `BinaryExpression`, `UnaryExpression`, `JSXElement`, etc.).
  - Strips TypeScript type annotations (`: string`, `as any`, `<T>`, `satisfies Type`) dynamically during parsing without breaking runtime semantics.
  - Retains source code location mapping (`loc: { line, column }`) across all expressions for accurate reporting.

### 2.3. Data Flow & Taint Engine (`JsTsTaintEngine`)
- **Location**: `src/core/taint_engine.mjs`
- **Responsibilities**:
  - Maintains a stack of lexical scopes (`scopeStack`) to track variable lifecycles.
  - Catalogs input sources (`req.body`, `req.query`, `req.params`, `req.headers`, `location.search`, etc.) via `SourceSinkRegistry`.
  - Propagates taint across variable declarations, object destructuring patterns (`const { filename } = req.body`), assignment expressions, and template string concatenations.
  - Recognizes verified sanitizers (`DOMPurify.sanitize`, `validator.escape`, `path.basename`) and clears or neutralizes taint marks.
  - Caches inter-procedural function summaries (`functionSummaries`) to propagate taint through return expressions.

### 2.4. Core Rule Suite (`RuleManager` & `src/rules/`)
- **Location**: `src/rules/rule_manager.mjs`
- **Responsibilities**:
  - Dispatches AST and taint flow context to 12 specialized vulnerability detectors.
  - Ranks findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
  - Computes exact FIRST CVSS v3.1 mathematical vectors and scores for each detected issue.

### 2.5. Dependency Vulnerability Auditor (`ScaEngine` & `src/sca/`)
- **Location**: `src/sca/sca_engine.mjs`
- **Responsibilities**:
  - Automatically identifies and parses lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`).
  - Evaluates SemVer 2.0.0 range expressions (caret `^`, tilde `~`, comparison ranges `>=`, `<`, OR expressions `||`).
  - Matches installed dependency versions against known CVE advisories (e.g. `lodash`, `axios`, `minimist`, `jsonwebtoken`).

---

## 3. Performance & Memory Guarantees

1. **Memory Efficiency**:
   - Zero object cloning during tokenization. Tokens are lightweight structs referencing the original source slice.
   - AST nodes omit redundant prototype chains, minimizing garbage collector pressure.
2. **Scan Latency**:
   - AST parsing throughput averages > 10,000 lines of code per second on modern hardware.
   - Offline SCA evaluation executes in < 5ms for typical enterprise lockfiles.
3. **Execution Isolation**:
   - Designed to run safely in isolated CI/CD runners without network egress requirements.
