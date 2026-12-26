// Role: Unit and Integration Test Suite for Custom Rule DSL & Zero-Dependency Parser
import { describe, it } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DslRule } from '../src/rules/dsl_rule.mjs';
import { DslRuleLoader, parseYaml } from '../src/rules/dsl_loader.mjs';
import { RuleManager } from '../src/rules/rule_manager.mjs';
import { JsTsAstParser } from '../src/core/js_ts_ast_parser.mjs';
import { JsTsLexer } from '../src/core/js_ts_lexer.mjs';
import { JsTsTaintEngine } from '../src/core/taint_engine.mjs';
import { JsTsScanner } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DSL_FIXTURES_DIR = path.join(__dirname, 'fixtures', 'dsl');

describe('Custom Rule DSL - Zero-Dependency YAML Parser', () => {
  it('parses primitive scalars (strings, quoted strings, numbers, booleans, null)', () => {
    const yaml = `
stringVal: unquoted_value
doubleQuoted: "hello \\"world\\""
singleQuoted: 'single ''quoted'''
integerVal: 42
negativeInt: -100
floatVal: 9.8
boolTrue: true
boolFalse: false
nullVal: null
tildeVal: ~
`;
    const result = parseYaml(yaml);
    assert.strictEqual(result.stringVal, 'unquoted_value');
    assert.strictEqual(result.doubleQuoted, 'hello "world"');
    assert.strictEqual(result.singleQuoted, "single 'quoted'");
    assert.strictEqual(result.integerVal, 42);
    assert.strictEqual(result.negativeInt, -100);
    assert.strictEqual(result.floatVal, 9.8);
    assert.strictEqual(result.boolTrue, true);
    assert.strictEqual(result.boolFalse, false);
    assert.strictEqual(result.nullVal, null);
    assert.strictEqual(result.tildeVal, null);
  });

  it('strips full-line and inline comments accurately without breaking quoted strings', () => {
    const yaml = `
# Top-level comment
name: "Value # with hash" # trailing comment
description: 'Another # hash'
id: RULE-001 # inline comment
`;
    const result = parseYaml(yaml);
    assert.strictEqual(result.name, 'Value # with hash');
    assert.strictEqual(result.description, 'Another # hash');
    assert.strictEqual(result.id, 'RULE-001');
  });

  it('parses nested mappings and hierarchy with indentation', () => {
    const yaml = `
rule:
  meta:
    id: NESTED-01
    severity: CRITICAL
  match:
    nodeType: CallExpression
    callee: child_process.exec
`;
    const result = parseYaml(yaml);
    assert.strictEqual(result.rule.meta.id, 'NESTED-01');
    assert.strictEqual(result.rule.meta.severity, 'CRITICAL');
    assert.strictEqual(result.rule.match.nodeType, 'CallExpression');
    assert.strictEqual(result.rule.match.callee, 'child_process.exec');
  });

  it('parses sequence lists of scalars and inline arrays', () => {
    const yaml = `
items:
  - first
  - second
  - third
inlineList: [alpha, "beta", 123]
`;
    const result = parseYaml(yaml);
    assert.deepStrictEqual(result.items, ['first', 'second', 'third']);
    assert.strictEqual(result.inlineList[0], 'alpha');
    assert.strictEqual(result.inlineList[1], 'beta');
    assert.strictEqual(result.inlineList[2], 123);
  });

  it('parses sequence of mapping objects with multiple keys per item', () => {
    const yaml = `
arguments:
  - index: 0
    contains: "dangerous"
  - index: 2
    notContains: "secure: true"
    type: ObjectExpression
`;
    const result = parseYaml(yaml);
    assert.strictEqual(Array.isArray(result.arguments), true);
    assert.strictEqual(result.arguments.length, 2);
    assert.strictEqual(result.arguments[0].index, 0);
    assert.strictEqual(result.arguments[0].contains, 'dangerous');
    assert.strictEqual(result.arguments[1].index, 2);
    assert.strictEqual(result.arguments[1].notContains, 'secure: true');
    assert.strictEqual(result.arguments[1].type, 'ObjectExpression');
  });

  it('parses multiline literal (|) and folded (>) blocks', () => {
    const yaml = `
literalBlock: |
  line 1
  line 2
foldedBlock: >
  word 1
  word 2
`;
    const result = parseYaml(yaml);
    assert.strictEqual(result.literalBlock, 'line 1\nline 2');
    assert.strictEqual(result.foldedBlock, 'word 1 word 2');
  });
});

describe('Custom Rule DSL - JSON Rule Parser', () => {
  const loader = new DslRuleLoader();

  it('parses valid JSON rule string and instantiates DslRule', () => {
    const jsonStr = JSON.stringify({
      id: 'JSON-001',
      name: 'Dynamic Function Constructor',
      severity: 'HIGH',
      cvssScore: 8.5,
      cweId: 'CWE-94',
      match: {
        nodeType: 'NewExpression',
        callee: 'Function'
      }
    });

    const rules = loader.loadFromString(jsonStr, 'json');
    assert.strictEqual(rules.length, 1);
    assert.strictEqual(rules[0] instanceof DslRule, true);
    assert.strictEqual(rules[0].id, 'JSON-001');
    assert.strictEqual(rules[0].name, 'Dynamic Function Constructor');
    assert.strictEqual(rules[0].severity, 'HIGH');
    assert.strictEqual(rules[0].cvssScore, 8.5);
    assert.strictEqual(rules[0].cweId, 'CWE-94');
  });

  it('loads rule array from JSON', () => {
    const jsonArray = JSON.stringify([
      { id: 'JSON-002', name: 'Rule 2', severity: 'LOW' },
      { id: 'JSON-003', name: 'Rule 3', severity: 'MEDIUM' }
    ]);

    const rules = loader.loadFromString(jsonArray, 'json');
    assert.strictEqual(rules.length, 2);
    assert.strictEqual(rules[0].id, 'JSON-002');
    assert.strictEqual(rules[1].id, 'JSON-003');
  });
});

describe('Custom Rule DSL - AST Pattern Matching Engine', () => {
  function parseAndTaint(code) {
    const lexer = new JsTsLexer(code, 'test.js');
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens, 'test.js');
    const ast = parser.parse();
    const taintEngine = new JsTsTaintEngine(ast, 'test.js');
    taintEngine.run();
    return { ast, taintEngine, sourceCode: code };
  }

  it('matches CallExpression with exact callee string', () => {
    const rule = new DslRule({
      id: 'EVAL-TEST',
      match: {
        nodeType: 'CallExpression',
        callee: 'eval'
      }
    });

    const code = 'const result = eval("2 + 2");';
    const { ast, taintEngine, sourceCode } = parseAndTaint(code);
    const findings = rule.run({ ast, sourceCode, filename: 'test.js', taintEngine });

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'EVAL-TEST');
  });

  it('matches member expression callee chain (e.g. child_process.exec)', () => {
    const rule = new DslRule({
      id: 'EXEC-TEST',
      match: {
        nodeType: 'CallExpression',
        callee: 'child_process.exec'
      }
    });

    const code = 'child_process.exec("whoami", cb);';
    const { ast, taintEngine, sourceCode } = parseAndTaint(code);
    const findings = rule.run({ ast, sourceCode, filename: 'test.js', taintEngine });

    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].ruleId, 'EXEC-TEST');
  });

  it('evaluates argument constraints (contains, notContains, and index)', () => {
    const rule = new DslRule({
      id: 'COOKIE-SECURE-TEST',
      match: {
        nodeType: 'CallExpression',
        callee: 'res.cookie',
        arguments: [
          {
            index: 2,
            notContains: 'secure: true'
          }
        ]
      }
    });

    // Insecure call: index 2 lacks 'secure: true'
    const codeInsecure = 'res.cookie("token", "val", { httpOnly: true });';
    const resInsecure = parseAndTaint(codeInsecure);
    const findings1 = rule.run({
      ast: resInsecure.ast,
      sourceCode: codeInsecure,
      filename: 'insecure.js',
      taintEngine: resInsecure.taintEngine
    });
    assert.strictEqual(findings1.length, 1);

    // Safe call: index 2 contains 'secure: true'
    const codeSafe = 'res.cookie("token", "val", { httpOnly: true, secure: true });';
    const resSafe = parseAndTaint(codeSafe);
    const findings2 = rule.run({
      ast: resSafe.ast,
      sourceCode: codeSafe,
      filename: 'safe.js',
      taintEngine: resSafe.taintEngine
    });
    assert.strictEqual(findings2.length, 0);
  });

  it('evaluates argument regex matches constraint', () => {
    const rule = new DslRule({
      id: 'REGEX-ARG-TEST',
      match: {
        nodeType: 'CallExpression',
        callee: 'db.query',
        arguments: [
          {
            index: 0,
            matches: 'SELECT.*FROM'
          }
        ]
      }
    });

    const code = 'db.query("SELECT * FROM users WHERE id = 1");';
    const { ast, taintEngine, sourceCode } = parseAndTaint(code);
    const findings = rule.run({ ast, sourceCode, filename: 'test.js', taintEngine });

    assert.strictEqual(findings.length, 1);
  });

  it('matches line snippet regex constraints', () => {
    const rule = new DslRule({
      id: 'SNIPPET-TEST',
      match: {
        nodeType: 'CallExpression',
        snippetRegex: 'dangerouslySetInnerHTML'
      }
    });

    const code = 'el.dangerouslySetInnerHTML({ __html: markup });';
    const { ast, taintEngine, sourceCode } = parseAndTaint(code);
    const findings = rule.run({ ast, sourceCode, filename: 'test.js', taintEngine });

    assert.strictEqual(findings.length, 1);
  });
});

describe('Custom Rule DSL - Loader & RuleManager Integration Scan', () => {
  const loader = new DslRuleLoader();

  it('loads YAML fixture insecure_cookie.yaml from disk', () => {
    const filePath = path.join(DSL_FIXTURES_DIR, 'insecure_cookie.yaml');
    assert.strictEqual(fs.existsSync(filePath), true, 'Fixture file must exist');

    const rules = loader.loadFromFile(filePath);
    assert.strictEqual(rules.length, 1);
    const rule = rules[0];
    assert.strictEqual(rule.id, 'CUSTOM-001');
    assert.strictEqual(rule.name, 'Insecure Cookie Flag');
    assert.strictEqual(rule.severity, 'MEDIUM');
    assert.strictEqual(rule.cvssScore, 5.3);
    assert.strictEqual(rule.cweId, 'CWE-614');
  });

  it('loads JSON fixture eval_rule.json from disk', () => {
    const filePath = path.join(DSL_FIXTURES_DIR, 'eval_rule.json');
    assert.strictEqual(fs.existsSync(filePath), true, 'Fixture file must exist');

    const rules = loader.loadFromFile(filePath);
    assert.strictEqual(rules.length, 1);
    const rule = rules[0];
    assert.strictEqual(rule.id, 'CUSTOM-002');
    assert.strictEqual(rule.name, 'Disallow Dynamic Eval');
    assert.strictEqual(rule.severity, 'CRITICAL');
    assert.strictEqual(rule.cvssScore, 9.8);
    assert.strictEqual(rule.cweId, 'CWE-95');
  });

  it('recursively loads all rule files from fixture directory', () => {
    const rules = loader.loadFromDirectory(DSL_FIXTURES_DIR);
    assert.ok(rules.length >= 2, 'Should load at least insecure_cookie.yaml and eval_rule.json');
    const ids = rules.map((r) => r.id);
    assert.ok(ids.includes('CUSTOM-001'));
    assert.ok(ids.includes('CUSTOM-002'));
  });

  it('registers DSL rules into RuleManager and scans sample_code.js detecting only insecure call', () => {
    const ruleManager = new RuleManager();
    const dslRules = loader.loadFromDirectory(DSL_FIXTURES_DIR);
    loader.registerRules(ruleManager, dslRules);

    assert.ok(ruleManager.getRule('CUSTOM-001') !== null);
    assert.ok(ruleManager.getRule('CUSTOM-002') !== null);

    const sampleFile = path.join(DSL_FIXTURES_DIR, 'sample_code.js');
    const sampleCode = fs.readFileSync(sampleFile, 'utf8');

    const lexer = new JsTsLexer(sampleCode, sampleFile);
    const tokens = lexer.tokenize();
    const parser = new JsTsAstParser(tokens, sampleFile);
    const ast = parser.parse();
    const taintEngine = new JsTsTaintEngine(ast, sampleFile);
    taintEngine.run();

    const findings = ruleManager.runAll({
      ast,
      sourceCode: sampleCode,
      filename: sampleFile,
      taintEngine,
      minSeverity: 'LOW'
    });

    const cookieFindings = findings.filter((f) => f.ruleId === 'CUSTOM-001');
    assert.strictEqual(cookieFindings.length, 1, 'Should find exactly 1 insecure cookie call');
    assert.strictEqual(cookieFindings[0].ruleId, 'CUSTOM-001');
    assert.strictEqual(cookieFindings[0].severity, 'MEDIUM');
    assert.strictEqual(cookieFindings[0].cweId, 'CWE-614');

    // Verify finding points to line with { httpOnly: true }
    const lines = sampleCode.split(/\r?\n/);
    const targetLine = lines[cookieFindings[0].line - 1];
    assert.ok(targetLine.includes('res.cookie'), 'Finding line should be res.cookie call');
    assert.ok(!targetLine.includes('secure: true'), 'Finding line should not contain secure: true');
  });

  it('scans code calling eval() and flags CUSTOM-002 finding', () => {
    const scanner = new JsTsScanner();
    const evalRule = loader.loadFromFile(path.join(DSL_FIXTURES_DIR, 'eval_rule.json'))[0];
    scanner.ruleManager.register(evalRule);

    const evalCode = `
      function executeUserScript(userInput) {
        eval(userInput);
      }
    `;
    const findings = scanner.scanCode(evalCode, 'user_eval.js');
    const evalFindings = findings.filter((f) => f.ruleId === 'CUSTOM-002');
    assert.strictEqual(evalFindings.length, 1);
    assert.strictEqual(evalFindings[0].ruleId, 'CUSTOM-002');
    assert.strictEqual(evalFindings[0].severity, 'CRITICAL');
  });
});
