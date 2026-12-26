// Role: Test Suite for Custom Rule DSL & DslRuleLoader
import { describe, it } from 'node:test';
import assert from 'node:assert';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DslRule, DslRuleLoader, JsTsScanner, RuleManager, parseYaml } from '../src/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe('Custom Rule DSL - Zero-Dependency YAML Parser', () => {
  it('parses primitive scalars (strings, quoted strings, numbers, booleans, null)', () => {
    const yaml = `
stringVal: hello
quotedSingle: 'single quoted'
quotedDouble: "double quoted"
intVal: 42
floatVal: 9.8
boolTrue: true
boolFalse: false
nullVal: null
`;
    const res = parseYaml(yaml);
    assert.strictEqual(res.stringVal, 'hello');
    assert.strictEqual(res.quotedSingle, 'single quoted');
    assert.strictEqual(res.quotedDouble, 'double quoted');
    assert.strictEqual(res.intVal, 42);
    assert.strictEqual(res.floatVal, 9.8);
    assert.strictEqual(res.boolTrue, true);
    assert.strictEqual(res.boolFalse, false);
    assert.strictEqual(res.nullVal, null);
  });

  it('strips full-line and inline comments accurately without breaking quoted strings', () => {
    const yaml = `
# Full line comment
ruleId: SEC-01 # inline comment
patternStr: "contains # not a comment"
`;
    const res = parseYaml(yaml);
    assert.strictEqual(res.ruleId, 'SEC-01');
    assert.strictEqual(res.patternStr, 'contains # not a comment');
  });

  it('parses nested mappings and hierarchy with indentation', () => {
    const yaml = `
rule:
  id: CUSTOM-001
  metadata:
    severity: CRITICAL
    score: 9.8
`;
    const res = parseYaml(yaml);
    assert.strictEqual(res.rule.id, 'CUSTOM-001');
    assert.strictEqual(res.rule.metadata.severity, 'CRITICAL');
    assert.strictEqual(res.rule.metadata.score, 9.8);
  });

  it('parses sequence lists of scalars and inline arrays', () => {
    const yaml = `
list:
  - CallExpression
  - NewExpression
inlineList: [foo, bar, "baz"]
`;
    const res = parseYaml(yaml);
    assert.deepStrictEqual(res.list, ['CallExpression', 'NewExpression']);
    assert.deepStrictEqual(res.inlineList, ['foo', 'bar', 'baz']);
  });

  it('parses sequence of mapping objects (typical rule list structure)', () => {
    const yaml = `
rules:
  - id: RULE-1
    name: First Rule
  - id: RULE-2
    name: Second Rule
`;
    const res = parseYaml(yaml);
    assert.strictEqual(res.rules.length, 2);
    assert.strictEqual(res.rules[0].id, 'RULE-1');
    assert.strictEqual(res.rules[0].name, 'First Rule');
    assert.strictEqual(res.rules[1].id, 'RULE-2');
  });

  it('parses multiline literal blocks (|)', () => {
    const yaml = `
description: |
  Line 1 of description
  Line 2 of description
`;
    const res = parseYaml(yaml);
    assert.strictEqual(res.description, 'Line 1 of description\nLine 2 of description');
  });

  it('parses multiple documents separated by ---', () => {
    const yaml = `
---
id: DOC-1
name: Doc One
---
id: DOC-2
name: Doc Two
`;
    const res = parseYaml(yaml);
    assert.ok(Array.isArray(res));
    assert.strictEqual(res.length, 2);
    assert.strictEqual(res[0].id, 'DOC-1');
    assert.strictEqual(res[1].id, 'DOC-2');
  });
});

describe('DslRule & DslRuleLoader Functional Integration', () => {
  const loader = new DslRuleLoader();

  it('loads rule from YAML string and detects CallExpression callee match', () => {
    const yaml = `
id: DSL-EVAL-01
name: Disallow eval
severity: HIGH
cvssScore: 8.5
cweId: CWE-95
message: "Eval is strictly prohibited in security critical code"
pattern:
  nodeType: CallExpression
  callee: eval
remediation:
  type: replace
  template: "JSON.parse($line)"
`;
    const rules = loader.loadFromString(yaml, 'yaml');
    assert.strictEqual(rules.length, 1);
    const rule = rules[0];
    assert.strictEqual(rule.id, 'DSL-EVAL-01');
    assert.strictEqual(rule.cvssScore, 8.5);

    const scanner = new JsTsScanner();
    scanner.ruleManager.register(rule);

    const code = `
      function runUser(str) {
        return eval(str);
      }
    `;
    const findings = scanner.scanCode(code, 'test.js');
    assert.ok(findings.some((f) => f.ruleId === 'DSL-EVAL-01'));
  });

  it('matches argument constraints by index: contains, notContains, and type', () => {
    const ruleSpec = {
      id: 'DSL-EXEC-ARG',
      name: 'Exec with dangerous args',
      severity: 'CRITICAL',
      pattern: {
        nodeType: 'CallExpression',
        callee: 'child_process.exec',
        arguments: [
          {
            index: 0,
            contains: 'sh',
            notContains: 'safe',
            type: 'Literal'
          }
        ]
      }
    };
    const rule = new DslRule(ruleSpec);
    const scanner = new JsTsScanner();
    scanner.ruleManager.register(rule);

    const vulnCode = `child_process.exec('sh -c dangerous');`;
    const safeCode1 = `child_process.exec('sh -c safe_command');`; // contains safe -> not matched
    const safeCode2 = `child_process.exec('python script.py');`; // does not contain sh

    assert.ok(scanner.scanCode(vulnCode, 'v.js').some((f) => f.ruleId === 'DSL-EXEC-ARG'));
    assert.strictEqual(scanner.scanCode(safeCode1, 's1.js').filter((f) => f.ruleId === 'DSL-EXEC-ARG').length, 0);
    assert.strictEqual(scanner.scanCode(safeCode2, 's2.js').filter((f) => f.ruleId === 'DSL-EXEC-ARG').length, 0);
  });

  it('matches tainted arguments via taintEngine', () => {
    const ruleSpec = {
      id: 'DSL-TAINT-TEST',
      name: 'Tainted sink test',
      severity: 'HIGH',
      pattern: {
        nodeType: 'CallExpression',
        callee: 'customSink',
        arguments: [
          {
            index: 0,
            isTainted: true
          }
        ]
      }
    };
    const rule = new DslRule(ruleSpec);
    const scanner = new JsTsScanner();
    scanner.ruleManager.register(rule);

    const vulnCode = `
      function handle(req) {
        const x = req.query.input;
        customSink(x);
      }
    `;
    const safeCode = `
      function handle(req) {
        const x = "constant literal";
        customSink(x);
      }
    `;

    const vFindings = scanner.scanCode(vulnCode, 'v.js').filter((f) => f.ruleId === 'DSL-TAINT-TEST');
    const sFindings = scanner.scanCode(safeCode, 's.js').filter((f) => f.ruleId === 'DSL-TAINT-TEST');

    assert.ok(vFindings.length > 0, 'Expected tainted sink match');
    assert.strictEqual(sFindings.length, 0, 'Expected zero false positives for safe constant');
  });

  it('matches MemberExpression property access', () => {
    const ruleSpec = {
      id: 'DSL-PROP-ACCESS',
      name: 'Detect unsafe cookie setting',
      severity: 'MEDIUM',
      pattern: {
        nodeType: 'MemberExpression',
        property: 'cookie'
      }
    };
    const rule = new DslRule(ruleSpec);
    const scanner = new JsTsScanner();
    scanner.ruleManager.register(rule);

    const code = `document.cookie = "sessionId=xyz";`;
    const findings = scanner.scanCode(code, 'doc.js').filter((f) => f.ruleId === 'DSL-PROP-ACCESS');
    assert.ok(findings.length > 0);
  });

  it('matches snippet regex patterns on source line', () => {
    const ruleSpec = {
      id: 'DSL-REGEX-SNIPPET',
      name: 'Detect debug logger pattern',
      severity: 'LOW',
      pattern: {
        nodeType: 'CallExpression',
        callee: 'console.log',
        snippetRegex: 'DEBUG_PASSWORD'
      }
    };
    const rule = new DslRule(ruleSpec);
    const scanner = new JsTsScanner();
    scanner.ruleManager.register(rule);

    const matchCode = `console.log("DEBUG_PASSWORD: " + pwd);`;
    const nonMatchCode = `console.log("Server listening on 3000");`;

    assert.strictEqual(scanner.scanCode(matchCode, 'm.js').filter((f) => f.ruleId === 'DSL-REGEX-SNIPPET').length, 1);
    assert.strictEqual(scanner.scanCode(nonMatchCode, 'nm.js').filter((f) => f.ruleId === 'DSL-REGEX-SNIPPET').length, 0);
  });

  it('loads rules from directory and registers into RuleManager via Scanner options.rulesDsl', () => {
    const tempDir = path.join(__dirname, 'fixtures', 'temp_dsl_rules');
    if (!fs.existsSync(tempDir)) fs.mkdirSync(tempDir, { recursive: true });

    const ruleFile = path.join(tempDir, 'custom_rule.yaml');
    fs.writeFileSync(
      ruleFile,
      `
id: DIR-RULE-01
name: Directory Loaded Rule
severity: MEDIUM
pattern:
  nodeType: CallExpression
  callee: forbiddenMethod
`
    );

    try {
      const scanner = new JsTsScanner({ rulesDsl: tempDir });
      const rule = scanner.ruleManager.getRule('DIR-RULE-01');
      assert.ok(rule, 'Rule loaded from directory should be registered');
      assert.strictEqual(rule.name, 'Directory Loaded Rule');

      const code = `forbiddenMethod();`;
      const findings = scanner.scanCode(code, 'test.js');
      assert.ok(findings.some((f) => f.ruleId === 'DIR-RULE-01'));
    } finally {
      if (fs.existsSync(ruleFile)) fs.unlinkSync(ruleFile);
      if (fs.existsSync(tempDir)) fs.rmdirSync(tempDir);
    }
  });
});
