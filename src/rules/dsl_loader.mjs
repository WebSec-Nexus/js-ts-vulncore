// Role: Zero-Dependency YAML & JSON Parser and Loader for Custom Rule DSL
// Flow: Rule Spec File/Dir/String -> YAML/JSON Parsing -> DslRule Instantiation -> RuleManager Registration
// Invariant: Zero external runtime dependencies; pure ESM; robust against YAML formatting quirks

import fs from 'node:fs';
import path from 'node:path';
import { DslRule } from './dsl_rule.mjs';

/**
 * Zero-dependency parser for YAML documents used by security rule specifications.
 */
export function parseYaml(yamlStr) {
  if (typeof yamlStr !== 'string') return null;

  // Split multiple documents if '---' is used
  const rawDocs = yamlStr.split(/^---\s*$/m).filter((d) => d.trim().length > 0);
  if (rawDocs.length === 0) return null;

  const parsedDocs = rawDocs.map((doc) => parseSingleYamlDoc(doc));
  return parsedDocs.length === 1 ? parsedDocs[0] : parsedDocs;
}

function parseSingleYamlDoc(content) {
  const rawLines = content.replace(/\r\n/g, '\n').split('\n');
  const tokenLines = [];

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    // Strip comments not inside quotes
    const stripped = stripYamlComment(raw);
    const trimmed = stripped.trim();
    if (!trimmed) continue;

    const indent = raw.search(/\S/);
    tokenLines.push({
      indent,
      text: stripped.slice(indent),
      lineNum: i + 1
    });
  }

  if (tokenLines.length === 0) return null;

  let cursor = 0;

  function parseBlock(currentIndent) {
    if (cursor >= tokenLines.length) return null;

    const firstLine = tokenLines[cursor];
    const isList = firstLine.text.startsWith('- ') || firstLine.text === '-';

    if (isList) {
      const list = [];
      while (cursor < tokenLines.length) {
        const line = tokenLines[cursor];
        if (line.indent < currentIndent) break;
        if (!line.text.startsWith('- ') && line.text !== '-') break;

        const afterDash = line.text === '-' ? '' : line.text.slice(2).trim();
        cursor++;

        // Case 1: '- key: value' (list of objects)
        const kvMatch = afterDash.match(/^([a-zA-Z0-9_\-./]+|"[^"]+"|'[^']+')\s*:\s*(.*)$/);
        if (kvMatch) {
          const itemObj = {};
          const k = unquoteYaml(kvMatch[1].trim());
          const restVal = kvMatch[2].trim();

          const subIndent = line.indent + 2;
          if (restVal === '' && cursor < tokenLines.length && tokenLines[cursor].indent >= subIndent) {
            itemObj[k] = parseBlock(subIndent);
          } else {
            itemObj[k] = parseScalarOrInline(restVal);
          }

          // Read subsequent keys belonging to this list item
          while (cursor < tokenLines.length) {
            const nextLine = tokenLines[cursor];
            if (nextLine.indent < subIndent) break;
            if (nextLine.text.startsWith('- ') || nextLine.text === '-') break;

            const nextKv = nextLine.text.match(/^([a-zA-Z0-9_\-./]+|"[^"]+"|'[^']+')\s*:\s*(.*)$/);
            if (!nextKv) break;

            const nk = unquoteYaml(nextKv[1].trim());
            const nRest = nextKv[2].trim();
            cursor++;

            const nestedIndent = nextLine.indent + 2;
            if (nRest === '' && cursor < tokenLines.length && tokenLines[cursor].indent >= nestedIndent) {
              itemObj[nk] = parseBlock(nestedIndent);
            } else if ((nRest === '|' || nRest === '>') && cursor < tokenLines.length) {
              itemObj[nk] = parseMultilineBlock(nestedIndent, nRest);
            } else {
              itemObj[nk] = parseScalarOrInline(nRest);
            }
          }

          list.push(itemObj);
        } else if (afterDash === '') {
          // Case 2: '-' followed by indented block
          if (cursor < tokenLines.length && tokenLines[cursor].indent > line.indent) {
            list.push(parseBlock(tokenLines[cursor].indent));
          } else {
            list.push(null);
          }
        } else {
          // Case 3: '- scalar'
          list.push(parseScalarOrInline(afterDash));
        }
      }
      return list;
    } else {
      // Mapping object
      const obj = {};
      while (cursor < tokenLines.length) {
        const line = tokenLines[cursor];
        if (line.indent < currentIndent) break;

        const kvMatch = line.text.match(/^([a-zA-Z0-9_\-./]+|"[^"]+"|'[^']+')\s*:\s*(.*)$/);
        if (!kvMatch) {
          cursor++;
          continue;
        }

        const key = unquoteYaml(kvMatch[1].trim());
        const rawVal = kvMatch[2].trim();
        cursor++;

        const nextIndent = line.indent + 2;

        if ((rawVal === '|' || rawVal === '>') && cursor < tokenLines.length) {
          obj[key] = parseMultilineBlock(nextIndent, rawVal);
        } else if (rawVal === '' && cursor < tokenLines.length && tokenLines[cursor].indent >= nextIndent) {
          obj[key] = parseBlock(tokenLines[cursor].indent);
        } else {
          obj[key] = parseScalarOrInline(rawVal);
        }
      }
      return obj;
    }
  }

  function parseMultilineBlock(expectedIndent, mode) {
    const lines = [];
    while (cursor < tokenLines.length) {
      const line = tokenLines[cursor];
      if (line.indent < expectedIndent) break;
      lines.push(line.text);
      cursor++;
    }
    return mode === '|' ? lines.join('\n') : lines.join(' ');
  }

  return parseBlock(tokenLines[0].indent);
}

function stripYamlComment(line) {
  let inDouble = false;
  let inSingle = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"' && !inSingle && (i === 0 || line[i - 1] !== '\\')) {
      inDouble = !inDouble;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '#' && !inDouble && !inSingle) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteYaml(str) {
  if (!str) return '';
  if ((str.startsWith('"') && str.endsWith('"')) || (str.startsWith("'") && str.endsWith("'"))) {
    return str.slice(1, -1);
  }
  return str;
}

function parseScalarOrInline(val) {
  if (val === undefined || val === null || val === '' || val === '~' || val === 'null') {
    return null;
  }
  if (val === 'true' || val === 'True' || val === 'yes' || val === 'YES') return true;
  if (val === 'false' || val === 'False' || val === 'no' || val === 'NO') return false;

  // Numbers
  if (/^-?\d+$/.test(val)) return parseInt(val, 10);
  if (/^-?\d+\.\d+$/.test(val)) return parseFloat(val);

  // Quoted string
  if (val.startsWith('"') && val.endsWith('"')) {
    try {
      return JSON.parse(val);
    } catch {
      return val.slice(1, -1);
    }
  }
  if (val.startsWith("'") && val.endsWith("'")) {
    return val.slice(1, -1).replace(/''/g, "'");
  }

  // Inline array [a, b, c]
  if (val.startsWith('[') && val.endsWith(']')) {
    const inside = val.slice(1, -1).trim();
    if (!inside) return [];
    return splitInlineList(inside).map((s) => parseScalarOrInline(s));
  }

  // Inline object { a: 1, b: 2 }
  if (val.startsWith('{') && val.endsWith('}')) {
    const inside = val.slice(1, -1).trim();
    if (!inside) return {};
    const obj = {};
    const pairs = splitInlineList(inside);
    for (const p of pairs) {
      const idx = p.indexOf(':');
      if (idx > -1) {
        const k = unquoteYaml(p.slice(0, idx).trim());
        const v = p.slice(idx + 1).trim();
        obj[k] = parseScalarOrInline(v);
      }
    }
    return obj;
  }

  return val;
}

function splitInlineList(str) {
  const results = [];
  let current = '';
  let inDouble = false;
  let inSingle = false;
  let depth = 0;

  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if ((ch === '[' || ch === '{') && !inDouble && !inSingle) depth++;
    else if ((ch === ']' || ch === '}') && !inDouble && !inSingle) depth--;
    else if (ch === ',' && depth === 0 && !inDouble && !inSingle) {
      results.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) results.push(current.trim());
  return results;
}

/**
 * Loader class to parse and instantiate DslRule objects from files, directories, or strings.
 */
export class DslRuleLoader {
  parseYaml(yamlStr) {
    return parseYaml(yamlStr);
  }

  parseJson(jsonStr) {
    return JSON.parse(jsonStr);
  }

  /**
   * Loads DslRule instances from raw string content.
   * @param {string} content YAML or JSON string
   * @param {'auto'|'yaml'|'json'} [format='auto']
   * @returns {DslRule[]}
   */
  loadFromString(content, format = 'auto') {
    if (!content || typeof content !== 'string') return [];
    const trimmed = content.trim();

    let parsed = null;
    const isJson = format === 'json' || (format === 'auto' && (trimmed.startsWith('{') || trimmed.startsWith('[')));

    if (isJson) {
      parsed = this.parseJson(trimmed);
    } else {
      parsed = this.parseYaml(trimmed);
    }

    return this.instantiateRules(parsed);
  }

  /**
   * Loads DslRule instances from a file on disk.
   * @param {string} filePath
   * @returns {DslRule[]}
   */
  loadFromFile(filePath) {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`DSL rule file not found: ${resolved}`);
    }
    const content = fs.readFileSync(resolved, 'utf8');
    const ext = path.extname(resolved).toLowerCase();
    const format = ext === '.json' ? 'json' : 'yaml';
    return this.loadFromString(content, format);
  }

  /**
   * Recursively discovers and loads all DSL rule files from a directory.
   * @param {string} dirPath
   * @returns {DslRule[]}
   */
  loadFromDirectory(dirPath) {
    const resolved = path.resolve(dirPath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`DSL rule directory not found: ${resolved}`);
    }

    const rules = [];
    const validExts = new Set(['.yaml', '.yml', '.json']);

    const walk = (cur) => {
      const entries = fs.readdirSync(cur, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (validExts.has(ext)) {
            try {
              const fileRules = this.loadFromFile(full);
              rules.push(...fileRules);
            } catch {
              // Ignore single file parse errors and continue
            }
          }
        }
      }
    };

    walk(resolved);
    return rules;
  }

  /**
   * Registers DslRule instances into an existing RuleManager instance.
   * @param {Object} ruleManager Instance of RuleManager
   * @param {DslRule[]} rules
   */
  registerRules(ruleManager, rules) {
    if (!ruleManager || !Array.isArray(rules)) return;
    for (const rule of rules) {
      if (rule instanceof DslRule) {
        ruleManager.register(rule);
      }
    }
  }

  instantiateRules(parsed) {
    if (!parsed) return [];
    const rules = [];

    const processItem = (item) => {
      if (!item || typeof item !== 'object') return;

      if (Array.isArray(item)) {
        for (const sub of item) processItem(sub);
      } else if (item.rules && Array.isArray(item.rules)) {
        for (const sub of item.rules) processItem(sub);
      } else if (item.id) {
        rules.push(new DslRule(item));
      }
    };

    processItem(parsed);
    return rules;
  }
}
