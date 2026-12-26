// Role: Interactive Remediation Diff Generator & Patch Synthesizer
// Flow: Vulnerability Findings -> Safe Remediation Rule Engine -> Unified Diff (.patch) Synthesis
// Invariant: Produces standard unified diff format (--- a/... +++ b/... @@ -L,N +L,N @@); zero external dependencies

export class DiffGenerator {
  constructor(options = {}) {
    this.contextRadius = options.contextRadius !== undefined ? options.contextRadius : 3;
  }

  /**
   * Generates safe remediation replacements for a specific finding.
   * @param {string} source Source code of the file
   * @param {Object} finding SAST Finding object
   * @returns {Object} Fix descriptor with startLine, endLine, originalText, replacementText
   */
  getRemediationFixes(source, finding) {
    if (!source || !finding || !finding.line) {
      return { canAutoFix: false, description: 'Missing source or finding location' };
    }

    const lines = source.split(/\r?\n/);
    const lineIndex = finding.line - 1;
    const originalText = lines[lineIndex];

    if (originalText === undefined) {
      return { canAutoFix: false, description: 'Line out of bounds' };
    }

    // 1. Custom DSL rule remediation
    if (finding.remediation) {
      return this.generateCustomDslRemediation(originalText, finding, lineIndex);
    }

    // 2. Built-in 12 Core Rule Remediations
    switch (finding.ruleId) {
      case 'JS-SEC-001':
        return this.remediatePrototypePollution(originalText, lineIndex);
      case 'JS-SEC-002':
        return this.remediateDomXss(originalText, lineIndex);
      case 'JS-SEC-003':
        return this.remediateCommandInjection(originalText, lineIndex);
      case 'JS-SEC-004':
        return this.remediateRedos(originalText, lineIndex);
      case 'JS-SEC-005':
        return this.remediatePathTraversal(originalText, lineIndex);
      case 'JS-SEC-006':
        return this.remediateSsrf(originalText, lineIndex);
      case 'JS-SEC-007':
        return this.remediateNosqlInjection(originalText, lineIndex);
      case 'JS-SEC-008':
        return this.remediateUnsafeDeserialization(originalText, lineIndex);
      case 'JS-SEC-009':
        return this.remediateHardcodedSecrets(originalText, lineIndex);
      case 'JS-SEC-010':
        return this.remediateCorsPostMessage(originalText, lineIndex);
      case 'JS-SEC-011':
        return this.remediateWeakCrypto(originalText, lineIndex);
      case 'JS-SEC-012':
        return this.remediateOpenRedirect(originalText, lineIndex);
      default:
        return {
          ruleId: finding.ruleId,
          startLine: finding.line,
          endLine: finding.line,
          originalText,
          replacementText: originalText,
          description: `No automatic remediation template available for ${finding.ruleId}`,
          canAutoFix: false
        };
    }
  }

  /**
   * Applies remediations to the source code and returns the patched source and stats.
   * @param {string} source Source code
   * @param {Object[]} findings List of SAST findings
   * @returns {{ patchedSource: string, appliedFixes: Object[], unappliedFindings: Object[] }}
   */
  applyRemediation(source, findings = []) {
    if (!source || !Array.isArray(findings) || findings.length === 0) {
      return { patchedSource: source, appliedFixes: [], unappliedFindings: [] };
    }

    const appliedFixes = [];
    const unappliedFindings = [];

    // Collect fixes for each finding
    const fixes = [];
    for (const f of findings) {
      const fix = this.getRemediationFixes(source, f);
      if (fix && fix.canAutoFix) {
        fixes.push(fix);
      } else {
        unappliedFindings.push(f);
      }
    }

    if (fixes.length === 0) {
      return { patchedSource: source, appliedFixes: [], unappliedFindings };
    }

    // Sort fixes descending by startLine so replacing lines doesn't invalidate lower line numbers
    fixes.sort((a, b) => b.startLine - a.startLine);

    // Deduplicate fixes targeting the same line
    const dedupedFixes = [];
    const seenLines = new Set();
    for (const fix of fixes) {
      if (!seenLines.has(fix.startLine)) {
        seenLines.add(fix.startLine);
        dedupedFixes.push(fix);
      }
    }

    const lines = source.split(/\r?\n/);

    for (const fix of dedupedFixes) {
      const startIdx = fix.startLine - 1;
      const count = fix.endLine - fix.startLine + 1;
      const replacementLines = fix.replacementText.split(/\r?\n/);
      lines.splice(startIdx, count, ...replacementLines);
      appliedFixes.push(fix);
    }

    // Preserve CRLF if original had CRLF
    const separator = source.includes('\r\n') ? '\r\n' : '\n';
    const patchedSource = lines.join(separator);

    return {
      patchedSource,
      appliedFixes,
      unappliedFindings
    };
  }

  /**
   * Generates standard unified diff format string for a file and its findings.
   * @param {string} filename File path or identifier
   * @param {string} source Original source code
   * @param {Object[]|string} findingsOrPatched Findings array or pre-patched source string
   * @returns {string} Standard unified diff patch string
   */
  generateUnifiedDiff(filename, source, findingsOrPatched) {
    let patched = '';
    if (typeof findingsOrPatched === 'string') {
      patched = findingsOrPatched;
    } else {
      const res = this.applyRemediation(source, findingsOrPatched);
      patched = res.patchedSource;
    }

    if (source === patched) return '';

    const origLines = source.replace(/\r\n/g, '\n').split('\n');
    const newLines = patched.replace(/\r\n/g, '\n').split('\n');

    const diffHunks = this.computeUnifiedHunks(origLines, newLines, this.contextRadius);
    if (diffHunks.length === 0) return '';

    const relName = filename.replace(/\\/g, '/');
    const header = `--- a/${relName}\n+++ b/${relName}\n`;
    return header + diffHunks.join('\n') + '\n';
  }

  // --- Core Rule Remediators ---

  remediatePrototypePollution(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    // target[k1][k2] = val
    const nestedMatch = line.match(/^(\s*)([a-zA-Z0-9_$]+)\[([a-zA-Z0-9_$]+)\]\[([a-zA-Z0-9_$]+)\]\s*=\s*(.*?);?$/);
    if (nestedMatch) {
      const [, , target, k1, k2, val] = nestedMatch;
      const replacementText =
        `${indent}if (${k1} === '__proto__' || ${k1} === 'constructor' || ${k2} === '__proto__' || ${k2} === 'constructor') {\n` +
        `${indent}  throw new Error('Forbidden prototype property');\n` +
        `${indent}}\n` +
        `${indent}if (Object.hasOwn(${target}, ${k1})) {\n` +
        `${indent}  ${target}[${k1}][${k2}] = ${val};\n` +
        `${indent}}`;
      return {
        ruleId: 'JS-SEC-001',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: "Insert '__proto__' and 'constructor' security guards and Object.hasOwn check",
        canAutoFix: true
      };
    }

    // target[prop] = val
    const singleMatch = line.match(/^(\s*)([a-zA-Z0-9_$]+)\[([a-zA-Z0-9_$]+)\]\s*=\s*(.*?);?$/);
    if (singleMatch) {
      const [, , target, k, val] = singleMatch;
      const replacementText =
        `${indent}if (${k} === '__proto__' || ${k} === 'constructor' || ${k} === 'prototype') {\n` +
        `${indent}  throw new Error('Forbidden prototype property');\n` +
        `${indent}}\n` +
        `${indent}${target}[${k}] = ${val};`;
      return {
        ruleId: 'JS-SEC-001',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: "Insert '__proto__' and 'constructor' guard for dynamic property assignment",
        canAutoFix: true
      };
    }

    return {
      ruleId: 'JS-SEC-001',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Prototype pollution requires manual guard verification',
      canAutoFix: false
    };
  }

  remediateDomXss(line, lineIndex) {
    if (line.includes('.innerHTML')) {
      const replacementText = line.replace(/\.innerHTML\s*=/, '.textContent =');
      return {
        ruleId: 'JS-SEC-002',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Replace unsafe innerHTML assignment with textContent',
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-002',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Sanitize DOM input with DOMPurify.sanitize()',
      canAutoFix: false
    };
  }

  remediateCommandInjection(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    // exec('ping -c 4 ' + host, (err, stdout) => {
    const execConcatMatch = line.match(
      /exec\(\s*['"`]([^'"`]+)['"`]\s*\+\s*([a-zA-Z0-9_$.]+)\s*,\s*([\s\S]*)$/
    );
    if (execConcatMatch) {
      const rawCmd = execConcatMatch[1].trim();
      const argVar = execConcatMatch[2].trim();
      let rest = execConcatMatch[3].trim();
      const cmdParts = rawCmd.split(/\s+/);
      const binary = cmdParts[0];
      const staticArgs = cmdParts.slice(1).map((a) => `'${a}'`);
      staticArgs.push(`String(${argVar}).replace(/[^a-zA-Z0-9.-]/g, '')`);

      let replacementText;
      if (rest.endsWith('{') || rest.endsWith(');')) {
        replacementText = `${indent}execFile('${binary}', [${staticArgs.join(', ')}], ${rest}`;
      } else if (rest.endsWith(')')) {
        replacementText = `${indent}execFile('${binary}', [${staticArgs.join(', ')}], ${rest};`;
      } else {
        replacementText = `${indent}execFile('${binary}', [${staticArgs.join(', ')}], ${rest});`;
      }
      return {
        ruleId: 'JS-SEC-003',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Replace shell exec() with parameterized execFile() array arguments',
        canAutoFix: true
      };
    }

    if (line.includes('exec(')) {
      const replacementText = line.replace(/\bexec\(/, 'execFile(');
      return {
        ruleId: 'JS-SEC-003',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Switch exec() to execFile()',
        canAutoFix: true
      };
    }

    return {
      ruleId: 'JS-SEC-003',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Avoid dynamic string execution in child_process or eval',
      canAutoFix: false
    };
  }

  remediateRedos(line, lineIndex) {
    if (line.includes('([a-zA-Z]+)+$') || /\/\([^/]+\)\+[+*]/.test(line)) {
      const replacementText = line.replace(/\/.*?\/[gimsuy]*/, '/^[a-zA-Z0-9_-]{1,64}$/');
      return {
        ruleId: 'JS-SEC-004',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Replace nested quantifier ReDoS pattern with length-bounded regex',
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-004',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Simplify regular expression to eliminate exponential backtracking',
      canAutoFix: false
    };
  }

  remediatePathTraversal(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    // const filePath = req.query.file;
    const assignMatch = line.match(/^(\s*)(const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*(req\.(query|params|body)\.[a-zA-Z0-9_$]+);?$/);
    if (assignMatch) {
      const [, , decl, varName, sourceExpr] = assignMatch;
      const replacementText = `${indent}${decl} ${varName} = path.basename(${sourceExpr});`;
      return {
        ruleId: 'JS-SEC-005',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Wrap user file parameter with path.basename() to neutralize directory traversal',
        canAutoFix: true
      };
    }

    // readFile(filePath, ...)
    if (line.includes('readFile(') || line.includes('readFileSync(')) {
      const replacementText = line.replace(/(readFile(?:Sync)?\()\s*([a-zA-Z0-9_$.]+)/, '$1path.basename($2)');
      return {
        ruleId: 'JS-SEC-005',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Sanitize file argument with path.basename()',
        canAutoFix: true
      };
    }

    return {
      ruleId: 'JS-SEC-005',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Restrict file access path within safe base directory',
      canAutoFix: false
    };
  }

  remediateSsrf(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    if (line.includes('axios.get(') || line.includes('fetch(')) {
      const callMatch = line.match(/^(\s*)(const\s+[a-zA-Z0-9_$]+\s*=\s*)?(await\s+)?(axios\.get|fetch)\(([a-zA-Z0-9_$.]+)\);?$/);
      if (callMatch) {
        const [, , assign = '', awaitStr = '', callee, argVar] = callMatch;
        const replacementText =
          `${indent}const parsedUrl = new URL(${argVar});\n` +
          `${indent}if (!['api.internal.service', 'cdn.company.com'].includes(parsedUrl.hostname)) {\n` +
          `${indent}  throw new Error('SSRF blocked: Host not in allowlist');\n` +
          `${indent}}\n` +
          `${indent}${assign}${awaitStr}${callee}(parsedUrl.toString());`;
        return {
          ruleId: 'JS-SEC-006',
          startLine: lineIndex + 1,
          endLine: lineIndex + 1,
          originalText: line,
          replacementText,
          description: 'Enforce strict host allowlist validation before HTTP request execution',
          canAutoFix: true
        };
      }
    }

    return {
      ruleId: 'JS-SEC-006',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Validate target URL hostname against an allowlist',
      canAutoFix: false
    };
  }

  remediateNosqlInjection(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    if (line.includes('$where:')) {
      const replacementText = line.replace(/\$where:\s*([a-zA-Z0-9_$.]+)/, '_id: String($1)');
      return {
        ruleId: 'JS-SEC-007',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Replace $where JavaScript execution with safe parameterized query',
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-007',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Sanitize query operator or cast input to String',
      canAutoFix: false
    };
  }

  remediateUnsafeDeserialization(line, lineIndex) {
    if (line.includes('serialize.unserialize(') || line.includes('unserialize(')) {
      const replacementText = line.replace(/(?:node-)?serialize\.unserialize\((.*?)\)/, 'JSON.parse($1)');
      return {
        ruleId: 'JS-SEC-008',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Replace dangerous serialize.unserialize() with safe JSON.parse()',
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-008',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Avoid executing arbitrary serialized objects',
      canAutoFix: false
    };
  }

  remediateHardcodedSecrets(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    if (line.includes('accessKeyId:')) {
      const replacementText = `${indent}accessKeyId: process.env.AWS_ACCESS_KEY_ID || '',`;
      return {
        ruleId: 'JS-SEC-009',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Read AWS access key from process.env.AWS_ACCESS_KEY_ID',
        canAutoFix: true
      };
    }
    if (line.includes('secretAccessKey:')) {
      const replacementText = `${indent}secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY || '',`;
      return {
        ruleId: 'JS-SEC-009',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Read AWS secret key from process.env.AWS_SECRET_ACCESS_KEY',
        canAutoFix: true
      };
    }

    const kvMatch = line.match(/^(\s*)([a-zA-Z0-9_$]+)\s*:\s*['"`]([^'"`]{8,})['"`](,?)$/);
    if (kvMatch) {
      const [, , key, , comma = ''] = kvMatch;
      const envVar = key.replace(/([A-Z])/g, '_$1').toUpperCase();
      const replacementText = `${indent}${key}: process.env.${envVar} || ''${comma}`;
      return {
        ruleId: 'JS-SEC-009',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: `Replace hardcoded secret with process.env.${envVar}`,
        canAutoFix: true
      };
    }

    return {
      ruleId: 'JS-SEC-009',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Extract secret to environment variables or secret manager',
      canAutoFix: false
    };
  }

  remediateCorsPostMessage(line, lineIndex) {
    if (line.includes("'*'") || line.includes('"*"')) {
      const replacementText = line.replace(/['"`]\*['"`]/, 'window.location.origin');
      return {
        ruleId: 'JS-SEC-010',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: "Replace wildcard '*' origin with window.location.origin",
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-010',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Specify an explicit trusted origin for postMessage',
      canAutoFix: false
    };
  }

  remediateWeakCrypto(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    if (line.includes('Math.random()')) {
      const assignMatch = line.match(/^(\s*)(const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*Math\.random\(\).*$/);
      if (assignMatch) {
        const [, , decl, varName] = assignMatch;
        const replacementText = `${indent}${decl} ${varName} = crypto.randomBytes(32).toString('hex');`;
        return {
          ruleId: 'JS-SEC-011',
          startLine: lineIndex + 1,
          endLine: lineIndex + 1,
          originalText: line,
          replacementText,
          description: 'Use crypto.randomBytes() instead of insecure Math.random()',
          canAutoFix: true
        };
      }
    }
    if (line.includes("createHash('md5')") || line.includes("createHash('sha1')")) {
      const replacementText = line.replace(/createHash\(['"](?:md5|sha1)['"]\)/, "createHash('sha256')");
      return {
        ruleId: 'JS-SEC-011',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Upgrade weak cryptographic hash to SHA-256',
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-011',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Use Node.js crypto module for secure randomness and strong hashing',
      canAutoFix: false
    };
  }

  remediateOpenRedirect(line, lineIndex) {
    const indent = line.match(/^(\s*)/)[1] || '';
    const redirectMatch = line.match(/^(\s*)(return\s+)?res\.redirect\(([a-zA-Z0-9_$.]+)\);?$/);
    if (redirectMatch) {
      const [, , ret = '', targetVar] = redirectMatch;
      const replacementText =
        `${indent}const safeTarget = (typeof ${targetVar} === 'string' && ${targetVar}.startsWith('/') && !${targetVar}.startsWith('//')) ? ${targetVar} : '/dashboard';\n` +
        `${indent}${ret}res.redirect(safeTarget);`;
      return {
        ruleId: 'JS-SEC-012',
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText,
        description: 'Verify redirect destination starts with single leading slash and fallback safely',
        canAutoFix: true
      };
    }
    return {
      ruleId: 'JS-SEC-012',
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: 'Validate redirect target against allowlist or relative path',
      canAutoFix: false
    };
  }

  generateCustomDslRemediation(line, finding, lineIndex) {
    const rem = finding.remediation;
    const desc = typeof rem === 'string' ? rem : rem.description || 'Custom DSL Remediation';

    if (typeof rem === 'object' && rem.pattern && rem.replacement) {
      try {
        const regex = rem.pattern instanceof RegExp ? rem.pattern : new RegExp(rem.pattern);
        if (regex.test(line)) {
          return {
            ruleId: finding.ruleId,
            startLine: lineIndex + 1,
            endLine: lineIndex + 1,
            originalText: line,
            replacementText: line.replace(regex, rem.replacement),
            description: desc,
            canAutoFix: true
          };
        }
      } catch {
        // Fall through
      }
    }

    if (typeof rem === 'object' && rem.template) {
      let rep = rem.template;
      if (rep.includes('$line')) rep = rep.replace(/\$line/g, line);
      return {
        ruleId: finding.ruleId,
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText: rep,
        description: desc,
        canAutoFix: true
      };
    }

    if (typeof rem === 'object' && rem.replacement) {
      return {
        ruleId: finding.ruleId,
        startLine: lineIndex + 1,
        endLine: lineIndex + 1,
        originalText: line,
        replacementText: rem.replacement,
        description: desc,
        canAutoFix: true
      };
    }

    return {
      ruleId: finding.ruleId,
      startLine: lineIndex + 1,
      endLine: lineIndex + 1,
      originalText: line,
      replacementText: line,
      description: desc,
      canAutoFix: false
    };
  }

  // --- Unified Diff Generator Algorithm ---

  computeUnifiedHunks(origLines, newLines, radius = 3) {
    const edits = this.computeLcsEdits(origLines, newLines);
    if (edits.length === 0) return [];

    // Find indices of changed lines
    const changeIndices = [];
    for (let i = 0; i < edits.length; i++) {
      if (edits[i].type !== 'keep') {
        changeIndices.push(i);
      }
    }

    if (changeIndices.length === 0) return [];

    // Group changes into clusters within radius * 2 lines
    const clusters = [];
    let curCluster = [changeIndices[0]];

    for (let i = 1; i < changeIndices.length; i++) {
      const prev = changeIndices[i - 1];
      const cur = changeIndices[i];
      if (cur - prev <= radius * 2) {
        curCluster.push(cur);
      } else {
        clusters.push(curCluster);
        curCluster = [cur];
      }
    }
    clusters.push(curCluster);

    const hunks = [];

    for (const cluster of clusters) {
      const firstChangeIdx = cluster[0];
      const lastChangeIdx = cluster[cluster.length - 1];

      const startIdx = Math.max(0, firstChangeIdx - radius);
      const endIdx = Math.min(edits.length - 1, lastChangeIdx + radius);

      let origStart = 0;
      let origCount = 0;
      let newStart = 0;
      let newCount = 0;

      // Count lines prior to startIdx to determine 1-based starting line numbers
      let currentOrig = 1;
      let currentNew = 1;
      for (let i = 0; i < startIdx; i++) {
        if (edits[i].type === 'keep') {
          currentOrig++;
          currentNew++;
        } else if (edits[i].type === 'del') {
          currentOrig++;
        } else if (edits[i].type === 'add') {
          currentNew++;
        }
      }

      origStart = currentOrig;
      newStart = currentNew;

      const hunkLines = [];
      for (let i = startIdx; i <= endIdx; i++) {
        const item = edits[i];
        if (item.type === 'keep') {
          hunkLines.push(` ${item.val}`);
          origCount++;
          newCount++;
        } else if (item.type === 'del') {
          hunkLines.push(`-${item.val}`);
          origCount++;
        } else if (item.type === 'add') {
          hunkLines.push(`+${item.val}`);
          newCount++;
        }
      }

      const hunkHeader = `@@ -${origStart},${origCount} +${newStart},${newCount} @@`;
      hunks.push(`${hunkHeader}\n${hunkLines.join('\n')}`);
    }

    return hunks;
  }

  computeLcsEdits(a, b) {
    const n = a.length;
    const m = b.length;

    // Fast-path for exact match
    if (n === m && a.every((val, i) => val === b[i])) {
      return a.map((val) => ({ type: 'keep', val }));
    }

    // Dynamic programming LCS table
    const dp = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));

    for (let i = 0; i < n; i++) {
      for (let j = 0; j < m; j++) {
        if (a[i] === b[j]) {
          dp[i + 1][j + 1] = dp[i][j] + 1;
        } else {
          dp[i + 1][j + 1] = Math.max(dp[i + 1][j], dp[i][j + 1]);
        }
      }
    }

    // Backtrack to build edit sequence
    const edits = [];
    let i = n;
    let j = m;

    while (i > 0 || j > 0) {
      if (i > 0 && j > 0 && a[i - 1] === b[j - 1]) {
        edits.push({ type: 'keep', val: a[i - 1] });
        i--;
        j--;
      } else if (j > 0 && (i === 0 || dp[i][j - 1] >= dp[i - 1][j])) {
        edits.push({ type: 'add', val: b[j - 1] });
        j--;
      } else if (i > 0 && (j === 0 || dp[i][j - 1] < dp[i - 1][j])) {
        edits.push({ type: 'del', val: a[i - 1] });
        i--;
      }
    }

    edits.reverse();
    return edits;
  }
}
