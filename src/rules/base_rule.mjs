// Role: Abstract Base Security Rule for AST & Taint Static Analysis
// Flow: Rule Definition -> AST Inspection -> Finding Synthesis with Code Snippet Extraction
// Invariant: Consistent Finding schema with CVSS v3.1, CWE, OWASP 2026; zero external dependencies

export class Finding {
  constructor({
    ruleId,
    ruleName,
    severity,
    cvssScore,
    cvssVector,
    cweId,
    owasp2026,
    message,
    filename,
    line,
    column,
    snippet,
    taintTrace = []
  }) {
    this.ruleId = ruleId;
    this.ruleName = ruleName;
    this.severity = severity; // CRITICAL | HIGH | MEDIUM | LOW
    this.cvssScore = cvssScore;
    this.cvssVector = cvssVector;
    this.cweId = cweId;
    this.owasp2026 = owasp2026;
    this.message = message;
    this.filename = filename;
    this.line = line;
    this.column = column;
    this.snippet = snippet;
    this.taintTrace = taintTrace;
    this.timestamp = new Date().toISOString();
  }
}

export class BaseRule {
  constructor({
    id,
    name,
    severity = 'HIGH',
    cvssScore = 7.5,
    cvssVector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cweId = 'CWE-20',
    owasp2026 = 'A05:2026',
    description = ''
  }) {
    this.id = id;
    this.name = name;
    this.severity = severity;
    this.cvssScore = cvssScore;
    this.cvssVector = cvssVector;
    this.cweId = cweId;
    this.owasp2026 = owasp2026;
    this.description = description;
  }

  // Subclasses override run(context) -> Finding[]
  run(context) {
    throw new Error(`Rule ${this.id} must implement run()`);
  }

  createFinding({ message, filename, line, column, sourceCode, taintTrace = [] }) {
    const snippet = this.extractSnippet(sourceCode, line);
    return new Finding({
      ruleId: this.id,
      ruleName: this.name,
      severity: this.severity,
      cvssScore: this.cvssScore,
      cvssVector: this.cvssVector,
      cweId: this.cweId,
      owasp2026: this.owasp2026,
      message,
      filename,
      line,
      column,
      snippet,
      taintTrace
    });
  }

  extractSnippet(sourceCode, targetLine, radius = 2) {
    if (!sourceCode) return '';
    const lines = sourceCode.split(/\r?\n/);
    const start = Math.max(0, targetLine - 1 - radius);
    const end = Math.min(lines.length, targetLine + radius);
    const snippetLines = [];
    for (let i = start; i < end; i++) {
      const lineNum = i + 1;
      const marker = lineNum === targetLine ? '>' : ' ';
      snippetLines.push(`${marker} ${String(lineNum).padStart(4, ' ')} | ${lines[i]}`);
    }
    return snippetLines.join('\n');
  }
}
