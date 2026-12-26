// Role: Pure ESM SemVer 2.0.0 Parsing & Range Evaluation Engine
// Flow: Version String -> SemVer Object -> Range Comparator (Tilde ~, Caret ^, Hyphen, OR ||)
// Invariant: Zero external runtime dependencies; adheres strictly to SemVer 2.0.0 specification

export class SemVer {
  constructor(versionStr) {
    this.raw = String(versionStr || '').trim().replace(/^[v=\s]+/, '');
    this.major = 0;
    this.minor = 0;
    this.patch = 0;
    this.revision = 0;
    this.prerelease = [];
    this.build = [];
    this.valid = this.parse();
  }

  parse() {
    // Regex for SemVer 2.0.0 with optional 4th revision part, prerelease and build metadata
    const regex = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/;
    const match = this.raw.match(regex);
    if (!match) return false;

    this.major = parseInt(match[1], 10);
    this.minor = match[2] !== undefined ? parseInt(match[2], 10) : 0;
    this.patch = match[3] !== undefined ? parseInt(match[3], 10) : 0;
    this.revision = match[4] !== undefined ? parseInt(match[4], 10) : 0;

    if (match[5]) {
      this.prerelease = match[5].split('.');
    }
    if (match[6]) {
      this.build = match[6].split('.');
    }
    return true;
  }

  compare(other) {
    const o = other instanceof SemVer ? other : new SemVer(other);
    if (!this.valid || !o.valid) return 0;

    if (this.major !== o.major) return this.major > o.major ? 1 : -1;
    if (this.minor !== o.minor) return this.minor > o.minor ? 1 : -1;
    if (this.patch !== o.patch) return this.patch > o.patch ? 1 : -1;
    if ((this.revision || 0) !== (o.revision || 0)) return (this.revision || 0) > (o.revision || 0) ? 1 : -1;

    // Prerelease comparison: a normal version has higher precedence than a prerelease version
    if (this.prerelease.length === 0 && o.prerelease.length > 0) return 1;
    if (this.prerelease.length > 0 && o.prerelease.length === 0) return -1;

    const len = Math.max(this.prerelease.length, o.prerelease.length);
    for (let i = 0; i < len; i++) {
      const a = this.prerelease[i];
      const b = o.prerelease[i];
      if (a === undefined) return -1;
      if (b === undefined) return 1;
      if (a === b) continue;

      const aNum = /^\d+$/.test(a);
      const bNum = /^\d+$/.test(b);
      if (aNum && bNum) {
        const diff = parseInt(a, 10) - parseInt(b, 10);
        if (diff !== 0) return diff > 0 ? 1 : -1;
      } else if (aNum && !bNum) {
        return -1;
      } else if (!aNum && bNum) {
        return 1;
      } else {
        return a > b ? 1 : -1;
      }
    }

    return 0;
  }

  satisfies(rangeStr) {
    if (!this.valid) return false;
    const cleanRange = String(rangeStr || '').trim();
    if (!cleanRange || cleanRange === '*' || cleanRange === 'x' || cleanRange === 'X') return true;

    // Split on || (OR ranges)
    const orClauses = cleanRange.split(/\s*\|\|\s*/);
    for (const clause of orClauses) {
      if (this.satisfiesClause(clause.trim())) {
        return true;
      }
    }
    return false;
  }

  satisfiesClause(clause) {
    if (!clause) return true;

    // Hyphen range: 1.2.3 - 2.3.4
    const hyphenMatch = clause.match(/^([^\s]+)\s+-\s+([^\s]+)$/);
    if (hyphenMatch) {
      const low = new SemVer(hyphenMatch[1]);
      const high = new SemVer(hyphenMatch[2]);
      return this.compare(low) >= 0 && this.compare(high) <= 0;
    }

    // Caret range: ^1.2.3
    if (clause.startsWith('^')) {
      const base = new SemVer(clause.slice(1));
      if (!base.valid) return false;
      let upper;
      if (base.major > 0) {
        upper = new SemVer(`${base.major + 1}.0.0`);
      } else if (base.minor > 0) {
        upper = new SemVer(`0.${base.minor + 1}.0`);
      } else {
        upper = new SemVer(`0.0.${base.patch + 1}`);
      }
      return this.compare(base) >= 0 && this.compare(upper) < 0;
    }

    // Tilde range: ~1.2.3
    if (clause.startsWith('~')) {
      const base = new SemVer(clause.slice(1));
      if (!base.valid) return false;
      const upper = new SemVer(`${base.major}.${base.minor + 1}.0`);
      return this.compare(base) >= 0 && this.compare(upper) < 0;
    }

    // Comparison tokens: >= 1.0.0 < 2.0.0
    const comparatorTokens = clause.match(/(?:>=|<=|>|<|=)?\s*[0-9A-Za-z.-]+/g) || [];
    for (const token of comparatorTokens) {
      const m = token.match(/^(>=|<=|>|<|=)?\s*(.+)$/);
      if (!m) continue;
      const op = m[1] || '=';
      const targetVer = new SemVer(m[2]);
      if (!targetVer.valid) continue;

      const cmp = this.compare(targetVer);
      if (op === '=' && cmp !== 0) return false;
      if (op === '>' && cmp <= 0) return false;
      if (op === '>=' && cmp < 0) return false;
      if (op === '<' && cmp >= 0) return false;
      if (op === '<=' && cmp > 0) return false;
    }

    return true;
  }
}

export const SemVerEvaluator = {
  compare(v1, v2) {
    return new SemVer(v1).compare(new SemVer(v2));
  },
  satisfies(version, rangeStr) {
    return new SemVer(version).satisfies(rangeStr);
  }
};

