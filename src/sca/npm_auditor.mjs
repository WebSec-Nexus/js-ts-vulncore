// Role: Multi-Format Lockfile Auditor (npm v1/v2/v3, pnpm, yarn)
// Flow: Lockfile Content -> Package Dependency Graph Extraction -> Package/Version Tuples
// Invariant: Zero external runtime dependencies; parses json and yaml structural lockfiles cleanly

export class LockfilePackage {
  constructor(name, version, isDev = false, spec = '') {
    this.name = name;
    this.version = version;
    this.isDev = isDev;
    this.spec = spec;
  }
}

export class MultiLockfileParser {
  static parsePackageLock(content) {
    const pkgs = [];
    try {
      const json = typeof content === 'string' ? JSON.parse(content) : content;

      // v2 / v3 lockfile format: "packages"
      if (json.packages && typeof json.packages === 'object') {
        for (const [key, val] of Object.entries(json.packages)) {
          if (!key || key === '') continue; // root project itself
          // e.g. "node_modules/lodash" or "node_modules/a/node_modules/lodash"
          const m = key.match(/(?:^|node_modules\/)(@[^/]+\/[^/]+|[^/]+)$/);
          if (m && val.version) {
            pkgs.push(new LockfilePackage(m[1], val.version, Boolean(val.dev)));
          }
        }
        return pkgs;
      }

      // v1 lockfile format: "dependencies"
      if (json.dependencies && typeof json.dependencies === 'object') {
        const collectV1 = (deps) => {
          for (const [name, info] of Object.entries(deps)) {
            if (info && info.version) {
              pkgs.push(new LockfilePackage(name, info.version, Boolean(info.dev)));
              if (info.dependencies) collectV1(info.dependencies);
            }
          }
        };
        collectV1(json.dependencies);
        return pkgs;
      }
    } catch (err) {
      // Invalid JSON
    }
    return pkgs;
  }

  static parseYarnLock(content) {
    const pkgs = [];
    if (!content) return pkgs;
    const lines = content.split(/\r?\n/);
    let currentPkgName = null;
    let currentVersion = null;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];

      // Yarn v1 header: "package@^1.2.3", "package@~1.2.0":
      const headerMatch = line.match(/^"?(@?[^@\s",:]+)@[^:]+:/);
      if (headerMatch && !line.startsWith(' ')) {
        currentPkgName = headerMatch[1].replace(/^"/, '');
        currentVersion = null;
        continue;
      }

      // Yarn version line:   version "1.2.3"
      const verMatch = line.match(/^\s+version\s+"?([^"\s]+)"?/);
      if (verMatch && currentPkgName) {
        currentVersion = verMatch[1];
        pkgs.push(new LockfilePackage(currentPkgName, currentVersion, false));
        currentPkgName = null;
        currentVersion = null;
      }
    }

    return pkgs;
  }

  static parsePnpmLock(content) {
    const pkgs = [];
    if (!content) return pkgs;
    const lines = content.split(/\r?\n/);
    let inPackages = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^packages:\s*$/.test(line)) {
        inPackages = true;
        continue;
      }
      if (inPackages && /^snapshots:\s*$/.test(line)) {
        inPackages = false;
        break;
      }

      if (inPackages) {
        // e.g. "  /@types/node@18.11.18:" or "  /lodash@4.17.21:" or "  lodash@4.17.21:"
        const pkgMatch = line.match(/^\s+['"]?\/?(@?[^@\s'"]+)@([^:\s'"]+)/);
        if (pkgMatch) {
          const name = pkgMatch[1];
          const ver = pkgMatch[2].replace(/\(.*$/, ''); // strip peer dependency suffix
          pkgs.push(new LockfilePackage(name, ver, false));
        }
      }
    }

    return pkgs;
  }
}
