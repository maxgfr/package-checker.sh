// The browser version of a scan, for the page's demo. It reads four ecosystems
// (npm, PyPI, Go, Cargo) and the GHSA feed; script.sh covers the rest.
// site/test-scanner.mjs compares its findings with those of script.sh.

export const FEEDS = {
  npm: 'ghsa.purl',
  pypi: 'ghsa-pypi.purl',
  golang: 'ghsa-golang.purl',
  cargo: 'ghsa-cargo.purl',
};

export const SEVERITIES = ['critical', 'high', 'moderate', 'low'];

// --- Lockfiles -------------------------------------------------------------

const unquote = (text) => text.replace(/^["']|["']$/g, '');
const pep503 = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');

function npmLock(text) {
  const lock = JSON.parse(text);
  const found = [];
  for (const [path, entry] of Object.entries(lock.packages ?? {})) {
    if (!path.includes('node_modules/') || entry.link || !entry.version) continue;
    found.push([entry.name ?? path.slice(path.lastIndexOf('node_modules/') + 13), entry.version]);
  }
  if (!lock.packages) {
    const walk = (dependencies) => {
      for (const [name, entry] of Object.entries(dependencies ?? {})) {
        const alias = /^npm:(.+)@([^@]+)$/.exec(entry.version ?? '');
        if (alias) found.push([alias[1], alias[2]]);
        else if (/^\d/.test(entry.version ?? '')) found.push([name, entry.version]);
        walk(entry.dependencies);
      }
    };
    walk(lock.dependencies);
  }
  return found;
}

function yarnLock(text) {
  const found = [];
  let name = null;
  for (const line of text.split('\n')) {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith('#')) {
      const spec = unquote(line.replace(/:\s*$/, '').split(',')[0].trim());
      const alias = /@npm:((?:@[^/]+\/)?[^@]+)@/.exec(spec);
      const plain = /^((?:@[^/]+\/)?[^@]+)@/.exec(spec);
      name = /@(workspace|link|portal|file):/.test(spec) ? null : (alias ?? plain)?.[1] ?? null;
    } else if (name) {
      const version = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
      if (version) {
        found.push([name, version[1]]);
        name = null;
      }
    }
  }
  return found;
}

function requirements(text) {
  const found = [];
  for (const line of text.split('\n')) {
    const pin = /^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([^\s;#,*\\]+)\s*(?:[;#\\-].*)?$/.exec(line);
    if (pin) found.push([pep503(pin[1]), pin[2]]);
  }
  return found;
}

// Cargo.lock, poetry.lock, uv.lock and pdm.lock share their [[package]] tables.
function tomlPackages(text, normalize) {
  return text
    .split(/^\[\[package\]\]\s*$/m)
    .slice(1)
    .map((block) => {
      const table = block.split(/^\[/m)[0];
      const name = /^name\s*=\s*"([^"]+)"/m.exec(table);
      const version = /^version\s*=\s*"([^"]+)"/m.exec(table);
      return name && version ? [normalize(name[1]), version[1]] : null;
    })
    .filter(Boolean);
}

function goSum(text) {
  const found = [];
  for (const line of text.split('\n')) {
    const entry = /^(\S+)\s+v(\d\S*)\s+h1:/.exec(line);
    if (!entry || entry[2].endsWith('/go.mod')) continue;
    found.push([entry[1].replace(/!([a-z])/g, (_, letter) => letter.toUpperCase()), entry[2]]);
  }
  return found;
}

/** Recognise a pasted file by its content: {ecosystem, file, packages}, or null. */
export function parseLockfile(text) {
  const source = text.replace(/\r\n/g, '\n');
  let ecosystem;
  let file;
  let packages;
  if (/^\s*\{/.test(source)) {
    [ecosystem, file] = ['npm', 'package-lock.json'];
    try {
      packages = npmLock(source);
    } catch {
      return null;
    }
  } else if (/^\[\[package\]\]\s*$/m.test(source)) {
    const cargo = !/^\[(metadata|package\.dependencies)\]|^(requires-python|python-versions)\s*=|pypi\.org/m.test(source);
    [ecosystem, file] = cargo ? ['cargo', 'Cargo.lock'] : ['pypi', 'Python lockfile'];
    packages = tomlPackages(source, cargo ? (name) => name : pep503);
  } else if (/\sh1:\S+=\s*$/m.test(source)) {
    [ecosystem, file, packages] = ['golang', 'go.sum', goSum(source)];
  } else if (/^# yarn lockfile|^__metadata:|^"?[^\s#].*@.*:\s*\n\s+version/m.test(source)) {
    [ecosystem, file, packages] = ['npm', 'yarn.lock', yarnLock(source)];
  } else {
    [ecosystem, file, packages] = ['pypi', 'requirements.txt', requirements(source)];
  }
  if (!packages.length) return null;
  const seen = new Map(packages.map(([name, version]) => [`${name}@${version}`, { name, version }]));
  return { ecosystem, file, packages: [...seen.values()] };
}

// --- Versions --------------------------------------------------------------

const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function compareSemver(a, b) {
  const parse = (version) => {
    const [core, ...rest] = version.replace(/^[v=]/, '').split('+')[0].split('-');
    return [core.split('.').map((part) => parseInt(part, 10)), rest.length ? rest.join('-').split('.') : []];
  };
  const [coreA, preA] = parse(a);
  const [coreB, preB] = parse(b);
  for (let i = 0; i < Math.max(coreA.length, coreB.length); i++) {
    const diff = order(coreA[i] || 0, coreB[i] || 0);
    if (diff) return diff;
  }
  if (!preA.length || !preB.length) return order(preB.length, preA.length);
  for (let i = 0; i < Math.max(preA.length, preB.length); i++) {
    if (preA[i] === undefined) return -1;
    if (preB[i] === undefined) return 1;
    const [numA, numB] = [/^\d+$/.test(preA[i]), /^\d+$/.test(preB[i])];
    if (numA !== numB) return numA ? -1 : 1;
    const diff = numA ? order(Number(preA[i]), Number(preB[i])) : order(preA[i], preB[i]);
    if (diff) return diff;
  }
  return 0;
}

const PEP440 =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:[-_.]?(?:post|rev|r)[-_.]?(\d*))|-(\d+))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+.*)?$/i;

function comparePep440(a, b) {
  const key = (version) => {
    const m = PEP440.exec(version.trim());
    if (!m) return null;
    const release = m[2].split('.').map(Number);
    while (release.length > 1 && release.at(-1) === 0) release.pop();
    const post = m[5] ?? m[6];
    const phase = m[3] && { a: 0, alpha: 0, b: 1, beta: 1 }[m[3].toLowerCase()];
    // A dev release of a final version comes before its pre-releases.
    const pre = m[3] ? [phase ?? 2, Number(m[4] || 0)] : m[7] && post === undefined ? [-1, 0] : [3, 0];
    return [
      [Number(m[1] || 0)],
      release,
      pre,
      [post === undefined ? -1 : Number(post || 0)],
      [m[7] ? Number(m[8] || 0) : Infinity],
    ];
  };
  const [keyA, keyB] = [key(a), key(b)];
  if (!keyA || !keyB) return compareSemver(a, b);
  for (let part = 0; part < keyA.length; part++) {
    for (let i = 0; i < Math.max(keyA[part].length, keyB[part].length); i++) {
      const diff = order(keyA[part][i] ?? 0, keyB[part][i] ?? 0);
      if (diff) return diff;
    }
  }
  return 0;
}

export function compareVersions(ecosystem, a, b) {
  return ecosystem === 'pypi' ? comparePep440(a, b) : compareSemver(a, b);
}

function inRange(ecosystem, version, range) {
  if (!/[<>=]/.test(range)) return compareVersions(ecosystem, version, range) === 0;
  return range.split(/\s+/).every((bound) => {
    const [, operator, limit] = /^(>=|<=|>|<|=)(.+)$/.exec(bound) ?? [];
    if (!operator) return false;
    // ">=0" and ">=0.0.0" mean "from the first version", pre-releases included.
    if (operator === '>=' && /^0(\.0)*$/.test(limit)) return true;
    // As in script.sh, 19.0.0-rc.1 counts as part of ">=19.0.0" on npm.
    if (ecosystem === 'npm' && operator === '>=' && version.split(/[-+]/)[0] === limit) return true;
    const diff = compareVersions(ecosystem, version, limit);
    return { '>=': diff >= 0, '<=': diff <= 0, '>': diff > 0, '<': diff < 0, '=': diff === 0 }[operator];
  });
}

// --- Feed and scan ---------------------------------------------------------

// Advisories spell the path of a Go module in any case.
const feedKey = (ecosystem, name) => (ecosystem === 'golang' ? name.toLowerCase() : name);

/** Parse a .purl feed: {date, entries, byName}. */
export function parseFeed(text) {
  const byName = new Map();
  let date = null;
  let entries = 0;
  for (const line of text.split('\n')) {
    if (line.startsWith('#')) {
      date ??= /^# generated: (\S+)/.exec(line)?.[1] ?? null;
      continue;
    }
    const entry = /^pkg:[^/]+\/(.+)@([^@?]+)\?(.*)$/.exec(line);
    if (!entry) continue;
    entries++;
    const details = Object.fromEntries(new URLSearchParams(entry[3]));
    const name = feedKey(line.slice(4, line.indexOf('/')), decodeURIComponent(entry[1]));
    if (!byName.has(name)) byName.set(name, []);
    // An empty "fixed" says that the upper bound is not a known fix.
    const fix = details.fixed ?? /(?:^|\s)<([^=\s]\S*)/.exec(entry[2])?.[1] ?? null;
    byName.get(name).push({ range: entry[2], fix, severity: details.severity, ghsa: details.ghsa, cve: details.cve });
  }
  return { date, entries, byName };
}

/** The findings of a scan, most severe first. */
export function scan({ ecosystem, packages }, feed) {
  const findings = [];
  for (const { name, version } of packages) {
    const advisories = new Map();
    for (const advisory of feed.byName.get(feedKey(ecosystem, name)) ?? []) {
      if (!inRange(ecosystem, version, advisory.range)) continue;
      // Two ranges of one advisory can both hold the version: only the higher fix leaves both.
      const other = advisories.get(advisory.ghsa);
      if (!other || compareVersions(ecosystem, advisory.fix || '0', other.fix || '0') > 0) {
        advisories.set(advisory.ghsa, advisory);
      }
    }
    if (!advisories.size) continue;
    const list = [...advisories.values()].sort((a, b) => rank(a) - rank(b));
    // The version that leaves every range, when each advisory has one.
    const fix = list.every((advisory) => advisory.fix)
      ? list.map((advisory) => advisory.fix).reduce((a, b) => (compareVersions(ecosystem, a, b) >= 0 ? a : b))
      : null;
    findings.push({ name, version, severity: list[0].severity, advisories: list, fix });
  }
  return findings.sort((a, b) => rank(a) - rank(b) || order(a.name, b.name));
}

function rank({ severity }) {
  const index = SEVERITIES.indexOf(severity);
  return index < 0 ? SEVERITIES.length : index;
}
