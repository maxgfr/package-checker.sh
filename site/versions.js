// Version ordering of each ecosystem, ported from src/40-versions/.
// site/test-scanner.mjs compares the results with script.sh.

export const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const isNumber = (text) => /^\d+$/.test(text);

/** Numbers of any length; text falls back to its byte order. */
function digits(a = '0', b = '0') {
  if (!isNumber(a) || !isNumber(b)) return order(a, b);
  const [x, y] = [a, b].map((text) => text.replace(/^0+(?=\d)/, ''));
  return order(x.length, y.length) || order(x, y);
}

function dotted(a, b, compare = digits) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = compare(a[i] || '0', b[i] || '0');
    if (diff) return diff;
  }
  return 0;
}

/** Semver 2 pre-release tails; none ranks above any. */
function prerelease(a, b) {
  if (!a || !b) return order(!a, !b);
  const [x, y] = [a.split('.'), b.split('.')];
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === undefined) return -1;
    if (y[i] === undefined) return 1;
    const [numX, numY] = [isNumber(x[i]), isNumber(y[i])];
    const diff = numX === numY ? digits(x[i], y[i]) : numX ? -1 : 1;
    if (diff) return diff;
  }
  return 0;
}

function split(version) {
  const bare = version.split('+')[0].replace(/^[vV](?=\d)/, '');
  const dash = bare.indexOf('-');
  return dash < 0 ? [bare.split('.'), ''] : [bare.slice(0, dash).split('.'), bare.slice(dash + 1)];
}

function semver(a, b) {
  const [[coreA, preA], [coreB, preB]] = [split(a), split(b)];
  // A legacy part such as "11p3" is longer than any number of two digits.
  const part = (x, y) => {
    const [m, n] = [x.replace(/^0+(?=.)/, ''), y.replace(/^0+(?=.)/, '')];
    return order(m.length, n.length) || order(m, n);
  };
  return dotted(coreA, coreB, part) || prerelease(preA, preB);
}

const PEP440 =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:(?:[-_.]?(?:post|rev|r)[-_.]?(\d*))|-(\d+))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+.*)?$/i;

function pep440(a, b) {
  const key = (version) => {
    // A version that predates the standard ("0.7.11p2") counts for its numbers.
    const m = PEP440.exec(version.trim()) ?? PEP440.exec(/^[\d.]*\d/.exec(version.trim())?.[0] ?? '0');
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
  for (let part = 0; part < keyA.length; part++) {
    for (let i = 0; i < Math.max(keyA[part].length, keyB[part].length); i++) {
      const diff = order(keyA[part][i] ?? 0, keyB[part][i] ?? 0);
      if (diff) return diff;
    }
  }
  return 0;
}

// Gem::Version: "1.0-1" reads "1.0.pre.1", and text ranks below any number.
function gem(a, b) {
  const segments = (version) => {
    const all = version.replaceAll('-', '.pre.').match(/\d+|[A-Za-z]+/g) ?? [];
    const text = all.findIndex((segment) => !isNumber(segment));
    const trim = (list) => {
      while (/^0+$/.test(list.at(-1) ?? '')) list.pop();
      return list;
    };
    return text < 0 ? trim(all) : [...trim(all.slice(0, text)), ...trim(all.slice(text))];
  };
  return dotted(segments(a), segments(b), (x, y) =>
    isNumber(x) === isNumber(y) ? digits(x, y) : isNumber(x) ? 1 : -1,
  );
}

// Maven's ComparableVersion: a tree of numbers, qualifiers and lists.
const QUALIFIERS = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp'];
const qualifier = (text) => {
  const known = QUALIFIERS.indexOf(text);
  return known < 0 ? `7-${text}` : String(known);
};

function mavenTree(version) {
  const text = version.toLowerCase();
  const root = [];
  const lists = [root];
  let list = root;
  let start = 0;
  let inNumber = false;
  const nest = () => {
    const child = [];
    list.push(child);
    lists.push(child);
    list = child;
  };
  const word = (raw, beforeDigit) => {
    const long = beforeDigit ? { a: 'alpha', b: 'beta', m: 'milestone' }[raw] : undefined;
    const name = long ?? raw;
    return { text: ['ga', 'final', 'release'].includes(name) ? '' : name === 'cr' ? 'rc' : name };
  };
  const item = (raw) => (inNumber ? raw.replace(/^0+(?=\d)/, '') : word(raw, false));
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '.' || c === '-') {
      list.push(i === start ? '0' : item(text.slice(start, i)));
      start = i + 1;
      if (c === '-') nest();
    } else if (/\d/.test(c)) {
      if (!inNumber && i > start) {
        if (list.length) nest();
        list.push(word(text.slice(start, i), true));
        start = i;
        nest();
      }
      inNumber = true;
    } else {
      if (inNumber && i > start) {
        list.push(item(text.slice(start, i)));
        start = i;
        nest();
      }
      inNumber = false;
    }
  }
  if (text.length > start) {
    if (!inNumber && list.length) nest();
    list.push(item(text.slice(start)));
  }
  // Trailing zeros, releases and empty lists do not count: 1.0 is 1.
  const empty = (node) => (Array.isArray(node) ? !node.length : typeof node === 'string' ? node === '0' : !node.text);
  for (const each of lists.reverse()) {
    for (let i = each.length - 1; i >= 0; i--) {
      if (empty(each[i])) each.splice(i, 1);
      else if (!Array.isArray(each[i])) break;
    }
  }
  return root;
}

function mavenItems(a, b) {
  if (b === undefined) {
    if (typeof a === 'string') return a === '0' ? 0 : 1;
    if (!Array.isArray(a)) return order(qualifier(a.text), '5');
    for (const child of a) {
      const diff = mavenItems(child);
      if (diff) return diff;
    }
    return 0;
  }
  // A number outranks a list, which outranks a qualifier.
  const rank = (node) => (typeof node === 'string' ? 2 : Array.isArray(node) ? 1 : 0);
  if (rank(a) !== rank(b)) return order(rank(a), rank(b));
  if (typeof a === 'string') return digits(a, b);
  if (!Array.isArray(a)) return order(qualifier(a.text), qualifier(b.text));
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const diff = i < a.length ? mavenItems(a[i], b[i]) : -mavenItems(b[i]);
    if (diff) return diff;
  }
  return 0;
}

// Semver with a fourth number, and pre-releases in any case.
function nuget(a, b) {
  const parse = (version) => {
    const bare = version.split('+')[0];
    const dash = bare.indexOf('-');
    return dash < 0 ? [bare, ''] : [bare.slice(0, dash), bare.slice(dash + 1).toLowerCase()];
  };
  const [[coreA, preA], [coreB, preB]] = [parse(a), parse(b)];
  return dotted(coreA.split('.').slice(0, 4), coreB.split('.').slice(0, 4)) || prerelease(preA, preB);
}

// Composer: dev < alpha < beta < RC < stable < patch, glued to the number or not.
const STABILITY = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, c: 3, stable: 4, patch: 5, pl: 5, p: 5 };

function composer(a, b) {
  const parse = (version) => {
    const text = version.toLowerCase().split('+')[0].replace(/^v(?=\d)/, '');
    const [, core = '', tail = text] = /^(\d+(?:\.\d+)*)(.*)$/s.exec(text) ?? [];
    const numbers = core ? core.split('.') : [];
    // 1.x-dev comes after every 1.x release.
    if (/^(\.x)+-dev$/.test(tail)) {
      while (numbers.length < 4) numbers.push('9999999');
      return { numbers, rank: 0, number: '0', rest: '' };
    }
    const suffix = tail.replace(/^[-._]/, '');
    if (!suffix) return { numbers, rank: 4, number: '0', rest: '' };
    const m = /^(dev|alpha|beta|rc|patch|pl|stable|a|b|c|p)[-._]?(\d*)([-._].*)?$/s.exec(suffix);
    if (!m) return { numbers, rank: 0, number: '0', rest: suffix };
    return { numbers, rank: STABILITY[m[1]], number: m[2] || '0', rest: m[3] ?? '' };
  };
  const [x, y] = [parse(a), parse(b)];
  const diff = dotted(x.numbers, y.numbers) || order(x.rank, y.rank) || digits(x.number, y.number);
  if (diff) return diff;
  const [restX, restY] = [x.rest, y.rest].map((rest) => rest.replace(/^[-._]/, ''));
  const kind = (rest) => (!rest ? 1 : rest.startsWith('dev') ? 0 : 2);
  return order(kind(restX), kind(restY)) || (kind(restX) === 2 ? dotted(restX.split(/[-._]/), restY.split(/[-._]/)) : 0);
}

// Pub publishes fixes as "+N" builds: 0.3.5 < 0.3.5+1.
function pub(a, b) {
  const build = (version) => (version.includes('+') ? version.slice(version.indexOf('+') + 1) : '');
  const [buildA, buildB] = [build(a), build(b)];
  return semver(a, b) || (buildA && buildB ? prerelease(buildA, buildB) : order(!!buildA, !!buildB));
}

const COMPARATORS = {
  pypi: pep440,
  gem,
  maven: (a, b) => mavenItems(mavenTree(a), mavenTree(b)),
  nuget,
  composer,
  pub,
};

export function compareVersions(ecosystem, a, b) {
  return (COMPARATORS[ecosystem] ?? semver)(a, b);
}

/** Is the version in a range of the feed (">=1.0 <1.2.3", or one exact version)? */
export function inRange(ecosystem, version, range) {
  const base = version.split(/[-+]/)[0];
  // As in script.sh, 19.0.0-rc.1 counts as 19.0.0 on npm for a lower bound.
  const released = (limit) => ecosystem === 'npm' && base === limit;
  return range.split(/\s+/).every((bound) => {
    const [, operator, limit] = /^(>=|<=|>|<|=)?(.+)$/.exec(bound);
    if (!operator) return released(limit) || compareVersions(ecosystem, version, limit) === 0;
    // ">=0" and ">=0.0.0" mean "from the first version", pre-releases included.
    if (operator === '>=' && (/^0(\.0)*$/.test(limit) || released(limit))) return true;
    const diff = version === limit ? 0 : compareVersions(ecosystem, version, limit);
    return { '>=': diff >= 0, '<=': diff <= 0, '>': diff > 0, '<': diff < 0, '=': diff === 0 }[operator];
  });
}
