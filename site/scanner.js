// The browser version of a scan: the GHSA feeds of script.sh, matched the way
// it does. site/test-scanner.mjs compares the findings of the two.
import { compareVersions, inRange, order } from './versions.js';

export { compareVersions } from './versions.js';
export { ecosystemOf, isLockfile, parseLockfile } from './lockfiles.js';

export const ECOSYSTEMS = ['npm', 'pypi', 'golang', 'cargo', 'gem', 'composer', 'maven', 'nuget', 'pub', 'hex', 'swift', 'githubactions'];
export const FEEDS = Object.fromEntries(ECOSYSTEMS.map((id) => [id, id === 'npm' ? 'ghsa.purl' : `ghsa-${id}.purl`]));
export const SEVERITIES = ['critical', 'high', 'moderate', 'low'];

// How script.sh spells a name on both sides. Go paths come in any case in the advisories.
function feedKey(ecosystem, name) {
  if (ecosystem === 'maven') return name.replaceAll('/', ':');
  return ['golang', 'nuget', 'composer', 'githubactions', 'swift'].includes(ecosystem) ? name.toLowerCase() : name;
}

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
    let known = feed.byName.get(feedKey(ecosystem, name)) ?? [];
    // Some Swift advisories name the package without its repository.
    if (ecosystem === 'swift' && !known.some(({ range }) => inRange(ecosystem, version, range))) {
      known = feed.byName.get(name.slice(name.lastIndexOf('/') + 1)) ?? [];
    }
    for (const advisory of known) {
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
