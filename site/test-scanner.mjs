// Compare the page's scanner with script.sh, on the fixtures and on random
// pins of packages the feeds name, four scans at a time. Needs Bash 4+.
// Usage: node site/test-scanner.mjs [seed]
import { execFile } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FEEDS, parseFeed, parseLockfile, scan } from './scanner.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const bash = process.env.BASH_BIN ?? 'bash';
const feeds = Object.fromEntries(
  Object.entries(FEEDS).map(([eco, file]) => [eco, parseFeed(readFileSync(join(ROOT, 'data', file), 'utf8'))]),
);

let seed = Number(process.argv[2] ?? 1);
const random = () => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = (list) => list[Math.floor(random() * list.length)];

const work = mkdtempSync(join(tmpdir(), 'scanner-'));

let scans = 0;
function cli(file, text) {
  const project = join(work, `project-${++scans}`);
  const report = `${project}.json`;
  mkdirSync(project);
  writeFileSync(join(project, file), text);
  const args = [join(ROOT, 'script.sh'), project, '--no-config', '--no-runtime-check', '--default-source-ghsa',
    '--data-dir', join(ROOT, 'data'), '--max-feed-age', '0', '--export-json', report];
  return new Promise((resolve, reject) => {
    execFile(bash, args, { maxBuffer: 1 << 28 }, (error, stdout, stderr) => {
      if (error && error.code !== 1) reject(new Error(`${file}: exit ${error.code}\n${stderr}`));
      else resolve(JSON.parse(readFileSync(report, 'utf8')).vulnerabilities);
    });
  });
}

const cases = [];
let failures = 0;
async function compare(label, file, text) {
  const lock = parseLockfile(text);
  const line = (pin, severity, advisories) =>
    `${pin} ${severity} ${advisories.map(({ ghsa, fix }) => `${ghsa}<${fix || '-'}`).sort().join(' ')}`;
  const mine = scan(lock, feeds[lock.ecosystem]).map((found) =>
    line(`${found.name}@${found.version}`, found.severity, found.advisories));
  const theirs = [...new Set((await cli(file, text)).map((found) => line(found.package, found.severity, found.advisories)))];
  const missing = theirs.filter((found) => !mine.includes(found));
  const extra = mine.filter((found) => !theirs.includes(found));
  if (missing.length || extra.length) failures++;
  console.log(`${missing.length || extra.length ? 'FAIL' : 'ok  '} ${label}: ${lock.packages.length} packages, ${theirs.length} findings`);
  for (const found of missing.slice(0, 5)) console.log(`     only script.sh: ${found.slice(0, 160)}`);
  for (const found of extra.slice(0, 5)) console.log(`     only the page: ${found.slice(0, 160)}`);
}

for (const [project, file] of [
  ['npm-project', 'package-lock.json'],
  ['yarn-project', 'yarn.lock'],
  ['yarn-berry-project', 'yarn.lock'],
  ['python-project', 'requirements.txt'],
  ['poetry-project', 'poetry.lock'],
  ['uv-project', 'uv.lock'],
  ['rust-project', 'Cargo.lock'],
  ['go-project', 'go.sum'],
]) {
  cases.push([project, file, readFileSync(join(ROOT, 'test-fixtures', project, file), 'utf8')]);
}

// Versions at and around the bounds of the feed's own ranges.
const nudge = (version) =>
  pick([version, version, version.replace(/\d+$/, (n) => Number(n) + 1), version.replace(/\d+$/, (n) => Math.max(0, n - 1))]);
const writers = {
  npm: ['package-lock.json', (pins) => JSON.stringify({
    lockfileVersion: 3,
    packages: Object.fromEntries(pins.map(([name, version]) => [`node_modules/${name}`, { version }])),
  }, null, 2)],
  pypi: ['requirements.txt', (pins) => pins.map(([name, version]) => `${name}==${version}`).join('\n') + '\n'],
  golang: ['go.sum', (pins) => pins.map(([name, version]) =>
    `${name.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`)} v${version} h1:AAAA=`).join('\n') + '\n'],
  cargo: ['Cargo.lock', (pins) => 'version = 4\n\n' + pins.map(([name, version]) =>
    `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`).join('\n')],
};
for (const [eco, [file, write]] of Object.entries(writers)) {
  const names = [...feeds[eco].byName.keys()];
  const pins = new Map();
  for (let tries = 0; pins.size < 400 && tries < 5000; tries++) {
    const name = pick(names);
    const bounds = pick(feeds[eco].byName.get(name)).range.match(/\d[^\s<>=]*/g);
    const version = nudge(pick(bounds));
    if (eco === 'pypi' || /^\d+\.\d+\.\d+(-[\w.-]+)?$/.test(version)) pins.set(name, version);
  }
  cases.push([`random ${eco} pins`, file, write([...pins])]);
}

await Promise.all(Array.from({ length: 4 }, async () => {
  while (cases.length) await compare(...cases.shift());
}));
rmSync(work, { recursive: true, force: true });
process.exit(failures ? 1 : 0);
