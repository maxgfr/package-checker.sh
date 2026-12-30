// Compare the page's scanner with script.sh: on the samples, on the fixtures
// one by one and as a folder, on random pins of packages the feeds name, and on
// the version pairs of test-version-compare.sh. Needs Bash 4+.
// Usage: node site/test-scanner.mjs [seed]
import { execFile } from 'node:child_process';
import { cpSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFolder, readList } from './folder.js';
import { byEcosystem, isSkipped, isWanted, readProject, scanFiles } from './project.js';
import { SAMPLES } from './samples.js';
import { compareVersions, ECOSYSTEMS, FEEDS, parseFeed, parseLockfile, scan } from './scanner.js';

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
let failures = 0;

function cli(project) {
  const report = join(work, `report-${++scans}.json`);
  const args = [join(ROOT, 'script.sh'), project, '--no-config', '--no-runtime-check', '--only-lockfiles', '--default-source-ghsa',
    '--data-dir', join(ROOT, 'data'), '--max-feed-age', '0', '--export-json', report];
  return new Promise((resolve, reject) => {
    execFile(bash, args, { maxBuffer: 1 << 28 }, (error, stdout, stderr) => {
      // 3: something could not be read, which the page reports too.
      if (error && ![1, 3].includes(error.code)) reject(new Error(`${project}: exit ${error.code}\n${stderr}`));
      else resolve(JSON.parse(readFileSync(report, 'utf8')).vulnerabilities);
    });
  });
}

const line = (pin, severity, advisories) =>
  `${pin} ${severity} ${advisories.map(({ ghsa, fix }) => `${ghsa}<${fix || '-'}`).sort().join(' ')}`;

function report(label, mine, theirs, detail) {
  const missing = theirs.filter((found) => !mine.includes(found));
  const extra = mine.filter((found) => !theirs.includes(found));
  const failed = missing.length || extra.length;
  if (failed) failures++;
  console.log(`${failed ? 'FAIL' : 'ok  '} ${label}: ${detail}, ${theirs.length} findings`);
  for (const found of missing.slice(0, 5)) console.log(`     only script.sh: ${found.slice(0, 160)}`);
  for (const found of extra.slice(0, 5)) console.log(`     only the page: ${found.slice(0, 160)}`);
}

async function compare(label, file, text) {
  const project = join(work, `project-${++scans}`);
  mkdirSync(dirname(join(project, file)), { recursive: true });
  writeFileSync(join(project, file), text);
  const lock = parseLockfile(text, file);
  // Pasted without its name, the file must read the same.
  const pasted = parseLockfile(text);
  if (JSON.stringify(pasted?.packages) !== JSON.stringify(lock.packages) || pasted.ecosystem !== lock.ecosystem) {
    failures++;
    console.log(`FAIL ${label}: read as ${pasted?.file} when pasted`);
  }
  const mine = scan(lock, feeds[lock.ecosystem]).map((found) => line(`${found.name}@${found.version}`, found.severity, found.advisories));
  const theirs = [...new Set((await cli(project)).map((found) => line(found.package, found.severity, found.advisories)))];
  report(label, mine, theirs, `${lock.packages.length} packages`);
  return { packages: lock.packages.length, findings: mine.length };
}

async function sample(eco) {
  const { file, text } = SAMPLES[eco];
  const { packages, findings } = await compare(`sample ${eco}`, file, text);
  if (findings && findings < packages) return;
  failures++;
  console.log(`FAIL sample ${eco}: it must hold vulnerable packages and safe ones`);
}

/** Read a folder as the page does. */
function walk(root) {
  const files = [];
  const visit = (directory) => {
    for (const name of readdirSync(directory)) {
      const path = join(directory, name);
      const inside = relative(root, path);
      if (statSync(path).isDirectory()) {
        if (!isSkipped(inside)) visit(path);
      } else if (isWanted(inside)) files.push({ path: inside, text: readFileSync(path, 'utf8') });
    }
  };
  visit(root);
  return files;
}

async function folder(label, root, expectedGaps) {
  const { lockfiles, gaps } = readProject(walk(root));
  const unread = gaps.map(({ path }) => path).sort();
  if (expectedGaps && unread.join() !== expectedGaps.join()) {
    failures++;
    console.log(`FAIL ${label}: gaps in ${unread.join(', ')}`);
  }
  const mine = [];
  for (const [eco, list] of byEcosystem(lockfiles)) {
    for (const found of scanFiles(list, feeds[eco]).findings) {
      for (const file of found.files) mine.push(`${file} ${line(`${found.name}@${found.version}`, found.severity, found.advisories)}`);
    }
  }
  // Only bun can read a bun.lockb: the page says that it did not.
  const theirs = [...new Set((await cli(root)).filter(({ file }) => !file.endsWith('bun.lockb')).map((found) =>
    `${relative(root, found.file)} ${line(found.package, found.severity, found.advisories)}`))];
  report(label, mine, theirs, `${lockfiles.length} files, ${gaps.length} gaps`);
}

const cases = ECOSYSTEMS.map((eco) => () => sample(eco));

const FIXTURES = join(ROOT, 'test-fixtures');
for (const { path, text } of walk(FIXTURES)) {
  if (!/(package\.json|bun\.lockb)$/.test(path)) cases.push(() => compare(path, path.slice(path.indexOf('/') + 1), text));
}
cases.push(() => folder('every fixture as one folder', FIXTURES));

// What must not be opened, and what a lockfile above or beside covers.
const tree = join(work, 'tree');
for (const [from, to] of [
  ['npm-project/package-lock.json', 'package-lock.json'],
  ['npm-project/package.json', 'packages/app/package.json'],
  ['yarn-project/yarn.lock', 'node_modules/thing/yarn.lock'],
  ['ruby-project/Gemfile.lock', 'vendor/Gemfile.lock'],
  ['python-project/requirements.txt', 'api/requirements/prod.txt'],
  ['python-project/requirements.txt', 'api/requirements-dev.txt'],
  ['go-project/go.mod', 'go/go.mod'],
  ['go-project/go.sum', 'go/go.sum'],
  ['go-project/go.mod', 'alone/go.mod'],
  ['actions-project/.github/workflows/ci.yml', '.github/workflows/ci.yml'],
]) {
  mkdirSync(dirname(join(tree, to)), { recursive: true });
  cpSync(join(FIXTURES, from), join(tree, to));
}
writeFileSync(join(tree, 'yarn.lock'), '<html>Not found</html>');
cases.push(() => folder('a folder with skipped parts', tree, ['.github/workflows/ci.yml', 'yarn.lock']));

// What the page opens in a folder, whichever way the browser hands it over.
const layout = [
  'package.json', 'pnpm-lock.yaml', 'src/index.ts', 'node_modules/a/package.json', 'packages/app/package.json',
  'packages/app/node_modules/b/yarn.lock', '.claude/worktrees/one/pnpm-lock.yaml', 'inner/.claude/worktrees/two/yarn.lock',
];
const opened = [];
const nodeAt = (path) => ({
  name: path.slice(path.lastIndexOf('/') + 1),
  folder: !layout.includes(path),
  async list() {
    opened.push(path);
    const inside = path ? `${path}/` : '';
    const names = new Set(layout.filter((file) => file.startsWith(inside)).map((file) => file.slice(inside.length).split('/')[0]));
    return [...names].map((name) => nodeAt(inside + name));
  },
  file: async () => ({ text: async () => path }),
});
const options = { stopped: () => false, progress() {} };
const listed = layout.map((path) => ({ webkitRelativePath: `root/${path}`, text: async () => path }));
for (const [label, { files, copies }] of [
  ['walked', await readFolder(nodeAt(''), options)],
  ['listed by the browser', await readList(listed, options)],
]) {
  const read = files.map(({ path }) => path).join();
  const right = read === 'package.json,packages/app/package.json,pnpm-lock.yaml'
    && copies.sort().join() === '.claude/worktrees,inner/.claude/worktrees'
    && !opened.some((path) => /node_modules|worktrees/.test(path));
  if (!right) failures++;
  console.log(`${right ? 'ok  ' : 'FAIL'} a folder ${label}: read ${read}, skipped ${copies.join()}`);
}

// Versions at and around the bounds of the feed's own ranges.
const nudge = (version) =>
  pick([version, version, version.replace(/\d+$/, (n) => Number(n) + 1), version.replace(/\d+$/, (n) => Math.max(0, n - 1))]);
const json = (value) => JSON.stringify(value, null, 2);
const writers = {
  npm: ['package-lock.json', (pins) => json({
    lockfileVersion: 3,
    packages: Object.fromEntries(pins.map(([name, version]) => [`node_modules/${name}`, { version }])),
  })],
  pypi: ['requirements.txt', (pins) => pins.map(([name, version]) => `${name}==${version}`).join('\n') + '\n'],
  golang: ['go.sum', (pins) => pins.map(([name, version]) =>
    `${name.replace(/[A-Z]/g, (c) => `!${c.toLowerCase()}`)} v${version} h1:AAAA=`).join('\n') + '\n'],
  cargo: ['Cargo.lock', (pins) => 'version = 4\n\n' + pins.map(([name, version]) =>
    `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`).join('\n')],
  gem: ['Gemfile.lock', (pins) => `GEM\n  remote: https://rubygems.org/\n  specs:\n${pins.map(([name, version]) => `    ${name} (${version})`).join('\n')}\n`],
  composer: ['composer.lock', (pins) => json({ packages: pins.map(([name, version]) => ({ name, version })), 'packages-dev': [] })],
  maven: ['gradle.lockfile', (pins) => pins.map(([name, version]) => `${name}:${version}=runtimeClasspath`).join('\n') + '\nempty=\n'],
  nuget: ['packages.lock.json', (pins) => json({
    version: 1,
    dependencies: { 'net8.0': Object.fromEntries(pins.map(([name, version]) => [name, { type: 'Direct', resolved: version }])) },
  })],
  pub: ['pubspec.lock', (pins) => `packages:\n${pins.map(([name, version]) => `  ${name}:\n    source: hosted\n    version: "${version}"`).join('\n')}\n`],
  hex: ['mix.lock', (pins) => `%{\n${pins.map(([name, version]) => `  "${name}": {:hex, :${name}, "${version}", "00", [:mix], [], "hexpm", "00"},`).join('\n')}\n}\n`],
  swift: ['Package.resolved', (pins) => json({
    pins: pins.map(([name, version]) => ({ location: `https://${name}.git`, state: { version } })),
    version: 2,
  })],
  githubactions: ['.github/workflows/ci.yml', (pins) => `on: push\njobs:\n  a:\n    steps:\n${pins.map(([name, version]) => `      - uses: ${name}@v${version}`).join('\n')}\n`],
};
const PLAIN = /^\d+\.\d+\.\d+(-[\w.-]+)?$/;
for (const [eco, [file, write]] of Object.entries(writers)) {
  const names = [...feeds[eco].byName.keys()];
  const pins = new Map();
  for (let tries = 0; pins.size < 400 && tries < 5000; tries++) {
    const name = pick(names);
    const bounds = pick(feeds[eco].byName.get(name)).range.match(/\d[^\s<>=]*/g);
    const version = nudge(pick(bounds));
    if (!['npm', 'golang', 'cargo'].includes(eco) || PLAIN.test(version)) pins.set(name, version);
  }
  cases.push(() => compare(`random ${eco} pins`, file, write([...pins])));
}

// "eco|a|b|expected" rows, both ways round.
const rows = readFileSync(join(FIXTURES, 'test-version-compare.sh'), 'utf8').matchAll(/^\s+"([a-z]+)\|([^|"]+)\|([^|"]+)\|(-?[01])"/gm);
let pairs = 0;
let wrong = 0;
for (const [, eco, a, b, expected] of rows) {
  pairs++;
  if (compareVersions(eco, a, b) === Number(expected) && compareVersions(eco, b, a) === 0 - Number(expected)) continue;
  wrong++;
  console.log(`     ${eco}: ${a} and ${b} gave ${compareVersions(eco, a, b)}, expected ${expected}`);
}
if (wrong || !pairs) failures++;
console.log(`${wrong || !pairs ? 'FAIL' : 'ok  '} ${pairs} version pairs, ${wrong} wrong`);

await Promise.all(Array.from({ length: 4 }, async () => {
  while (cases.length) await cases.shift()();
}));
rmSync(work, { recursive: true, force: true });
console.log(failures ? `${failures} failed` : 'All the same.');
process.exit(failures ? 1 : 0);
