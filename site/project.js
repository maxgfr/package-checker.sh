// A whole folder: which files count, what they hold, and what could not be read.
// The rules are those of script.sh (src/90-main.sh and 50-ecosystems/01-registry.sh).
import { ECOSYSTEMS, isLockfile, parseLockfile, scan } from './scanner.js';

const SKIPPED = [
  'node_modules', '.yarn', '.git', 'vendor', '.Trash', '.cache', '.npm', '.pnpm-store', '.cargo/registry', '.rustup',
  '.gradle', '.m2', 'site-packages', '__pycache__', '.next', '.nuxt', 'Pods', 'DerivedData',
];

/** Installed packages, caches and build output: never opened. */
export const isSkipped = (path) => SKIPPED.some((name) => path === name || path.endsWith(`/${name}`));

/** Checkouts that coding agents make of the same repository: not opened, but named in the report. */
export const isCopy = (path) => path === '.claude/worktrees' || path.endsWith('/.claude/worktrees');

const base = (path) => path.slice(path.lastIndexOf('/') + 1);
const folder = (path) => path.slice(0, Math.max(path.lastIndexOf('/'), 0));

/** Files worth reading: lockfiles, and those that say one is missing. */
export const isWanted = (path) => isLockfile(path) || ['package.json', 'bun.lockb'].includes(base(path));

/** files: [{path, text}] -> {lockfiles, gaps: [{path, reason}]} */
export function readProject(files) {
  const lockfiles = [];
  const gaps = [];
  for (const { path, text } of files) {
    if (!isLockfile(path)) continue;
    const lockfile = text === null ? null : parseLockfile(text, path);
    if (!lockfile) gaps.push({ path, reason: 'could not be read' });
    else lockfiles.push(lockfile);
  }
  const filled = new Set(lockfiles.filter(({ packages }) => packages.length).map(({ file }) => file));
  const inside = (directory, name) => (directory ? `${directory}/${name}` : name);

  // go.sum lists more than the go.mod beside it.
  const kept = lockfiles.filter(({ file }) => base(file) !== 'go.mod' || !filled.has(inside(folder(file), 'go.sum')));

  const locked = new Set(kept.filter(({ ecosystem, file }) => ecosystem === 'npm' && filled.has(file)).map(({ file }) => folder(file)));
  for (const { path, text } of files) {
    const directory = folder(path);
    if (base(path) === 'bun.lockb' && !filled.has(inside(directory, 'bun.lock'))) {
      gaps.push({ path, reason: 'is binary: the command line reads it with bun' });
      locked.add(directory);
    }
  }
  for (const { path, text } of files) {
    if (base(path) !== 'package.json' || !hasDependencies(text)) continue;
    // A workspace is covered by the lockfile of a folder above.
    let directory = folder(path);
    while (directory && !locked.has(directory)) directory = folder(directory);
    if (!locked.has(directory)) gaps.push({ path, reason: 'has no lockfile, so the installed versions are unknown' });
  }
  for (const { file, unversioned, ecosystem } of kept) {
    if (!unversioned) continue;
    const what = `${unversioned} ${unversioned === 1 ? 'entry' : 'entries'} without an exact version`;
    gaps.push({ path: file, reason: ecosystem === 'githubactions' ? `has ${what}, such as @v4 or a commit` : `has ${what}` });
  }
  return { lockfiles: kept, gaps };
}

function hasDependencies(text) {
  try {
    const { dependencies, devDependencies, optionalDependencies } = JSON.parse(text);
    return Object.keys({ ...dependencies, ...devDependencies, ...optionalDependencies }).length > 0;
  } catch {
    return false;
  }
}

/** The lockfiles of each ecosystem present, in the order of the page. */
export function byEcosystem(lockfiles) {
  return new Map(ECOSYSTEMS.map((id) => [id, lockfiles.filter(({ ecosystem }) => ecosystem === id)]).filter(([, list]) => list.length));
}

/** One finding per package and version, with the files that hold it. */
export function scanFiles(lockfiles, feed) {
  const held = new Map();
  for (const { file, packages } of lockfiles) {
    for (const { name, version } of packages) {
      const key = `${name}@${version}`;
      if (!held.has(key)) held.set(key, { name, version, files: [] });
      held.get(key).files.push(file);
    }
  }
  const findings = scan({ ecosystem: lockfiles[0].ecosystem, packages: [...held.values()] }, feed);
  return {
    total: held.size,
    findings: findings.map((found) => ({ ...found, files: held.get(`${found.name}@${found.version}`).files })),
  };
}
