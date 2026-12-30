// The files script.sh reads, ported from src/50-ecosystems/.
// Each reader returns [name, version] pairs; no version means that the file
// names a package without saying which version is installed.

const lower = (name) => name.toLowerCase();
const pep503 = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');
const unquote = (text) => text.replace(/^["']|["']$/g, '');
const entries = (value) => Object.entries(value ?? {});
const isObject = (value) => value !== null && typeof value === 'object';

/** "name@spec" cut at the first "@" after a scope. */
function cut(spec) {
  const at = spec.indexOf('@', 1);
  return at < 0 ? [spec, ''] : [spec.slice(0, at), spec.slice(at + 1)];
}

// --- npm -------------------------------------------------------------------

function packageLock(text) {
  const lock = JSON.parse(text);
  const found = [];
  const add = (name, entry) => {
    const alias = /^npm:(.+)@([^@]+)$/.exec(entry.version ?? '');
    if (alias) found.push([alias[1], alias[2]]);
    // A git or local package without a version is no release to check.
    else if (entry.version || !/^(git|github|file)[:+]/.test(entry.resolved ?? '')) found.push([name, entry.version]);
  };
  if (lock.packages) {
    for (const [path, entry] of entries(lock.packages)) {
      const at = path.lastIndexOf('node_modules/');
      if (at >= 0 && !entry.link) add(entry.name ?? path.slice(at + 13), entry);
    }
    return found;
  }
  const walk = (dependencies) => {
    for (const [name, entry] of entries(dependencies)) {
      add(name, entry);
      walk(entry.dependencies);
    }
  };
  walk(lock.dependencies);
  return found;
}

const LOCAL = /^(workspace|file|link|npm|portal|patch|exec):|^0\.0\.0-use\.local$/;

function yarnLock(text) {
  const found = [];
  if (/^\s*\{/.test(text)) {
    // Yarn 6 writes JSON.
    for (const [, { resolution }] of entries(JSON.parse(text).entries)) {
      const [name, source] = cut(resolution?.resolution ?? '');
      if (name && !LOCAL.test(source.replace(/^npm:/, ''))) found.push([name, resolution.version]);
    }
    return found;
  }
  let name = null;
  let version = '';
  let indent = null;
  const flush = () => {
    if (name && !LOCAL.test(version)) found.push([name, version]);
    [name, version, indent] = [null, '', null];
  };
  for (const line of text.split('\n')) {
    if (/^[^\s#].*:$|^\? /.test(line)) {
      flush();
      const spec = line.replace(/^\? /, '').replace(/:$/, '').replaceAll('"', '').split(',')[0].trim();
      if (spec === '__metadata') continue;
      const [alias, range] = cut(spec);
      const real = range.startsWith('npm:') && range.indexOf('@', 5) > 0;
      name = range ? (real ? cut(range.slice(4))[0] : alias) : null;
    } else if (name) {
      indent ??= /^\s+(?=\S)/.exec(line)?.[0] ?? null;
      const field = /^(\s+)(version|resolution):?\s+"?([^"\s]+)/.exec(line);
      // A dependency called "version" sits deeper than the fields of the entry.
      if (!field || field[1] !== indent) continue;
      if (field[2] === 'version') version ||= field[3];
      else if (cut(field[3])[1].startsWith('npm:')) name = cut(field[3])[0];
    }
  }
  flush();
  return found;
}

function pnpmLock(text) {
  const found = [];
  let inPackages = false;
  let open = null;
  const flush = () => {
    if (open && !/(^|@)(file|link):/.test(open.key)) found.push([open.name || open.key, open.version]);
    open = null;
  };
  for (const line of text.split('\n')) {
    if (/^[a-zA-Z]/.test(line)) {
      flush();
      inPackages = line.startsWith('packages:');
    }
    if (!inPackages) continue;
    const field = open && /^    (name|version):\s*(\S.*)$/.exec(line);
    if (field) {
      open[field[1]] = unquote(field[2].trim());
      if (open.name && open.version) flush();
      continue;
    }
    if (!/^  \S.*:\s*$|^  \? /.test(line)) continue;
    flush();
    const key = unquote(line.replace(/^  \? /, '').trim().replace(/:\s*$/, '')).replace(/^\//, '');
    const bare = key.replace(/\(.*/, '');
    const old = /^(.+)\/(\d+\.\d+[^@/]*(?:_[^/]*)?)$/.exec(bare);
    const [name, version] = cut(bare);
    if (old && !/\.(tgz|tar\.gz)$/.test(bare) && !/@[a-z+]+:/.test(bare)) found.push([old[1], old[2].replace(/_.*/, '')]);
    else if (/^\d/.test(version)) found.push([name, version]);
    // A tarball or a git source: name and version follow as fields.
    else open = { key, name: /^(https?:|git\+|git:|github:)/.test(version) ? name : '', version: '' };
  }
  flush();
  return found;
}

function bunLock(text) {
  // JSON with trailing commas.
  const lock = JSON.parse(text.replace(/"(?:\\.|[^"\\])*"|,(?=\s*[}\]])/g, (part) => (part === ',' ? '' : part)));
  const found = [];
  for (const [, [spec]] of entries(lock.packages)) {
    const at = spec.lastIndexOf('@');
    const [name, source] = cut(spec);
    if (/^https?:/.test(source)) {
      const file = source.replace(/[?#].*/, '').replace(/.*\//, '').replace(/\.(tgz|tar\.gz)$/, '');
      const base = `${name.replace(/.*\//, '')}-`;
      if (file.startsWith(base) && /^\d/.test(file.slice(base.length))) found.push([name, file.slice(base.length)]);
    } else if (/^\d/.test(source)) found.push([spec.slice(0, at), spec.slice(at + 1)]);
    else if (!source) found.push([name, '']);
  }
  return found;
}

function denoLock(text) {
  const lock = JSON.parse(text);
  const npm = lock.packages?.npm ?? lock.npm?.packages ?? lock.npm;
  return entries(npm).filter(([, value]) => isObject(value)).map(([key]) => {
    const [name, version] = cut(key);
    return [name, /^\d/.test(version) ? version.replace(/_.*/, '') : ''];
  });
}

// --- Python and Rust -------------------------------------------------------

function requirements(text) {
  const found = [];
  const lines = text.replace(/^[ \t]*#.*$/gm, '').replace(/\\\n/g, '').split('\n');
  for (const line of lines) {
    const requirement = line.replace(/\s*#.*$/, '').replace(/;.*$/, '').trim();
    if (requirement.startsWith('-') || requirement.includes('://')) continue;
    const m = /^([\w.-]+)\s*(?:\[[^\]]*\])?(.*)$/.exec(requirement);
    // Only an exact pin names the installed version.
    const pin = m?.[2].split(',').map((spec) => /^\s*===?\s*([^=<>!~\s]\S*)/.exec(spec)?.[1]).find((spec) => spec && !spec.includes('*'));
    if (pin) found.push([m[1], pin]);
  }
  return found;
}

// Cargo.lock, poetry.lock, uv.lock, pdm.lock and pylock.toml share their tables.
function tomlPackages(text) {
  const found = [];
  let open = null;
  const flush = () => {
    if (open?.name && open.version && !open.local) found.push([open.name, open.version]);
    open = null;
  };
  for (const line of text.split('\n')) {
    if (/^\s*\[/.test(line)) {
      flush();
      if (/^\s*\[\[packages?\]\]\s*(#.*)?$/.test(line)) open = {};
      continue;
    }
    if (!open) continue;
    const field = /^\s*(name|version)\s*=\s*(["'])(.*?)\2/.exec(line);
    if (field) open[field[1]] = field[3];
    // uv.lock lists the project itself.
    else if (/^\s*source\s*=\s*\{.*(editable|virtual)\s*=/.test(line)) open.local = true;
  }
  flush();
  return found;
}

function pipfileLock(text) {
  const lock = JSON.parse(text);
  return [...entries(lock.default), ...entries(lock.develop)]
    .filter(([, entry]) => entry.version?.startsWith('=='))
    .map(([name, entry]) => [name, entry.version.slice(2)]);
}

// --- Go --------------------------------------------------------------------

function goSum(text) {
  const found = [];
  for (const line of text.split('\n')) {
    const [module, version, hash] = line.trim().split(/\s+/);
    if (!/^v\d/.test(version ?? '') || !hash?.startsWith('h1:') || version.endsWith('/go.mod')) continue;
    found.push([module.replace(/!(.)/g, (_, letter) => letter.toUpperCase()), version.slice(1)]);
  }
  return found;
}

function goMod(text) {
  const required = new Map();
  const replaced = new Map();
  let block = null;
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (block && line.startsWith(')')) {
      block = null;
      continue;
    }
    const opening = /^(require|replace|exclude|retract)\s*\(/.exec(line);
    if (opening) {
      block = opening[1];
      continue;
    }
    const single = /^(require|replace)\s+(.*)$/.exec(line);
    const [kind, body] = block ? [block, line] : single ? [single[1], single[2]] : [];
    if (kind === 'require') {
      const [module, version] = body.split(/\s+/);
      if (version) required.set(module, version);
    } else if (kind === 'replace' && body.includes('=>')) {
      const [before, after] = body.split('=>').map((side) => side.trim().split(/\s+/));
      replaced.set(before.join('@'), after);
    }
  }
  const found = [];
  for (const [module, version] of required) {
    const [name, actual] = replaced.get(`${module}@${version}`) ?? replaced.get(module) ?? [module, version];
    // Replaced by a local folder: what it holds is unknown.
    if (actual) found.push([name, actual.replace(/^v/, '')]);
  }
  return found;
}

// --- Ruby, PHP, JVM, .NET --------------------------------------------------

const GEM_PLATFORM = /(^|[-_])(x86_64|aarch64|arm64|universal|java|mingw|mswin|darwin|linux|freebsd)\d*([-_]|$)/;

function gemfileLock(text) {
  const found = [];
  let inGem = false;
  for (const line of text.split('\n')) {
    if (/^[A-Za-z]/.test(line)) inGem = /^GEM\s*$/.test(line);
    // Four spaces: an installed gem. Six: what that gem asks for.
    const spec = inGem && /^ {4}([^ ].*?) \(([^)]+)\)/.exec(line);
    if (!spec) continue;
    const dash = spec[2].indexOf('-');
    const native = /^\d[\dA-Za-z.]*-/.test(spec[2]) && GEM_PLATFORM.test(spec[2].slice(dash + 1));
    found.push([spec[1], native ? spec[2].slice(0, dash) : spec[2]]);
  }
  return found;
}

function composerLock(text) {
  const lock = JSON.parse(text);
  return [...(lock.packages ?? []), ...(lock['packages-dev'] ?? [])]
    .filter(({ name, version }) => name && version && !version.startsWith('dev-'))
    .map(({ name, version }) => [name, version.replace(/^v/, '')]);
}

function gradleLock(text) {
  return text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.includes('=') && !line.startsWith('#'))
    .map((line) => line.slice(0, line.indexOf('=')).split(':'))
    .filter((parts) => parts.length === 3 && parts.every(Boolean))
    .map(([group, artifact, version]) => [`${group}:${artifact}`, version]);
}

function pomXml(text) {
  const stack = [];
  const dependencies = [];
  const properties = { project: new Map(), other: new Map() };
  let current = null;
  let depth = 0;
  let write = null;
  for (const record of text.replace(/<!--[\s\S]*?-->/g, '').split('<').slice(1)) {
    const end = record.indexOf('>');
    if (/^[?!]/.test(record) || end < 0) continue;
    const tag = record.slice(0, end);
    const name = tag.replace(/^\//, '').split(/[\s/]/)[0];
    if (tag.startsWith('/')) {
      if (stack.at(-1) === name) {
        if (stack.length === depth) [current, depth] = [null, 0];
        stack.pop();
      }
      continue;
    }
    if (tag.endsWith('/')) continue;
    stack.push(name);
    write = null;
    if (stack.at(-2) === 'properties' && stack.length >= 3) {
      const own = stack.length === 3 && stack[0] === 'project';
      write = (value) => (own || !properties.other.has(name)) && properties[own ? 'project' : 'other'].set(name, value);
    }
    if (name === 'dependency' && !depth) {
      current = {};
      depth = stack.length;
      dependencies.push(current);
    } else if (depth && stack.length === depth + 1 && /^(groupId|artifactId|version)$/.test(name)) {
      const target = current;
      write = (value) => (target[name] = value);
    }
    write?.(record.slice(end + 1).trim());
  }
  const found = [];
  for (const { groupId, artifactId, version = '' } of dependencies) {
    if (!groupId || !artifactId) continue;
    const property = /^\$\{([^}]+)\}$/.exec(version)?.[1];
    const actual = property ? (properties.project.get(property) ?? properties.other.get(property) ?? '') : version;
    // A version range is not an installed version.
    if (/^[[(]|,/.test(actual)) continue;
    // No version here: a parent POM or a BOM sets it.
    found.push([`${groupId}:${artifactId}`, actual.includes('${') ? '' : actual]);
  }
  return found;
}

function nugetLock(text) {
  return entries(JSON.parse(text).dependencies)
    .flatMap(([, packages]) => entries(packages))
    .filter(([, entry]) => /^(Direct|Transitive|CentralTransitive)$/.test(entry.type) && entry.resolved)
    .map(([name, entry]) => [name, entry.resolved]);
}

function packagesConfig(text) {
  const attribute = (tag, name) => new RegExp(`\\s${name}\\s*=\\s*(["'])(.*?)\\1`).exec(tag)?.[2];
  return (text.replace(/<!--[\s\S]*?-->/g, '').match(/<package\s[^>]*>/g) ?? [])
    .map((tag) => [attribute(tag, 'id'), attribute(tag, 'version')])
    .filter(([name, version]) => name && version);
}

function depsJson(text) {
  return entries(JSON.parse(text).libraries)
    .filter(([key, entry]) => entry.type === 'package' && key.includes('/'))
    .map(([key]) => [key.slice(0, key.indexOf('/')), key.slice(key.indexOf('/') + 1)]);
}

// --- Dart, Elixir, Swift, GitHub Actions -----------------------------------

function pubspecLock(text) {
  const found = [];
  let inPackages = false;
  let open = {};
  const flush = () => {
    if (open.hosted && open.version) found.push([open.name, open.version]);
    open = {};
  };
  for (const line of text.split('\n')) {
    if (/^[A-Za-z]/.test(line)) {
      flush();
      inPackages = /^packages:\s*$/.test(line);
    } else if (inPackages) {
      const name = /^ {2}(\w+):\s*$/.exec(line);
      if (name) {
        flush();
        open.name = name[1];
      } else if (/^ {4}source:\s*hosted\s*$/.test(line)) open.hosted = true;
      else open.version ??= /^ {4}version:\s*"([^"]*)"/.exec(line)?.[1];
    }
  }
  flush();
  return found;
}

function mixLock(text) {
  return [...text.matchAll(/^\s*"[^"]+"\s*:\s*\{:hex,\s*:?"?([^",]+?)"?\s*,[^"\n]*"([^"]+)"/gm)].map(([, name, version]) => [name, version]);
}

/** https://host/o/r.git, ssh://git@host/o/r and git@host:o/r are one repository. */
function repository(url) {
  const bare = /^[A-Za-z][\w+.-]*:\/\//.test(url)
    ? url.replace(/^[^:]*:\/\//, '').replace(/^[^@/]*@/, '')
    : url.replace(/^[^@/:]*@([^:]*):/, '$1/');
  return bare.replace(/\/+$/, '').replace(/\.git$/, '').toLowerCase();
}

function packageResolved(text) {
  const lock = JSON.parse(text);
  return (lock.pins ?? lock.object?.pins ?? [])
    .filter(({ state }) => state?.version)
    .map((pin) => [repository(pin.location ?? pin.repositoryURL ?? ''), pin.state.version.replace(/^v/, '')])
    .filter(([name]) => name);
}

function workflow(text) {
  const found = [];
  for (const line of text.split('\n')) {
    const flow = /^\s*-?\s*\{(?:.*,)?\s*uses\s*:\s*(?:(["'])(.*?)\1|([^,}]*))/.exec(line);
    const plain = /^\s*-?\s*uses\s*:\s*(.*)$/.exec(line);
    if (!flow && !plain) continue;
    const value = unquote((flow ? (flow[2] ?? flow[3]) : plain[1]).replace(/\s+#.*$/, '').trim());
    const at = value.lastIndexOf('@');
    const name = value.slice(0, Math.max(at, 0));
    if (/^\.\.?\/|^docker:/.test(value) || !name.includes('/')) continue;
    const ref = value.slice(at + 1).replace(/^v(?=\d)/, '');
    // @v4 and @v4.1 move with each release, and a commit is no version number.
    found.push([name, /^\d+(\.\d+)?$|^[0-9a-f]{40}$/.test(ref) ? '' : ref]);
  }
  return found;
}

// --- Registry --------------------------------------------------------------

// ecosystem, file name (or path), reader, what such a file must contain
const FILES = [
  ['npm', /^(package-lock|npm-shrinkwrap)\.json$/, packageLock, /"(packages|dependencies|lockfileVersion)"\s*:/],
  ['npm', /^yarn\.lock$/, yarnLock, /^# yarn lockfile|^__metadata:|^\s+version:?\s|"entries"\s*:/m],
  ['npm', /^pnpm-lock\.yaml$/, pnpmLock, /^packages:|^(lockfile|shrinkwrap)Version:/m],
  ['npm', /^bun\.lock$/, bunLock, /"(packages|workspaces|lockfileVersion)"\s*:/],
  ['npm', /^deno\.lock$/, denoLock, /"version"\s*:/],
  ['cargo', /^Cargo\.lock$/, tomlPackages, /^\s*\[\[?(package|root|metadata)[\].]|^version\s*=/m],
  ['golang', /^go\.sum$/, goSum, /\sh1:/],
  ['golang', /^go\.mod$/, goMod, /^(module|require)\s/m],
  ['pypi', /^(poetry|uv|pdm)\.lock$|^pylock(\..*)?\.toml$/, tomlPackages, /^\s*\[\[?(packages?|metadata)[\].]|^(version|lock-version|package)\s*=/m],
  ['pypi', /^Pipfile\.lock$/, pipfileLock, /"(_meta|default|develop)"\s*:/],
  ['gem', /^(Gemfile\.lock|gems\.locked)$/, gemfileLock, /^(GEM|GIT|PATH|PLUGIN SOURCE|PLATFORMS|DEPENDENCIES)\s*$/m],
  ['composer', /^composer\.lock$/, composerLock, /"packages(-dev)?"\s*:/],
  ['maven', /(^|-)gradle\.lockfile$/, gradleLock, /^#|^[^<=\s]+=/m],
  ['maven', /^pom\.xml$/, pomXml, /<([\w.-]+:)?project[\s>]/],
  ['nuget', /^packages\.lock\.json$/, nugetLock, /"dependencies"\s*:/],
  ['nuget', /^packages\.config$/, packagesConfig, /<packages[\s/>]/],
  ['nuget', /\.deps\.json$/, depsJson, /"(libraries|targets|runtimeTarget)"\s*:/],
  ['pub', /^pubspec\.lock$/, pubspecLock, /^(packages|sdks):/m],
  ['hex', /^mix\.lock$/, mixLock, /%\{/],
  ['swift', /^Package\.resolved$/, packageResolved, /"(pins|object)"\s*:/],
];
// Free text: refuse what is certainly something else (a saved JSON or HTML answer).
const FREE_TEXT = /^(?!\s*[{<]|version https:\/\/git-lfs|\d{3}: )/;
const PATHS = [
  ['githubactions', /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/, workflow, FREE_TEXT],
  ['pypi', /(^|\/)(requirements([-_].*)?|.*[-_]requirements|constraints(-.*)?)\.txt$|(^|\/)requirements\/([^/]+\/)*[^/]+\.txt$/, requirements, FREE_TEXT],
];

const NAMES = { pypi: pep503, composer: lower, nuget: lower, githubactions: lower };

function find(path) {
  const base = path.slice(path.lastIndexOf('/') + 1);
  return FILES.find(([, pattern]) => pattern.test(base)) ?? PATHS.find(([, pattern]) => pattern.test(path));
}

/** Does script.sh scan a file of this name? */
export const isLockfile = (path) => find(path) !== undefined;

/** The ecosystem that a path belongs to, told before the file is read. */
export const ecosystemOf = (path) => find(path)?.[0];

/** A file name for a pasted text, from what it contains. */
function guess(text) {
  if (/^\s*\{/.test(text)) {
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      return /"lockfileVersion"/.test(text) ? 'bun.lock' : null;
    }
    if (json.entries) return 'yarn.lock';
    if (json.pins || json.object) return 'Package.resolved';
    if (json.libraries) return 'app.deps.json';
    if (json._meta || json.default) return 'Pipfile.lock';
    if (Array.isArray(json.packages)) return 'composer.lock';
    if (json.npm || json.packages?.npm || json.specifiers || json.jsr) return 'deno.lock';
    if (json.lockfileVersion && Object.values(json.packages ?? {}).some(Array.isArray)) return 'bun.lock';
    if (!json.packages && Object.values(json.dependencies ?? {}).some((framework) => Object.values(framework).some((entry) => entry?.resolved && entry.type))) return 'packages.lock.json';
    return 'package-lock.json';
  }
  return [
    [/^\s*<(?:[\s\S]*<)?packages[\s/>]/, 'packages.config'],
    [/^\s*<(?:[\s\S]*<)?project[\s>]/, 'pom.xml'],
    [/^\s*%\{/, 'mix.lock'],
    [/^\[\[packages\]\]/m, 'pylock.toml'],
    [/^\[metadata\][\s\S]*^\[\[package\]\]|^\[\[package\]\][\s\S]*(^\[(metadata|package\.dependencies)\]|pypi\.org)|^requires[-_]python\s*=/m, 'poetry.lock'],
    [/^\[\[package\]\]/m, 'Cargo.lock'],
    [/\sh1:\S+=\s*$/m, 'go.sum'],
    [/^module\s+\S+|^require\s*\(/m, 'go.mod'],
    [/^GEM\s*$/m, 'Gemfile.lock'],
    [/^(lockfile|shrinkwrap)Version:/m, 'pnpm-lock.yaml'],
    [/^# yarn lockfile|^__metadata:|^"?[^\s#].*@.*:\s*\n\s+version/m, 'yarn.lock'],
    [/^packages:\s*$/m, 'pubspec.lock'],
    [/^[^\s#:=]+:[^\s:=]+:[^\s:=]+=/m, 'gradle.lockfile'],
    [/^\s*-?\s*uses\s*:/m, '.github/workflows/workflow.yml'],
    [/^[\w.-]+\s*(\[.*\])?\s*===?/m, 'requirements.txt'],
  ].find(([pattern]) => pattern.test(text))?.[1] ?? null;
}

/**
 * Read a file: {ecosystem, file, packages: [{name, version}], unversioned}.
 * Without a path, the content tells the format. Null when it is not a lockfile.
 */
export function parseLockfile(content, path = null) {
  const text = content.replace(/^\ufeff/, '').replace(/\r\n?/g, '\n');
  const file = path ?? guess(text);
  const format = file && find(file);
  if (!format) return null;
  const [ecosystem, , read, shape] = format;
  let pairs = [];
  // A blank lockfile is how some projects start; anything else must look right.
  if (text.trim()) {
    if (!shape.test(text)) return null;
    try {
      pairs = read(text);
    } catch {
      return null;
    }
  }
  const canonical = NAMES[ecosystem] ?? ((name) => name);
  const seen = new Map();
  const unversioned = new Set();
  for (const [name, version] of pairs) {
    if (version) seen.set(`${canonical(name)}@${version}`, { name: canonical(name), version });
    else unversioned.add(name);
  }
  return { ecosystem, file, packages: [...seen.values()], unversioned: unversioned.size };
}
