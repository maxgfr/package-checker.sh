import { canPick, dropped, pick, readFolder, readList } from './folder.js';
import { byEcosystem, readProject, scanFiles } from './project.js';
import { SAMPLES } from './samples.js';
import { FEEDS, isLockfile, parseFeed, parseLockfile } from './scanner.js';

const FEED_URL = 'https://raw.githubusercontent.com/maxgfr/package-checker.sh/main/data/';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const plural = (count, one, many = `${one}s`) => `${count.toLocaleString('en-US')} ${count === 1 ? one : many}`;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// --- Copy buttons ----------------------------------------------------------

document.addEventListener('click', async (event) => {
  const button = event.target.closest('.command button');
  if (!button) return;
  const code = $('code', button.parentElement);
  try {
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = 'Copied';
  } catch {
    getSelection().selectAllChildren(code);
    button.textContent = 'Selected';
  }
  setTimeout(() => (button.textContent = 'Copy'), 1600);
});

// --- Advisories ------------------------------------------------------------

const feeds = new Map();

/** The feed script.sh loads too, downloaded once per ecosystem. */
function loadFeed(ecosystem) {
  if (!feeds.has(ecosystem)) {
    const feed = fetch(FEED_URL + FEEDS[ecosystem]).then(async (response) => {
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return parseFeed(await response.text());
    });
    feed.catch(() => feeds.delete(ecosystem));
    feeds.set(ecosystem, feed);
  }
  return feeds.get(ecosystem);
}

// --- Columns ---------------------------------------------------------------

const scanner = $('.scanner');
const single = $('.single');
const project = $('.project');
const input = $('#lockfile');
const status = $('#status');

const columnOf = (id) => $(`.eco[data-eco="${id}"]`, scanner);
const nameOf = (id) => $('.spine b', columnOf(id)).textContent;

/** Open a column on a fresh sheet; the same column keeps its place. */
function openSheet(id) {
  const column = columnOf(id);
  const same = column.classList.contains('open');
  for (const other of $$('.eco', scanner)) {
    other.classList.remove('open', 'settled');
    $('.sheet', other)?.remove();
  }
  column.classList.add('open');
  column.classList.toggle('settled', same);
  const sheet = element('div', null, 'sheet');
  sheet.append(element('h2', nameOf(id)));
  column.append(sheet);
  return sheet;
}

const freshness = (feed) => {
  const date = new Date(feed.date).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
  return element('p', `${plural(feed.entries, 'advisory entry', 'advisory entries')}, updated on ${date}.`);
};

function button(text, action) {
  const node = element('button', text);
  node.type = 'button';
  node.addEventListener('click', action);
  return node;
}

function actions(...buttons) {
  const node = element('div', null, 'actions');
  node.append(...buttons);
  return node;
}

function findingList(findings, showFiles) {
  const list = element('ul', null, 'findings');
  list.tabIndex = 0;
  list.setAttribute('aria-label', 'Vulnerable packages');
  list.append(...findings.map((found) => finding(found, showFiles)));
  return list;
}

function finding({ name, version, severity, advisories, fix, files }, showFiles) {
  const item = element('li');
  item.append(element('b', `${name} ${version}`), element('span', severity, `severity ${severity}`));
  item.append(element('p', fix ? `Upgrade to ${fix} or later.` : 'No fixed version for every advisory.'));
  if (showFiles) {
    const where = element('p', 'In ');
    files.slice(0, 3).forEach((file, i) => where.append(i ? ', ' : '', element('code', file)));
    if (files.length > 3) where.append(` and ${plural(files.length - 3, 'other file')}`);
    item.append(where);
  }
  const details = element('details');
  details.append(element('summary', plural(advisories.length, 'advisory', 'advisories')));
  const links = element('ul');
  for (const advisory of advisories) {
    const row = element('li');
    const link = element('a', advisory.ghsa);
    link.href = `https://github.com/advisories/${encodeURIComponent(advisory.ghsa)}`;
    row.append(link, ` ${[advisory.severity, advisory.cve].filter(Boolean).join(', ')}`);
    links.append(row);
  }
  details.append(links);
  item.append(details);
  return item;
}

// --- One file --------------------------------------------------------------

let run = 0;

async function scanText(text, name = null) {
  const current = ++run;
  const lockfile = parseLockfile(text, name && isLockfile(name) ? name : null);
  if (!lockfile) {
    const sheet = $('.eco.open .sheet', scanner) ?? openSheet('npm');
    sheet.replaceChildren(
      element('h2', 'Not a lockfile'),
      element('p', 'No format that package-checker reads was recognized here. Paste the whole file, or open a column to see what its lockfile looks like.'),
    );
    status.textContent = 'This is not a lockfile that the page reads.';
    return;
  }
  const { ecosystem, file, packages, unversioned } = lockfile;
  const sheet = openSheet(ecosystem);
  const verdict = element('p', `Checking ${plural(packages.length, 'package')}…`, 'verdict');
  sheet.append(verdict);
  const say = (message) => {
    verdict.textContent = message;
    status.textContent = message;
  };
  if (!packages.length) {
    say(`This ${file} names no package with an exact version, so nothing was checked.`);
    return;
  }
  let feed;
  try {
    feed = await loadFeed(ecosystem);
  } catch {
    if (current !== run) return;
    say('The advisories did not download, so nothing was checked.');
    sheet.append(actions(button('Try again', () => scanText(text, name))));
    return;
  }
  if (current !== run) return;
  const { findings, total } = scanFiles([lockfile], feed);
  say(
    findings.length
      ? `${findings.length} of ${plural(total, 'package')} in this ${file} ${findings.length === 1 ? 'is' : 'are'} vulnerable.`
      : `No GitHub advisory affects the ${total === 1 ? 'package' : `${total} packages`} in this ${file}.`,
  );
  sheet.append(freshness(feed));
  if (unversioned) sheet.append(element('p', `${plural(unversioned, 'entry', 'entries')} without an exact version ${unversioned === 1 ? 'was' : 'were'} not checked.`));
  if (findings.length) sheet.append(findingList(findings));
}

function useSample(id) {
  input.value = SAMPLES[id].text;
  input.scrollTop = 0;
  return scanText(input.value, SAMPLES[id].file);
}

function showSingle() {
  run++;
  opened = null;
  single.hidden = false;
  project.hidden = true;
  scanner.classList.remove('whole');
  for (const column of $$('.eco', scanner)) {
    column.classList.remove('absent');
    $('.count', column)?.remove();
    $('.spine', column).removeAttribute('aria-label');
  }
}

// --- A whole folder --------------------------------------------------------

// The folder on screen: {name, results: Map(ecosystem -> result)}.
let opened = null;

async function scanFolder(name, read) {
  showSingle();
  const current = run;
  const stopped = () => current !== run;
  single.hidden = true;
  project.hidden = false;
  const summary = element('p', 'Looking for lockfiles…', 'verdict');
  const leave = button('Back to one file', () => {
    showSingle();
    useSample('npm');
    $('#folder').focus();
  });
  project.replaceChildren(element('h2', name), summary, actions(leave));
  status.textContent = `Reading the folder ${name}.`;

  const { files, unread } = await read({
    stopped,
    progress: (count) => (summary.textContent = `Looking for lockfiles… ${count} found`),
  });
  if (stopped()) return;
  const { lockfiles, gaps } = readProject(files);
  for (const path of unread) gaps.push({ path, reason: 'could not be opened' });
  const groups = byEcosystem(lockfiles);
  if (groups.size) summary.textContent = `Checking ${plural(lockfiles.length, 'lockfile')}…`;
  const results = new Map(
    await Promise.all(
      [...groups].map(async ([id, list]) => {
        try {
          const feed = await loadFeed(id);
          return [id, { list, feed, ...scanFiles(list, feed) }];
        } catch {
          for (const { file } of list) gaps.unshift({ path: file, reason: 'was not checked: the advisories did not download' });
          return [id, { list, failed: true }];
        }
      }),
    ),
  );
  if (stopped()) return;
  opened = { name, results };
  const again = () => scanFolder(name, read);
  showProject(summary, gaps, leave, again);
}

function showProject(summary, gaps, leave, again) {
  const { name, results } = opened;
  const all = [...results.values()];
  const vulnerable = all.reduce((sum, { findings }) => sum + (findings?.length ?? 0), 0);
  const total = all.reduce((sum, result) => sum + (result.total ?? 0), 0);
  const lockfiles = all.flatMap(({ list }) => list);
  if (!lockfiles.length) summary.textContent = 'No lockfile to check in this folder.';
  else if (!total) summary.textContent = 'No package was checked.';
  else if (vulnerable) summary.textContent = `${vulnerable} of ${plural(total, 'package')} ${vulnerable === 1 ? 'is' : 'are'} vulnerable.`;
  else summary.textContent = `No GitHub advisory affects the ${total === 1 ? 'package' : plural(total, 'package')} checked.`;
  const partial = new Set(gaps.map(({ path }) => path)).size;
  if (partial) summary.textContent += ` ${plural(partial, 'file')} could not be fully checked.`;
  status.textContent = `${name}: ${summary.textContent}`;

  const report = element('div', null, 'report');
  report.tabIndex = 0;
  report.setAttribute('role', 'region');
  report.setAttribute('aria-label', 'Files of this folder');
  if (lockfiles.length) {
    const list = element('ul');
    for (const [, { list: files, findings, failed }] of results) {
      for (const { file, packages } of files) {
        const count = failed ? 0 : findings.filter((found) => found.files.includes(file)).length;
        const row = element('li');
        const verdict = failed ? 'not checked' : count ? `${count} of ${packages.length} vulnerable` : packages.length ? `${plural(packages.length, 'package')}, none vulnerable` : 'no version to check';
        row.append(element('code', file), element('span', verdict, count ? 'bad' : null));
        list.append(row);
      }
    }
    report.append(element('h3', plural(lockfiles.length, 'lockfile')), list);
  }
  if (gaps.length) {
    const list = element('ul');
    for (const { path, reason } of gaps) {
      const row = element('li');
      row.append(element('code', path), ` ${reason}`);
      list.append(row);
    }
    report.append(element('h3', 'Not checked'), list);
  }
  if (!lockfiles.length) {
    report.append(element('p', 'Installed packages and caches, such as node_modules and vendor, are skipped. The table below lists every file the page looks for.'));
  }
  const buttons = [button('Open another folder', openFolder), leave];
  if (all.some(({ failed }) => failed)) buttons.unshift(button('Try again', again));
  summary.after(report);
  $('.actions', project).replaceChildren(...buttons);

  scanner.classList.add('whole');
  for (const column of $$('.eco', scanner)) {
    const result = results.get(column.dataset.eco);
    column.classList.toggle('absent', !result);
    if (!result) continue;
    const spine = $('.spine', column);
    spine.append(element('span', result.failed ? '?' : String(result.findings.length), 'count'));
    spine.setAttribute('aria-label', `${nameOf(column.dataset.eco)}, ${result.failed ? 'not checked' : `${result.findings.length} vulnerable`}`);
  }
  // Open the column with the most to say.
  const [first] = [...results].sort(([, a], [, b]) => (b.findings?.length ?? 0) - (a.findings?.length ?? 0));
  if (first) showEcosystem(first[0]);
  else {
    for (const column of $$('.eco.open', scanner)) {
      column.classList.remove('open', 'settled');
      $('.sheet', column).remove();
    }
  }
}

function showEcosystem(id) {
  const result = opened.results.get(id);
  const sheet = openSheet(id);
  if (!result) {
    sheet.append(element('p', `No ${nameOf(id)} lockfile in ${opened.name}.`, 'verdict'));
    return;
  }
  const { list, findings, total, feed, failed } = result;
  const where = plural(list.length, 'file');
  if (failed) {
    sheet.append(element('p', `The advisories did not download, so ${where} ${list.length === 1 ? 'was' : 'were'} not checked.`, 'verdict'));
    return;
  }
  const verdict = findings.length
    ? `${findings.length} of ${plural(total, 'package')} in ${where} ${findings.length === 1 ? 'is' : 'are'} vulnerable.`
    : total
      ? `No GitHub advisory affects the ${plural(total, 'package')} in ${where}.`
      : `No package with an exact version in ${where}.`;
  sheet.append(element('p', verdict, 'verdict'), freshness(feed));
  if (findings.length) sheet.append(findingList(findings, true));
}

const folderInput = $('#folder-input');

async function openFolder() {
  if (!canPick) {
    folderInput.click();
    return;
  }
  const root = await pick();
  if (root) scanFolder(root.name, (options) => readFolder(root, options));
}

folderInput.addEventListener('change', () => {
  const list = [...folderInput.files];
  folderInput.value = '';
  if (list.length) scanFolder(list[0].webkitRelativePath.split('/')[0], (options) => readList(list, options));
});

// --- Controls --------------------------------------------------------------

scanner.addEventListener('click', (event) => {
  const spine = event.target.closest('.spine');
  if (!spine) return;
  const id = spine.parentElement.dataset.eco;
  if (opened) {
    showEcosystem(id);
    status.textContent = $('.sheet', columnOf(id)).children[1].textContent;
  } else if (project.hidden) useSample(id);
});

let typing;
input.addEventListener('input', () => {
  clearTimeout(typing);
  typing = setTimeout(() => scanText(input.value), 500);
});

$('#folder').addEventListener('click', openFolder);
const picker = $('#file');
$('#choose').addEventListener('click', () => picker.click());
async function readFile(file) {
  if (!file) return;
  showSingle();
  input.value = await file.text();
  scanText(input.value, file.name);
}
picker.addEventListener('change', () => {
  readFile(picker.files[0]);
  picker.value = '';
});

const drop = $('.yours');
drop.addEventListener('dragover', (event) => {
  event.preventDefault();
  drop.classList.add('over');
});
drop.addEventListener('dragleave', (event) => {
  if (!drop.contains(event.relatedTarget)) drop.classList.remove('over');
});
drop.addEventListener('drop', (event) => {
  event.preventDefault();
  drop.classList.remove('over');
  const nodes = dropped(event.dataTransfer);
  if (nodes.length === 1 && nodes[0].folder) scanFolder(nodes[0].name, (options) => readFolder(nodes[0], options));
  else if (nodes.length > 1) {
    const root = { name: `${nodes.length} items`, list: async () => nodes };
    scanFolder(root.name, (options) => readFolder(root, options));
  } else readFile(event.dataTransfer.files[0]);
});

if (!canPick) $('#privacy').append(' Your browser may call opening a folder an upload: the files stay on your machine.');
useSample('npm');
