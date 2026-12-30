import { canPick, dropped, pick, readFolder, readList } from './folder.js';
import { byEcosystem, readProject, scanFiles } from './project.js';
import { SAMPLES } from './samples.js';
import { ecosystemOf, FEEDS, isLockfile, parseFeed, parseLockfile, SEVERITIES } from './scanner.js';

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
// A stalled download becomes an error that offers to try again.
const FEED_TIMEOUT = 60_000;

/** The feed script.sh loads too, downloaded once per ecosystem. */
function loadFeed(ecosystem) {
  if (!feeds.has(ecosystem)) {
    const feed = fetch(FEED_URL + FEEDS[ecosystem], { signal: AbortSignal.timeout(FEED_TIMEOUT) }).then(async (response) => {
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
const drop = $('.yours');
const single = $('.single');
const project = $('.project');
const input = $('#lockfile');
const status = $('#status');

const columnOf = (id) => $(`.eco[data-eco="${id}"]`, scanner);
const nameOf = (id) => $('.spine b', columnOf(id)).textContent;

function closeSheets() {
  for (const column of $$('.eco', scanner)) {
    column.classList.remove('open', 'settled');
    $('.sheet', column)?.remove();
  }
}

/** Open a column on a fresh sheet; the same column keeps its place. */
function openSheet(id) {
  const column = columnOf(id);
  const same = column.classList.contains('open');
  closeSheets();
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
  loading = false;
  single.hidden = false;
  project.hidden = true;
  scanner.classList.remove('whole', 'looking', 'asking');
  for (const column of $$('.eco', scanner)) {
    column.classList.remove('absent', 'found');
    $('.count', column)?.remove();
    $('.spine', column).removeAttribute('aria-label');
  }
}

// --- A whole folder --------------------------------------------------------

// The folder on screen: {name, results: Map(ecosystem -> result)}.
let opened = null;
// While a folder is read, the columns have nothing to show yet.
let loading = false;

const leaveButton = (text) =>
  button(text, () => {
    showSingle();
    useSample('npm');
    $('#folder').focus();
  });

/** Put a title and its content in place of the text area. */
function showPanel(title, ...content) {
  showSingle();
  closeSheets();
  single.hidden = true;
  project.hidden = false;
  const heading = element('h2', title);
  heading.tabIndex = -1;
  project.replaceChildren(heading, ...content);
  heading.focus({ preventScroll: true });
  // On a narrow screen the panel may be far above the column in view.
  drop.scrollIntoView({ block: 'nearest' });
}

/**
 * A panel that waits: the steps, the one under way, and a way out. The columns
 * go pale, and each takes its colour back when one of its lockfiles is found.
 */
function showLoading(title, labels) {
  const bar = element('div', null, 'bar');
  bar.setAttribute('role', 'progressbar');
  const list = element('ol', null, 'steps');
  const rows = labels.map((label) => {
    const row = element('li');
    row.append(element('b', label), element('span'));
    return row;
  });
  list.append(...rows);
  showPanel(title, bar, list, actions(leaveButton('Cancel')));
  scanner.classList.add('looking');
  loading = true;
  let current = -1;
  return (index, detail = '') => {
    $('span', rows[index]).textContent = detail;
    if (index === current) return;
    current = index;
    rows.forEach((row, i) => {
      row.classList.toggle('done', i < index);
      if (i === index) row.setAttribute('aria-current', 'step');
      else row.removeAttribute('aria-current');
    });
    bar.setAttribute('aria-label', labels[index]);
    status.textContent = `${title}: ${labels[index]}.`;
  };
}

async function scanFolder(name, read) {
  const step = showLoading(name, ['Find the lockfiles', 'Get the advisories', 'Compare the versions']);
  const current = run;
  const stopped = () => current !== run;
  step(0);

  const { files, unread, copies } = await read({
    stopped,
    progress({ folders, found, added }) {
      if (stopped()) return;
      step(0, `${folders ? `${plural(folders, 'folder')} opened, ` : ''}${plural(found, 'project file')} found`);
      for (const id of new Set(added.map(ecosystemOf).filter(Boolean))) {
        columnOf(id).classList.add('found');
        // Downloaded while the search goes on; a failure is dealt with below.
        loadFeed(id).catch(() => {});
      }
    },
  });
  if (stopped()) return;
  const { lockfiles, gaps } = readProject(files);
  for (const path of unread) gaps.push({ path, reason: 'could not be opened' });
  const groups = byEcosystem(lockfiles);
  const waiting = new Set(groups.keys());
  const say = () => step(1, `Waiting for ${[...waiting].map(nameOf).join(', ')}`);
  if (waiting.size) say();
  const loaded = await Promise.all(
    [...groups].map(async ([id, list]) => {
      const feed = await loadFeed(id).catch(() => null);
      waiting.delete(id);
      if (waiting.size && !stopped()) say();
      return [id, list, feed];
    }),
  );
  if (stopped()) return;
  step(2);
  const results = new Map();
  for (const [id, list, feed] of loaded) {
    if (feed) results.set(id, { list, feed, ...scanFiles(list, feed) });
    else {
      for (const { file } of list) gaps.unshift({ path: file, reason: 'was not checked: the advisories did not download' });
      results.set(id, { list, failed: true });
    }
  }
  opened = { name, results };
  loading = false;
  scanner.classList.remove('looking');
  showProject(gaps, copies, () => scanFolder(name, read));
}

/** How many findings of each severity: "3 critical", "20 high". */
function tally(findings) {
  const list = element('ul', null, 'tally');
  for (const severity of SEVERITIES) {
    const count = findings.filter((found) => found.severity === severity).length;
    if (count) list.append(element('li', `${count.toLocaleString('en-US')} ${severity}`, severity));
  }
  return list;
}

function showProject(gaps, copies, again) {
  const summary = element('p', null, 'verdict');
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
        const verdict = failed ? 'not checked' : count ? `${count.toLocaleString('en-US')} of ${packages.length.toLocaleString('en-US')} vulnerable` : packages.length ? `${plural(packages.length, 'package')}, none vulnerable` : 'no version to check';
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
  if (copies.length) {
    const list = element('ul');
    for (const path of copies) {
      const row = element('li');
      row.append(element('code', path));
      list.append(row);
    }
    const skipped = element('details');
    skipped.append(
      element('summary', `${plural(copies.length, 'worktree folder')} skipped`),
      element('p', 'Other checkouts of the same repository. Open one on its own to check it.'),
      list,
    );
    report.append(skipped);
  }
  if (!lockfiles.length) {
    report.append(element('p', 'Installed packages and caches, such as node_modules and vendor, are skipped. The table below lists every file the page looks for.'));
  }
  const buttons = [button('Open another folder', openFolder), leaveButton('Back to one file')];
  if (all.some(({ failed }) => failed)) buttons.unshift(button('Try again', again));
  const found = all.flatMap(({ findings }) => findings ?? []);
  project.replaceChildren($('h2', project), summary, ...(found.length ? [tally(found)] : []), report, actions(...buttons));
  $('h2', project).focus({ preventScroll: true });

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
// A phone has no file manager to drag from, and no node_modules either.
const canDrop = matchMedia('(any-pointer: fine)').matches;

async function openFolder() {
  if (!canPick) {
    if (canDrop) askForDrop();
    else useDialog();
    return;
  }
  let root;
  try {
    root = await pick();
  } catch {
    askForDrop('The browser did not open this folder.');
    return;
  }
  if (root) scanFolder(root.name, (options) => readFolder(root, options));
}

/**
 * Without showDirectoryPicker (Brave, Firefox, Safari), the dialog lists every
 * file of the folder before the page gets a say: minutes with node_modules.
 * A dropped folder is read one level at a time instead, as everywhere else.
 */
function askForDrop(problem) {
  const target = element('div', null, 'target');
  const icon = element('img');
  icon.src = 'folder.svg';
  icon.alt = '';
  target.append(
    icon,
    element('p', 'Drag it here from your file manager', 'verdict'),
    element('p', 'Only lockfiles and package.json files are read. node_modules is never opened.'),
  );
  showPanel(
    'Drop your folder',
    ...(problem ? [element('p', problem, 'problem')] : []),
    target,
    element('p', 'The dialog of this browser goes through every file first, node_modules included. Keep it for small folders.', 'detail'),
    actions(button('Use the dialog anyway', useDialog), leaveButton('Back to one file')),
  );
  scanner.classList.add('asking');
  status.textContent = [problem, 'Drop your folder on the page.'].filter(Boolean).join(' ');
}

let dialog = null;

function useDialog() {
  const step = showLoading('Open a folder', ['Wait for the browser']);
  step(0, `It lists every file of the folder you choose.${canDrop ? ' If this takes too long, cancel and drop the folder here.' : ''}`);
  dialog = run;
  folderInput.value = '';
  folderInput.click();
}

folderInput.addEventListener('change', () => {
  // The visitor may have moved on while the browser was listing.
  if (dialog !== run) return;
  const list = folderInput.files;
  if (list.length) scanFolder(list[0].webkitRelativePath.split('/')[0], (options) => readList(list, options));
  else askForDrop('This folder is empty.');
});
folderInput.addEventListener('cancel', () => {
  if (dialog !== run) return;
  if (canDrop) askForDrop();
  else {
    showSingle();
    useSample('npm');
  }
});

// --- Controls --------------------------------------------------------------

scanner.addEventListener('click', (event) => {
  const spine = event.target.closest('.spine');
  if (!spine) return;
  const id = spine.parentElement.dataset.eco;
  if (opened) {
    showEcosystem(id);
    status.textContent = $('.sheet', columnOf(id)).children[1].textContent;
  } else if (!loading) {
    showSingle();
    useSample(id);
  }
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

// Files dropped beside the panel would make the browser leave the page.
const holdsFiles = (event) => event.dataTransfer.types.includes('Files');
document.addEventListener('dragover', (event) => {
  if (!holdsFiles(event)) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = 'copy';
  drop.classList.add('over');
});
document.addEventListener('dragleave', (event) => {
  if (!event.relatedTarget) drop.classList.remove('over');
});
document.addEventListener('drop', (event) => {
  if (!holdsFiles(event)) return;
  event.preventDefault();
  drop.classList.remove('over');
  drop.scrollIntoView({ block: 'nearest' });
  const nodes = dropped(event.dataTransfer);
  if (nodes.length === 1 && nodes[0].folder) scanFolder(nodes[0].name, (options) => readFolder(nodes[0], options));
  else if (nodes.length > 1) {
    const root = { name: `${nodes.length} items`, list: async () => nodes };
    scanFolder(root.name, (options) => readFolder(root, options));
  } else readFile(event.dataTransfer.files[0]);
});

if (!canPick && canDrop) $('#hint').textContent = 'Drop its folder here, paste one lockfile, or click a column for a sample.';
if (!canPick) $('#privacy').append(' Your browser may call opening a folder an upload: the files stay on your machine.');
useSample('npm');
