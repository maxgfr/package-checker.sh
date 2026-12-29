import { FEEDS, parseFeed, parseLockfile, scan } from './scanner.js';

const FEED_URL = 'https://raw.githubusercontent.com/maxgfr/package-checker.sh/main/data/';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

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

// --- Sample files ----------------------------------------------------------

const lock = (packages) =>
  JSON.stringify(
    {
      lockfileVersion: 3,
      packages: Object.fromEntries(
        Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }]),
      ),
    },
    null,
    2,
  );
const cargo = (packages) =>
  'version = 4\n\n' +
  Object.entries(packages)
    .map(([name, version]) => `[[package]]\nname = "${name}"\nversion = "${version}"\n`)
    .join('\n');

const SAMPLES = {
  npm: lock({ axios: '1.6.0', express: '4.17.1', 'is-number': '7.0.0', lodash: '4.17.20', minimist: '1.2.5', 'object-assign': '4.1.1' }),
  pypi: 'django==3.2\njinja2==2.11.2\npillow==8.0.0\nrequests==2.25.0\nsix==1.16.0\ntyping-extensions==4.12.2\n',
  golang: [
    ['github.com/gin-gonic/gin', '1.7.0'],
    ['github.com/golang-jwt/jwt/v4', '4.5.0'],
    ['github.com/pkg/errors', '0.9.1'],
    ['golang.org/x/net', '0.7.0'],
    ['golang.org/x/text', '0.3.5'],
  ]
    .map(([name, version]) => `${name} v${version} h1:0000000000000000000000000000000000000000000=`)
    .join('\n'),
  cargo: cargo({ hyper: '0.14.10', itoa: '1.0.11', openssl: '0.10.50', time: '0.1.45', tokio: '1.18.0' }),
};

// --- Scanner ---------------------------------------------------------------

const scanner = $('.scanner');
const input = $('#lockfile');
const status = $('#status');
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

/** Open a column on a fresh sheet; the same column keeps its place. */
function openSheet(id) {
  const column = $(`.eco[data-eco="${id}"]`, scanner);
  const same = column.classList.contains('open');
  for (const other of $$('.eco', scanner)) {
    other.classList.remove('open', 'settled');
    $('.sheet', other)?.remove();
  }
  column.classList.add('open');
  column.classList.toggle('settled', same);
  const sheet = element('div', null, 'sheet');
  sheet.append(element('h2', $('.spine b', column).textContent));
  column.append(sheet);
  return sheet;
}

let run = 0;
async function scanText(text) {
  const current = ++run;
  const lockfile = parseLockfile(text);
  if (!lockfile) {
    const sheet = $('.eco.open .sheet', scanner) ?? openSheet('npm');
    sheet.replaceChildren(
      element('h2', 'No package found'),
      element('p', 'This page reads package-lock.json, yarn.lock, requirements.txt with exact versions, poetry.lock, uv.lock, go.sum and Cargo.lock. Paste the whole file, or scan another format with the command line.'),
    );
    status.textContent = 'No package found in this file.';
    return;
  }
  const sheet = openSheet(lockfile.ecosystem);
  const verdict = element('p', `Checking ${lockfile.packages.length} packages…`, 'verdict');
  sheet.append(verdict);
  let feed;
  try {
    feed = await loadFeed(lockfile.ecosystem);
  } catch {
    if (current !== run) return;
    verdict.textContent = 'The advisories did not download, so nothing was checked.';
    const retry = element('button', 'Try again');
    retry.type = 'button';
    retry.addEventListener('click', () => scanText(text));
    const actions = element('div', null, 'actions');
    actions.append(retry);
    sheet.append(actions);
    status.textContent = verdict.textContent;
    return;
  }
  if (current !== run) return;
  const findings = scan(lockfile, feed);
  const total = lockfile.packages.length;
  verdict.textContent = findings.length
    ? `${findings.length} of ${total} packages in this ${lockfile.file} ${findings.length === 1 ? 'is' : 'are'} vulnerable.`
    : `No GitHub advisory affects the ${total === 1 ? 'package' : `${total} packages`} in this ${lockfile.file}.`;
  const date = new Date(feed.date).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
  sheet.append(element('p', `${feed.entries.toLocaleString('en-US')} advisory entries, updated on ${date}.`));
  const list = element('ul', null, 'findings');
  list.tabIndex = 0;
  list.setAttribute('aria-label', 'Vulnerable packages');
  list.append(...findings.map(finding));
  if (findings.length) sheet.append(list);
  status.textContent = verdict.textContent;
}

function finding({ name, version, severity, advisories, fix }) {
  const item = element('li');
  item.append(element('b', `${name} ${version}`), element('span', severity, `severity ${severity}`));
  item.append(element('p', fix ? `Upgrade to ${fix} or later.` : 'No fixed version for every advisory.'));
  const details = element('details');
  const count = advisories.length;
  details.append(element('summary', `${count} ${count === 1 ? 'advisory' : 'advisories'}`));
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

/** The eight ecosystems this page cannot scan: say what the CLI reads. */
function describe(id) {
  run++;
  const sheet = openSheet(id);
  const row = $(`.matrix [data-eco="${id}"]`).parentElement;
  const files = element('p');
  files.append('The command line reads ', ...[...$('td', row).childNodes].map((node) => node.cloneNode(true)), '.');
  const command = element('div', null, 'command');
  const copy = element('button', 'Copy');
  copy.type = 'button';
  command.append(element('code', 'package-checker'), copy);
  sheet.append(files, element('p', 'It finds them on its own. This page only scans npm, PyPI, Go and Cargo files.'), command);
  status.textContent = `${$('h2', sheet).textContent}: command line only.`;
}

function useSample(id) {
  input.value = SAMPLES[id];
  input.scrollTop = 0;
  return scanText(input.value);
}

scanner.addEventListener('click', (event) => {
  const spine = event.target.closest('.spine');
  if (!spine) return;
  const id = spine.parentElement.dataset.eco;
  if (id in FEEDS) useSample(id);
  else describe(id);
});

$('#scan').addEventListener('click', () => scanText(input.value));
let typing;
input.addEventListener('input', () => {
  clearTimeout(typing);
  typing = setTimeout(() => scanText(input.value), 500);
});

const picker = $('#file');
$('#choose').addEventListener('click', () => picker.click());
async function readFile(file) {
  if (!file) return;
  input.value = await file.text();
  scanText(input.value);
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
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (event) => {
  event.preventDefault();
  drop.classList.remove('over');
  readFile(event.dataTransfer.files[0]);
});

useSample('npm');
