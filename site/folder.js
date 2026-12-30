// Read a local folder: only its lockfiles are opened, and nothing leaves the page.
import { isCopy, isSkipped, isWanted } from './project.js';

const AT_ONCE = 24;
// Files of a list looked at before the page gets a turn to draw.
const SLICE = 5000;

const fromHandle = (handle) => ({
  name: handle.name,
  folder: handle.kind === 'directory',
  async list() {
    const nodes = [];
    for await (const child of handle.values()) nodes.push(fromHandle(child));
    return nodes;
  },
  file: () => handle.getFile(),
});

const fromEntry = (entry) => ({
  name: entry.name,
  folder: entry.isDirectory,
  async list() {
    const reader = entry.createReader();
    const nodes = [];
    // A reader hands out its entries a hundred at a time.
    for (;;) {
      const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
      if (!batch.length) return nodes;
      nodes.push(...batch.map(fromEntry));
    }
  },
  file: () => new Promise((resolve, reject) => entry.file(resolve, reject)),
});

/** What was dropped on the page: one node per file or folder. */
export const dropped = (transfer) =>
  [...transfer.items].map((item) => item.webkitGetAsEntry?.()).filter(Boolean).map(fromEntry);

export const canPick = 'showDirectoryPicker' in globalThis;

/** Ask for a folder; null when the visitor closes the dialog. */
export async function pick() {
  try {
    return fromHandle(await window.showDirectoryPicker({ id: 'repository' }));
  } catch (error) {
    if (error.name === 'AbortError') return null;
    throw error;
  }
}

/** Every file worth reading below a folder: {files: [{path, text}], unread: [path], copies: [path]}. */
export async function readFolder(root, { stopped, progress }) {
  const wanted = [];
  const unread = [];
  const copies = [];
  let folders = 0;
  const queue = [{ node: root, path: '' }];
  while (queue.length && !stopped()) {
    const batch = queue.splice(0, AT_ONCE);
    const listed = await Promise.all(
      batch.map(async ({ node, path }) => {
        try {
          return (await node.list()).map((child) => ({ node: child, path: path ? `${path}/${child.name}` : child.name }));
        } catch {
          unread.push(path || root.name);
          return [];
        }
      }),
    );
    const added = [];
    for (const child of listed.flat()) {
      if (child.node.folder) {
        if (isCopy(child.path)) copies.push(child.path);
        else if (!isSkipped(child.path)) queue.push(child);
      } else if (isWanted(child.path)) {
        wanted.push(child);
        added.push(child.path);
      }
    }
    folders += batch.length;
    progress({ folders, found: wanted.length, added });
  }
  return { files: await readAll(wanted.map(({ node, path }) => ({ path, file: node.file })), stopped), unread, copies };
}

/** The same for browsers that hand over the whole list of files, installed packages included. */
export async function readList(list, { stopped, progress }) {
  const wanted = [];
  const copies = new Set();
  for (let i = 0; i < list.length && !stopped(); i++) {
    if (i && i % SLICE === 0) await new Promise((resolve) => setTimeout(resolve));
    const file = list[i];
    const path = file.webkitRelativePath.replace(/^[^/]+\//, '');
    if (!isWanted(path)) continue;
    const parts = path.split('/');
    const above = parts.slice(1).map((_, depth) => parts.slice(0, depth + 1).join('/'));
    if (above.some(isSkipped)) continue;
    const copy = above.find(isCopy);
    if (copy) copies.add(copy);
    else wanted.push({ path, file: async () => file });
  }
  progress({ found: wanted.length, added: wanted.map(({ path }) => path) });
  return { files: await readAll(wanted, stopped), unread: [], copies: [...copies] };
}

async function readAll(wanted, stopped) {
  const files = [];
  for (let i = 0; i < wanted.length && !stopped(); i += AT_ONCE) {
    files.push(
      ...(await Promise.all(
        wanted.slice(i, i + AT_ONCE).map(async ({ path, file }) => {
          try {
            return { path, text: await (await file()).text() };
          } catch {
            return { path, text: null };
          }
        }),
      )),
    );
  }
  return files.sort((a, b) => (a.path < b.path ? -1 : 1));
}
