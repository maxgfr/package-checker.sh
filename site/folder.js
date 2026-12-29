// Read a local folder: only its lockfiles are opened, and nothing leaves the page.
import { isSkipped, isWanted } from './project.js';

const AT_ONCE = 24;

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

export const canPick = 'showDirectoryPicker' in window;

/** Ask for a folder; null when the visitor closes the dialog. */
export async function pick() {
  try {
    return fromHandle(await window.showDirectoryPicker({ id: 'repository' }));
  } catch (error) {
    if (error.name === 'AbortError') return null;
    throw error;
  }
}

/** Every file worth reading below a folder: {files: [{path, text}], unread: [path]}. */
export async function readFolder(root, { stopped, progress }) {
  const wanted = [];
  const unread = [];
  let queue = [{ node: root, path: '' }];
  while (queue.length && !stopped()) {
    const listed = await Promise.all(
      queue.splice(0, AT_ONCE).map(async ({ node, path }) => {
        try {
          return (await node.list()).map((child) => ({ node: child, path: path ? `${path}/${child.name}` : child.name }));
        } catch {
          unread.push(path || root.name);
          return [];
        }
      }),
    );
    for (const child of listed.flat()) {
      if (child.node.folder) {
        if (!isSkipped(child.path)) queue.push(child);
      } else if (isWanted(child.path)) wanted.push(child);
    }
    progress(wanted.length);
  }
  return { files: await readAll(wanted.map(({ node, path }) => ({ path, file: node.file })), stopped), unread };
}

/** The same for browsers that hand over the whole list of files. */
export async function readList(list, { stopped }) {
  const inside = [...list].map((file) => ({ path: file.webkitRelativePath.replace(/^[^/]+\//, ''), file: async () => file }));
  const wanted = inside.filter(({ path }) => {
    const parts = path.split('/');
    return isWanted(path) && !parts.some((_, i) => i && isSkipped(parts.slice(0, i).join('/')));
  });
  return { files: await readAll(wanted, stopped), unread: [] };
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
