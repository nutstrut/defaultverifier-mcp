#!/usr/bin/env node
/**
 * prune-evidence-dir.mjs — OPERATOR retention tool for the x402 evidence directory (DV_X402_EVIDENCE_DIR). D59, dev only.
 *
 *   node scripts/prune-evidence-dir.mjs --dir <absolute dir> --older-than-days <N> [--apply]
 *
 * DRY RUN BY DEFAULT: without --apply nothing is deleted; the JSON summary lists what would be deleted.
 * Deletes ONLY entries that are directly inside <dir> (no recursion), whose name is exactly `<64 lowercase hex>.json` or
 * `<64 lowercase hex>.json.gz`, that are regular files according to lstat (symbolic links, directories, FIFOs, sockets and
 * devices are never touched and never followed), and whose mtime is older than N days (N: integer 1..3650).
 * <dir> itself must be an absolute path that is a real directory (a symbolic link given as <dir> is refused, so the script
 * never follows a link to some other directory). unlink() removes a directory entry and never follows a link, so a file
 * swapped for a link between the check and the delete would only remove that link inside <dir>.
 * The MCP server never writes to the evidence directory; this script is the only deleting component and runs only when the
 * operator invokes it. Output contains entry names (digests) and counts, not file contents.
 * Exit: 0 ok, 2 usage/config error, 1 some deletion failed.
 */
import { promises as fsp, realpathSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const NAME_RE = /^[0-9a-f]{64}\.json(\.gz)?$/;

function usage(msg) {
  process.stderr.write(`prune-evidence-dir: ${msg}\n`
    + 'usage: node scripts/prune-evidence-dir.mjs --dir <absolute dir> --older-than-days <1..3650> [--apply]\n');
  process.exit(2);
}

export async function prune({ dir, olderThanDays, apply = false, now = Date.now() }) {
  if (typeof dir !== 'string' || !isAbsolute(dir)) throw new Error('dir must be an absolute path');
  if (!Number.isInteger(olderThanDays) || olderThanDays < 1 || olderThanDays > 3650) {
    throw new Error('older-than-days must be an integer 1..3650');
  }
  let dst;
  try { dst = await fsp.lstat(dir); } catch { throw new Error('dir is missing or unreadable'); }
  if (dst.isSymbolicLink()) throw new Error('dir is a symbolic link; pass the real directory');
  // D59 review N8: "<link>/" makes lstat follow the link; require the canonical path itself.
  let real;
  try { real = realpathSync(dir); } catch { throw new Error('dir is missing or unreadable'); }
  if (real !== resolve(dir)) throw new Error('dir must be given as its canonical real path (no symlink components)');
  if (!dst.isDirectory()) throw new Error('dir is not a directory');
  const cutoff = now - olderThanDays * 86_400_000;
  const summary = { mode: apply ? 'apply' : 'dry-run', older_than_days: olderThanDays, deleted: [], would_delete: [],
    kept_recent: 0, skipped_not_regular: [], ignored_other_names: 0, errors: [] };
  const handle = await fsp.opendir(dir);
  for await (const ent of handle) {
    if (!NAME_RE.test(ent.name)) { summary.ignored_other_names++; continue; }
    const p = join(dir, ent.name);
    let st;
    try { st = await fsp.lstat(p); } catch { summary.errors.push({ name: ent.name, error: 'lstat failed' }); continue; }
    if (!st.isFile()) { summary.skipped_not_regular.push(ent.name); continue; }
    if (st.mtimeMs >= cutoff) { summary.kept_recent++; continue; }
    if (!apply) { summary.would_delete.push(ent.name); continue; }
    try { await fsp.unlink(p); summary.deleted.push(ent.name); } catch { summary.errors.push({ name: ent.name, error: 'unlink failed' }); }
  }
  return summary;
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const a = process.argv.slice(2);
  let dir;
  let days;
  let apply = false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] === '--dir') dir = a[++i];
    else if (a[i] === '--older-than-days') days = a[++i];
    else if (a[i] === '--apply') apply = true;
    else usage(`unknown argument: ${String(a[i]).slice(0, 40)}`);
  }
  if (!dir) usage('--dir is required');
  if (!days || !/^[0-9]{1,4}$/.test(days)) usage('--older-than-days is required (integer 1..3650)');
  try {
    const s = await prune({ dir, olderThanDays: Number(days), apply });
    process.stdout.write(`${JSON.stringify(s, null, 1)}\n`);
    process.exit(s.errors.length ? 1 : 0);
  } catch (e) {
    usage(e.message);
  }
}
