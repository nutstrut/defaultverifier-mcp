/**
 * evidenceRefs.js — operator-controlled, content-addressed evidence references for appraise_x402_evidence (D58).
 *
 * Why: authentic inclusion-evidence bundles (1–4 MB JSON) cannot pass the server's shared 1 MB HTTP body limit, and that
 * limit is deliberately NOT raised. Instead an OPERATOR places evidence files in a directory it controls
 * (DV_X402_EVIDENCE_DIR) and the PRESENTER (the MCP caller) selects one by its SHA-256 digest.
 *
 * What a reference proves: BYTE IDENTITY only — the bytes handed to the appraiser are exactly the bytes whose SHA-256 the
 * presenter named (the digest is recomputed over the decompressed JSON bytes and must equal the reference). It does NOT prove
 * provenance: who produced the file, when, or from which chain/node is unknown to this code. Referenced evidence remains
 * PRESENTER-ORIGIN input (the presenter chose the digest); custody is "operator stored, presenter selected". A reference can
 * never select trust: trust comes only from DV_X402_TRUST_PATH.
 *
 * Resolution rules (no network, no URL, no path ever taken from the caller):
 *   - a reference is exactly 64 lowercase hex characters; anything else (uppercase, '/', '..', '%2e', absolute paths,
 *     whitespace, suffixes) is rejected before any filesystem access;
 *   - DV_X402_EVIDENCE_DIR must be set (no default), absolute, an existing directory, and not group- or world-writable;
 *   - a referenced file must have exactly one hard link (review D58-N5);
 *   - the candidate names are exactly `<realpath(dir)>/<sha256>.json`, then `<realpath(dir)>/<sha256>.json.gz`;
 *   - files are opened with O_NOFOLLOW|O_NONBLOCK (a symlink is never followed, even to a file inside the directory; a FIFO
 *     cannot block the open); the opened descriptor must be a regular file (fstat), its realpath must be the candidate path
 *     inside realpath(dir), and its (dev, ino) must match what the path names;
 *   - bytes are read from the opened descriptor with a hard cap (never trusting st_size); gzip is inflated by streaming with a
 *     hard output cap and a ratio cap, aborting as soon as either is exceeded;
 *   - the decompressed bytes must be strict UTF-8 JSON and their SHA-256 must equal the reference.
 * This module never writes, renames, deletes or creates anything; the operator owns the directory and its lifecycle.
 */

import { constants as FS, promises as fsp } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { createHash } from 'node:crypto';
import { isAbsolute, join, sep } from 'node:path';

export const REF_RE = /^[0-9a-f]{64}$/;

export const REF_LIMITS = Object.freeze({
  maxRefs: 4, // per call
  // DEFAULT per-reference caps (D59: operator-configurable via DV_X402_REF_MAX_FILE_BYTES within a hard bound; see
  // x402Config.js). The same value bounds the stored bytes (.json or .json.gz) and the decompressed JSON bytes.
  maxFileBytes: 8 * 1024 * 1024,
  maxDecompressedBytes: 8 * 1024 * 1024,
  maxGzipRatio: 256, // decompressed / compressed (fixed)
});

export class RefError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

/** Validate and canonicalize the operator directory. Throws RefError; messages never contain the path. */
export async function resolveEvidenceDir(env) {
  const d = env.DV_X402_EVIDENCE_DIR;
  if (!d) {
    throw new RefError('EVIDENCE_DIR_NOT_CONFIGURED',
      'evidence references require an operator-configured evidence directory (DV_X402_EVIDENCE_DIR unset); there is no default');
  }
  if (!isAbsolute(d)) throw new RefError('EVIDENCE_DIR_UNAVAILABLE', 'operator evidence directory must be an absolute path');
  let real;
  let st;
  try {
    real = await fsp.realpath(d);
    st = await fsp.stat(real);
  } catch {
    throw new RefError('EVIDENCE_DIR_UNAVAILABLE', 'operator evidence directory (DV_X402_EVIDENCE_DIR) is missing or unreadable');
  }
  if (!st.isDirectory()) throw new RefError('EVIDENCE_DIR_UNAVAILABLE', 'operator evidence directory (DV_X402_EVIDENCE_DIR) is not a directory');
  if (st.mode & 0o022) { // review D58-N5: group- or world-writable refused
    throw new RefError('EVIDENCE_DIR_UNSAFE', 'operator evidence directory (DV_X402_EVIDENCE_DIR) is group- or world-writable; refusing to resolve references');
  }
  return real;
}

const OPEN_FLAGS = FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK | (FS.O_CLOEXEC || 0);

/** Open `<realDir>/<name>` safely. Returns a FileHandle, or null if the name does not exist. Throws RefError otherwise. */
async function openInside(realDir, name, maxFileBytes) {
  const p = join(realDir, name);
  let fh;
  try {
    fh = await fsp.open(p, OPEN_FLAGS);
  } catch (e) {
    if (e && e.code === 'ENOENT') return null;
    if (e && (e.code === 'ELOOP' || e.code === 'EMLINK')) {
      throw new RefError('REF_NOT_REGULAR_FILE', 'referenced evidence is a symbolic link; links are never followed');
    }
    throw new RefError('REF_UNREADABLE', 'referenced evidence could not be opened');
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new RefError('REF_NOT_REGULAR_FILE', 'referenced evidence is not a regular file');
    // Review D58-N5: a hard link has nlink > 1 and may alias a file outside the directory; refuse it (operators store copies).
    if (st.nlink !== 1) throw new RefError('REF_NOT_REGULAR_FILE', 'referenced evidence has more than one hard link; refusing');
    let real;
    let pst;
    try {
      real = await fsp.realpath(p);
      pst = await fsp.lstat(p);
    } catch {
      throw new RefError('REF_UNREADABLE', 'referenced evidence changed while being opened');
    }
    if (real !== p || !real.startsWith(realDir + sep) || pst.dev !== st.dev || pst.ino !== st.ino || !pst.isFile()) {
      throw new RefError('REF_NOT_REGULAR_FILE', 'referenced evidence does not resolve to a regular file inside the evidence directory');
    }
    if (st.size > maxFileBytes) {
      throw new RefError('REF_TOO_LARGE', `referenced evidence file exceeds ${maxFileBytes} bytes`);
    }
    return { fh, size: st.size };
  } catch (e) {
    await fh.close().catch(() => {});
    throw e;
  }
}

/**
 * Read the file through the handle. The buffer is sized from fstat (D59: no longer always cap+1), plus one byte so a file
 * that grew after fstat is detected; the size is never trusted beyond that: more bytes than fstat reported -> refused.
 */
async function readCapped(fh, size, cap) {
  if (size > cap) throw new RefError('REF_TOO_LARGE', `referenced evidence file exceeds ${cap} bytes`);
  const buf = Buffer.allocUnsafe(size + 1);
  let n = 0;
  for (;;) {
    let r;
    try {
      r = await fh.read(buf, n, buf.length - n, null);
    } catch {
      throw new RefError('REF_UNREADABLE', 'referenced evidence could not be read');
    }
    if (r.bytesRead === 0) break;
    n += r.bytesRead;
    if (n > size) {
      throw new RefError(n > cap ? 'REF_TOO_LARGE' : 'REF_UNREADABLE',
        n > cap ? `referenced evidence file exceeds ${cap} bytes` : 'referenced evidence changed while being read');
    }
  }
  return buf.subarray(0, n);
}

/** Streaming gunzip with a hard output cap and a ratio cap; aborts as soon as either is exceeded. */
export function gunzipBounded(compressed, maxOut = REF_LIMITS.maxDecompressedBytes, maxRatio = REF_LIMITS.maxGzipRatio) {
  return new Promise((resolve, reject) => {
    if (compressed.length < 18 || compressed[0] !== 0x1f || compressed[1] !== 0x8b || compressed[2] !== 0x08) {
      reject(new RefError('REF_GZIP_MALFORMED', 'referenced .json.gz evidence is not gzip data'));
      return;
    }
    const ratioCap = maxRatio * compressed.length;
    const g = createGunzip({ chunkSize: 64 * 1024 });
    const out = [];
    let total = 0;
    let done = false;
    const fail = (e) => { if (!done) { done = true; g.destroy(); reject(e); } };
    g.on('data', (d) => {
      if (done) return;
      total += d.length;
      if (total > maxOut) {
        fail(new RefError('REF_DECOMPRESSED_TOO_LARGE', `referenced evidence exceeds ${maxOut} bytes after decompression`));
      } else if (total > ratioCap) {
        fail(new RefError('REF_GZIP_RATIO', `referenced evidence exceeds the ${maxRatio}:1 decompression ratio limit`));
      } else {
        out.push(d);
      }
    });
    g.on('error', () => fail(new RefError('REF_GZIP_MALFORMED', 'referenced .json.gz evidence is not valid gzip data')));
    g.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(out, total)); } });
    g.end(compressed);
  });
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Resolve one reference to its verified JSON bytes. `budget.total` is the caller's cumulative byte budget (shared with
 * inline inputs) and `maxTotal` its cap.
 * Returns { bytes, encoding: 'json' | 'gzip', stored_bytes }.
 */
export async function resolveRef(realDir, ref, budget, maxTotal, maxFileBytes = REF_LIMITS.maxFileBytes) {
  if (typeof ref !== 'string' || !REF_RE.test(ref)) {
    throw new RefError('REF_INVALID', 'a reference must be exactly 64 lowercase hex characters (a SHA-256 digest); paths are not accepted');
  }
  let encoding = 'json';
  let opened = await openInside(realDir, `${ref}.json`, maxFileBytes);
  if (!opened) {
    encoding = 'gzip';
    opened = await openInside(realDir, `${ref}.json.gz`, maxFileBytes);
  }
  if (!opened) throw new RefError('REF_NOT_FOUND', 'no evidence with this digest is present in the operator evidence directory');
  let stored;
  try {
    stored = await readCapped(opened.fh, opened.size, maxFileBytes);
  } finally {
    await opened.fh.close().catch(() => {});
  }
  const storedBytes = stored.length;
  let bytes = encoding === 'gzip' ? await gunzipBounded(stored, maxFileBytes) : stored;
  stored = null; // release the compressed copy before hashing/parsing
  if (budget.total + bytes.length > maxTotal) {
    bytes = null;
    throw new RefError('INPUT_TOO_LARGE', `total input exceeds ${maxTotal} bytes`);
  }
  if (createHash('sha256').update(bytes).digest('hex') !== ref) {
    throw new RefError('REF_DIGEST_MISMATCH', 'referenced evidence bytes do not hash to the reference; not appraised');
  }
  try {
    JSON.parse(UTF8.decode(bytes));
  } catch {
    throw new RefError('REF_NOT_JSON', 'referenced evidence is not strict UTF-8 JSON');
  }
  budget.total += bytes.length;
  return { bytes, encoding, stored_bytes: storedBytes };
}
