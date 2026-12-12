/**
 * x402Config.js — operator configuration for the appraise_x402_evidence evidence-reference capability and the HTTP bearer
 * token that guards it (D59; DEVELOPMENT ONLY).
 *
 * Every knob has a conservative default and a HARD upper bound enforced here; a value that is not a plain decimal integer,
 * is below the minimum or above the hard bound is a configuration error. src/index.js refuses to start only when a configured
 * token file is unusable; any other configuration error disables only the appraisal tool, which re-validates per call (in-process callers may pass their own env) and refuses with CONFIG_INVALID.
 * Error messages name the environment variable only — never its value or a filesystem path.
 *
 *   DV_X402_EVIDENCE_REFS_ENABLED       "1" | "true" enables evidence_refs; anything else / unset = OFF (default OFF)
 *   DV_MCP_AUTH_TOKEN_FILE              absolute path of the bearer-token file (REQUIRED when evidence refs are enabled)
 *   DV_X402_REF_MAX_FILE_BYTES          per-reference cap: stored bytes AND decompressed JSON bytes
 *                                       default 8 MiB, min 64 KiB, HARD MAX 16 MiB
 *   DV_X402_MAX_CALL_BYTES              cumulative decoded bytes per call (inline items + references)
 *                                       default 16 MiB, min 1 MiB, HARD MAX 17 MiB (= max reference + 1 MiB for the
 *                                       inline items, which the 1 MB HTTP body limit bounds anyway); must be >= the
 *                                       per-reference cap
 *   DV_X402_APPRAISAL_TIMEOUT_MS        appraisal subprocess timeout
 *                                       default 60000, min 1000, HARD MAX 120000
 *
 * Concurrency is NOT configurable: at most 2 appraisals run at once (BUSY, no queue). Decoded input in flight is therefore
 * at most 2 x the per-call cap = 34 MiB at the hard bounds; the D59 measurements (2 concurrent 15.43 MiB bundles) put the
 * process-tree peak RSS at ~485 MiB (Node + 2 Python children), ~13.6x the decoded input over the idle baseline.
 * Hard bounds were chosen from those measurements: the authentic 11.7 MB (11,751,234 B) depth-598 Base bundle appraises in
 * ~11 s; a dense synthetic 15.43 MiB bundle needs ~64 s, so a 16 MiB reference with the 60 s default may time out (safe
 * failure) and an operator raising the reference cap above 12 MiB should raise the timeout accordingly (<= 120 s).
 */
import { constants as FS, openSync, fstatSync, readSync, closeSync, lstatSync } from 'node:fs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { isAbsolute } from 'node:path';

const MiB = 1024 * 1024;

export const BOUNDS = Object.freeze({
  refMaxFileBytes: Object.freeze({ env: 'DV_X402_REF_MAX_FILE_BYTES', def: 8 * MiB, min: 64 * 1024, max: 16 * MiB }),
  maxCallBytes: Object.freeze({ env: 'DV_X402_MAX_CALL_BYTES', def: 16 * MiB, min: 1 * MiB, max: 17 * MiB }),
  timeoutMs: Object.freeze({ env: 'DV_X402_APPRAISAL_TIMEOUT_MS', def: 60_000, min: 1_000, max: 120_000 }),
});

export const MAX_CONCURRENT = 2;

export const TOKEN_LIMITS = Object.freeze({ minLength: 32, maxLength: 512, maxFileBytes: 4096 });
const TOKEN_RE = /^[A-Za-z0-9._~+/=-]+$/; // RFC 6750 b64token characters only

export class ConfigError extends Error {
  constructor(message) { super(message); this.code = 'CONFIG_INVALID'; }
}

function readBound(env, b) {
  const raw = env[b.env];
  if (raw === undefined || raw === '') return b.def;
  if (typeof raw !== 'string' || !/^[0-9]{1,12}$/.test(raw)) {
    throw new ConfigError(`${b.env} must be a decimal integer`);
  }
  const v = Number(raw);
  if (v < b.min || v > b.max) throw new ConfigError(`${b.env} must be between ${b.min} and ${b.max} (hard bound)`);
  return v;
}

function readFlag(env, name) {
  const raw = env[name];
  if (raw === undefined || raw === '' || raw === '0' || raw === 'false') return false;
  if (raw === '1' || raw === 'true') return true;
  throw new ConfigError(`${name} must be 1/true or 0/false`);
}

/** Validate the x402 limits and the enable flag. Throws ConfigError. Does not read the token file. */
export function resolveX402Limits(env) {
  const refMaxFileBytes = readBound(env, BOUNDS.refMaxFileBytes);
  const maxCallBytes = readBound(env, BOUNDS.maxCallBytes);
  const timeoutMs = readBound(env, BOUNDS.timeoutMs);
  if (maxCallBytes < refMaxFileBytes) {
    throw new ConfigError(`${BOUNDS.maxCallBytes.env} must be >= ${BOUNDS.refMaxFileBytes.env}`);
  }
  return Object.freeze({
    refsEnabled: readFlag(env, 'DV_X402_EVIDENCE_REFS_ENABLED'),
    refMaxFileBytes,
    maxCallBytes,
    timeoutMs,
    maxConcurrent: MAX_CONCURRENT,
  });
}

/**
 * Load the bearer token from DV_MCP_AUTH_TOKEN_FILE. Returns null when the variable is unset. Throws ConfigError when it
 * is set but unusable. Requirements: absolute path; not a symlink (O_NOFOLLOW); a regular file with one link, owned by this
 * process's uid, mode with no group/other bits (0600 / 0400); at most 4096 bytes; content = one token of 32..512 RFC 6750
 * b64token characters, optionally followed by a single newline. Only the SHA-256 of the token is retained.
 */
export function loadTokenDigest(env) {
  const p = env.DV_MCP_AUTH_TOKEN_FILE;
  if (p === undefined || p === '') return null;
  if (!isAbsolute(p)) throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE must be an absolute path');
  let fd;
  try {
    fd = openSync(p, FS.O_RDONLY | FS.O_NOFOLLOW | FS.O_NONBLOCK | (FS.O_CLOEXEC || 0));
  } catch {
    throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE is missing, unreadable or a symbolic link');
  }
  let buf;
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE must be a regular file with one link');
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE must be owned by the server user');
    }
    if (st.mode & 0o077) throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE must not be accessible by group or others (use mode 0600)');
    if (st.size > TOKEN_LIMITS.maxFileBytes) throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE is too large');
    const lst = lstatSync(p);
    if (lst.dev !== st.dev || lst.ino !== st.ino) throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE changed while being opened');
    buf = Buffer.alloc(TOKEN_LIMITS.maxFileBytes + 1);
    let n = 0;
    for (;;) {
      const r = readSync(fd, buf, n, buf.length - n, null);
      if (r === 0) break;
      n += r;
      if (n > TOKEN_LIMITS.maxFileBytes) throw new ConfigError('DV_MCP_AUTH_TOKEN_FILE is too large');
    }
    let text = buf.subarray(0, n).toString('latin1');
    if (text.endsWith('\n')) text = text.slice(0, -1);
    if (text.endsWith('\r')) text = text.slice(0, -1);
    if (text.length < TOKEN_LIMITS.minLength || text.length > TOKEN_LIMITS.maxLength || !TOKEN_RE.test(text)) {
      throw new ConfigError(`DV_MCP_AUTH_TOKEN_FILE must contain one token of ${TOKEN_LIMITS.minLength}..${TOKEN_LIMITS.maxLength} `
        + 'characters [A-Za-z0-9._~+/=-]');
    }
    return createHash('sha256').update(text, 'latin1').digest();
  } finally {
    if (buf) buf.fill(0);
    closeSync(fd);
  }
}

/**
 * Full server-side configuration (used by src/index.js at startup). Fail closed: enabling evidence references without a
 * valid token file is a configuration error. src/index.js treats it as appraisal-only (refs calls answer AUTH_NOT_CONFIGURED;
 * the legacy tools keep serving); only an unusable configured token file (loadTokenDigest) refuses start.
 */
export function resolveServerConfig(env) {
  const limits = resolveX402Limits(env);
  const tokenDigest = loadTokenDigest(env);
  if (limits.refsEnabled && !tokenDigest) {
    throw new ConfigError('DV_X402_EVIDENCE_REFS_ENABLED requires DV_MCP_AUTH_TOKEN_FILE (bearer authentication)');
  }
  return { limits, tokenDigest };
}

/**
 * Constant-time bearer check. `header` is the raw Authorization header value. Both sides are reduced to SHA-256 digests
 * before timingSafeEqual, so the comparison time does not depend on the presented token's length or content.
 */
export function bearerMatches(header, tokenDigest) {
  if (!tokenDigest || typeof header !== 'string' || header.length > 8192) return false;
  const m = /^Bearer ([^\s]+)$/i.exec(header);
  const presented = createHash('sha256').update(m ? m[1] : '', 'latin1').digest();
  return timingSafeEqual(presented, tokenDigest) && m !== null;
}
