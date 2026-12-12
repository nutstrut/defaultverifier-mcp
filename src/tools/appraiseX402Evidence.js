/**
 * appraise_x402_evidence — MCP tool (DEVELOPMENT ONLY): appraisal of x402 exact/EVM/EIP-3009 evidence with the
 * internal Python library `ds_evidence_appraisal` (profile ds.x402.exact-evm-eip3009.v0.1-candidate).
 *
 * Additive: the four existing tools and their files are untouched; this file shares no code with them.
 *
 * Roles:
 *   - The MCP caller is the PRESENTER. Every tool argument (artifacts, payment requirements, chain receipts,
 *     inclusion evidence) is constructed as presenter-origin input.
 *   - Trust is NEVER a tool argument. The single trust input (an EVM asset registry) is read at call time from the
 *     operator-configured file DV_X402_TRUST_PATH and passed to the library as `tool_default` trust. Unset or
 *     unreadable -> structured error; there is no bundled default.
 *   - Appraise only. The library's `accept` is never called and no acceptance field is produced.
 *
 * Large evidence (D58): the server's shared 1 MB HTTP body limit is NOT raised. Instead `evidence_refs` lets the presenter
 * select, by SHA-256 digest only, a JSON file the OPERATOR placed in DV_X402_EVIDENCE_DIR (see ../lib/evidenceRefs.js). A
 * reference proves byte identity, not provenance; referenced evidence is still presenter-origin; trust is never referenceable.
 *
 * D59: the evidence-reference capability is OFF unless DV_X402_EVIDENCE_REFS_ENABLED=1, and enabling it requires a valid
 * bearer-token file (DV_MCP_AUTH_TOKEN_FILE; src/index.js enforces the bearer check on the HTTP transport and refuses to
 * start without it). The per-reference cap, per-call cap and timeout are operator-configurable within hard bounds
 * (../lib/x402Config.js); invalid configuration -> CONFIG_INVALID.
 *
 * Errors are returned as {tool, tool_contract, error_code, message} (no paths, no tracebacks); src/index.js flags them
 * `isError: true`. Every result (success or error) carries `tool_contract` (TOOL_CONTRACT below), the version of THIS wrapper
 * shape; the library report inside carries its own `contract` and per-artifact profile id/version. A consumer must reject an
 * unknown tool_contract rather than guess. Any change to the wrapper's field set or meaning bumps TOOL_CONTRACT.
 * At most LIMITS.maxConcurrent calls run at once; excess calls get error_code BUSY immediately (no unbounded queue).
 *
 * Execution: `<DV_APPRAISAL_PYTHON|python3> -I src/lib/appraise_x402_driver.py <DV_APPRAISAL_PYTHONPATH>` with an
 * explicit argv (no shell), a minimal environment, inputs on stdin as JSON (base64 bytes), a timeout with SIGKILL, and
 * bounded stdout/stderr capture. stderr is never returned. The library's RFC 8785 result bytes are returned verbatim.
 */

import { readFileSync, statSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { REF_LIMITS, RefError, resolveEvidenceDir, resolveRef } from '../lib/evidenceRefs.js';
import { ConfigError, MAX_CONCURRENT, loadTokenDigest, resolveX402Limits } from '../lib/x402Config.js';

const _here = dirname(fileURLToPath(import.meta.url));
const DRIVER = join(_here, '..', 'lib', 'appraise_x402_driver.py');

export const TOOL_NAME = 'appraise_x402_evidence';
export const TOOL_CONTRACT = 'ds.mcp.appraise-x402-evidence/1-draft';
export const BANNER = 'Computed appraisal report — not a credential, not an acceptance decision, not proof of payment, '
  + 'settlement finality or delivery. Trust: operator-configured tool_default.';

export const REFS_NOTE = 'evidence_refs: each digest proves only that the appraised bytes are exactly the bytes with that '
  + 'SHA-256 (byte identity). It does not prove who produced them or where they came from (provenance). The operator stored '
  + 'the file; the presenter selected it; it was appraised as presenter-origin input.';

// maxTotalBytes / timeoutMs are the DEFAULTS; the effective values come from x402Config.js (operator-configurable, bounded).
export const LIMITS = Object.freeze({
  maxItemBytes: 4 * 1024 * 1024,
  maxTotalBytes: 16 * 1024 * 1024,
  maxArtifacts: 8,
  maxSuppliedPerKind: 8,
  maxIdLength: 64,
  maxTrustBytes: 4 * 1024 * 1024,
  timeoutMs: 60_000,
  maxStdoutBytes: 8 * 1024 * 1024,
  maxStderrBytes: 64 * 1024,
  maxConcurrent: MAX_CONCURRENT,
});

const ID_RE = /^[a-z][a-z0-9_-]*$/;
const B64_BODY_RE = /^[A-Za-z0-9+/]*={0,2}$/; // linear; length/padding checked separately

function isStrictBase64(s) {
  if (s.length % 4 !== 0 || !B64_BODY_RE.test(s)) return false;
  // canonical form only (no non-zero pad bits): round-trip must reproduce the input
  return Buffer.from(s, 'base64').toString('base64') === s;
}
const TRUST_ID = 'operator_tool_default_registry';
const SUPPLIED_ARGS = [
  ['payment_requirements', 'payment_requirements'],
  ['chain_receipts', 'chain_receipt'],
  ['inclusion_evidence', 'inclusion_evidence'],
];
const REF_KINDS = ['payment_requirements', 'chain_receipt', 'inclusion_evidence'];
const FORBIDDEN_KEYS = new Set(['accept', 'accepted', 'acceptance', 'valid', 'pass']);

const itemSchema = (idKey) => ({
  type: 'object',
  properties: {
    [idKey]: { type: 'string', pattern: '^[a-z][a-z0-9_-]*$', maxLength: LIMITS.maxIdLength },
    json: { type: 'string', description: 'The bytes as JSON text; encoded as UTF-8 exactly as given (no re-serialization).' },
    base64: { type: 'string', description: 'The exact bytes, standard base64 with padding.' },
  },
  required: [idKey],
  oneOf: [{ required: ['json'] }, { required: ['base64'] }],
  additionalProperties: false,
});

export const TOOL_DEFINITION = {
  name: TOOL_NAME,
  description: [
    'DEVELOPMENT ONLY. APPRAISAL ONLY: computes an appraisal report for x402 exact-scheme EVM (EIP-3009) evidence',
    '(profile ds.x402.exact-evm-eip3009.v0.1-candidate) using the internal ds_evidence_appraisal library, offline.',
    'Every argument is PRESENTER-ORIGIN input (the caller is the presenter); none is trusted because it was supplied.',
    'Trust is not an argument: the asset registry is operator-configured (tool_default) and is reported as such.',
    'Returns the library result verbatim (RFC 8785) with per-claim statuses (ESTABLISHED / NOT_ESTABLISHED / CONTRADICTED /',
    'NOT_EVALUATED); it makes no acceptance decision and has no accept/valid/pass output.',
    'It does NOT establish: that a payment occurred, settlement finality, chain canonicality, legal finality, resource',
    'binding or delivery, payer or facilitator identity, authorization currency, absence of replay/reuse, or trust',
    'authority/currency. It is not a credential and must not be relied on as one.',
  ].join(' '),
  inputSchema: {
    type: 'object',
    properties: {
      artifacts: {
        type: 'array', minItems: 1, maxItems: LIMITS.maxArtifacts, items: itemSchema('ref'),
        description: 'Artifacts to appraise (presenter-origin): x402 payment payloads / headers, settle responses, or transactions.',
      },
      payment_requirements: {
        type: 'array', maxItems: LIMITS.maxSuppliedPerKind, items: itemSchema('id'),
        description: 'Presenter-supplied x402 payment requirements (presenter-origin; not the relying party\'s own).',
      },
      chain_receipts: {
        type: 'array', maxItems: LIMITS.maxSuppliedPerKind, items: itemSchema('id'),
        description: 'Presenter-supplied chain transaction receipts (presenter-origin; not independently fetched).',
      },
      inclusion_evidence: {
        type: 'array', maxItems: LIMITS.maxSuppliedPerKind, items: itemSchema('id'),
        description: 'Presenter-supplied inclusion evidence (ds.evm-inclusion-evidence/1-draft; presenter-origin).',
      },
      evidence_refs: {
        type: 'array', maxItems: REF_LIMITS.maxRefs,
        items: {
          type: 'object',
          properties: {
            id: { type: 'string', pattern: '^[a-z][a-z0-9_-]*$', maxLength: LIMITS.maxIdLength },
            kind: { type: 'string', enum: REF_KINDS },
            sha256: { type: 'string', pattern: '^[0-9a-f]{64}$', description: 'Lowercase hex SHA-256 of the (decompressed) JSON bytes.' },
          },
          required: ['id', 'kind', 'sha256'],
          additionalProperties: false,
        },
        description: 'Large presenter-origin inputs selected BY DIGEST ONLY from the operator-configured evidence directory '
          + '(for bundles that exceed the 1 MB request limit; disabled unless the operator enables it). The digest proves '
          + 'byte identity, not provenance: the operator '
          + 'stored the file, the presenter selected it. No paths or URLs are accepted; trust can never be referenced.',
      },
    },
    required: ['artifacts'],
    additionalProperties: false,
  },
};

class ToolError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

function err(code, message) {
  return { tool: TOOL_NAME, tool_contract: TOOL_CONTRACT, error_code: code, message: scrub(message) };
}

/** Remove anything shaped like an absolute filesystem path from text that may reach the caller. */
export function scrub(text) {
  return String(text).replace(/(^|[^A-Za-z0-9_.~-])\/[^\s'"`),;]*/g, '$1<path>').slice(0, 1024);
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function decodeItem(item, idKey, where, budget) {
  if (!isPlainObject(item)) throw new ToolError('SCHEMA_VIOLATION', `${where}: each item must be an object`);
  for (const k of Object.keys(item)) {
    if (k !== idKey && k !== 'json' && k !== 'base64') {
      throw new ToolError('SCHEMA_VIOLATION', `${where}: property not allowed: ${k.slice(0, 64)}`);
    }
  }
  const id = item[idKey];
  if (typeof id !== 'string' || id.length > LIMITS.maxIdLength || !ID_RE.test(id)) {
    throw new ToolError('INPUT_ID_INVALID', `${where}: ${idKey} must match [a-z][a-z0-9_-]* (max ${LIMITS.maxIdLength} chars)`);
  }
  if (id === TRUST_ID) throw new ToolError('INPUT_ID_RESERVED', `${where}: ${idKey} is reserved`);
  const hasJson = Object.prototype.hasOwnProperty.call(item, 'json');
  const hasB64 = Object.prototype.hasOwnProperty.call(item, 'base64');
  if (hasJson === hasB64) throw new ToolError('SCHEMA_VIOLATION', `${where}: exactly one of json or base64 is required`);
  let bytes;
  if (hasJson) {
    if (typeof item.json !== 'string') throw new ToolError('SCHEMA_VIOLATION', `${where}: json must be a string of JSON text`);
    if (item.json.length > LIMITS.maxItemBytes) throw new ToolError('INPUT_TOO_LARGE', `${where}: item exceeds ${LIMITS.maxItemBytes} bytes`);
    bytes = Buffer.from(item.json, 'utf8');
  } else {
    if (typeof item.base64 !== 'string') {
      throw new ToolError('SCHEMA_VIOLATION', `${where}: base64 must be standard padded base64`);
    }
    if (item.base64.length > Math.ceil(LIMITS.maxItemBytes / 3) * 4) {
      throw new ToolError('INPUT_TOO_LARGE', `${where}: item exceeds ${LIMITS.maxItemBytes} bytes`);
    }
    if (!isStrictBase64(item.base64)) {
      throw new ToolError('SCHEMA_VIOLATION', `${where}: base64 must be standard padded base64`);
    }
    bytes = Buffer.from(item.base64, 'base64');
  }
  if (bytes.length > LIMITS.maxItemBytes) throw new ToolError('INPUT_TOO_LARGE', `${where}: item exceeds ${LIMITS.maxItemBytes} bytes`);
  budget.total += bytes.length;
  if (budget.total > budget.max) throw new ToolError('INPUT_TOO_LARGE', `total input exceeds ${budget.max} bytes`);
  return { id, b64: bytes.toString('base64') };
}

async function buildRequest(args, env, cfg) {
  if (!isPlainObject(args)) throw new ToolError('SCHEMA_VIOLATION', 'arguments must be an object');
  const allowed = new Set(['artifacts', 'evidence_refs', ...SUPPLIED_ARGS.map(([k]) => k)]);
  for (const k of Object.keys(args)) {
    if (!allowed.has(k)) {
      throw new ToolError('SCHEMA_VIOLATION', `property not allowed: ${k.slice(0, 64)} (trust is operator-configured, never an argument)`);
    }
  }
  const budget = { total: 0, max: cfg.maxCallBytes };
  if (!Array.isArray(args.artifacts) || args.artifacts.length < 1) {
    throw new ToolError('SCHEMA_VIOLATION', 'artifacts must be a non-empty array');
  }
  if (args.artifacts.length > LIMITS.maxArtifacts) {
    throw new ToolError('ARTIFACT_COUNT', `at most ${LIMITS.maxArtifacts} artifacts are allowed`);
  }
  const artifacts = args.artifacts.map((a, i) => {
    const { id, b64 } = decodeItem(a, 'ref', `artifacts[${i}]`, budget);
    return { ref: id, b64 };
  });
  const supplied = [];
  for (const [argName, kind] of SUPPLIED_ARGS) {
    const list = args[argName];
    if (list === undefined) continue;
    if (!Array.isArray(list)) throw new ToolError('SCHEMA_VIOLATION', `${argName} must be an array`);
    if (list.length > LIMITS.maxSuppliedPerKind) {
      throw new ToolError('INPUT_COUNT', `at most ${LIMITS.maxSuppliedPerKind} ${argName} items are allowed`);
    }
    list.forEach((s, i) => {
      const { id, b64 } = decodeItem(s, 'id', `${argName}[${i}]`, budget);
      supplied.push({ id, kind, b64 });
    });
  }
  const refs = await resolveRefs(args.evidence_refs, env, budget, supplied, cfg);
  return { artifacts, supplied, refs };
}

/** Validate every reference item first (no filesystem access), then resolve them inside the operator directory. */
async function resolveRefs(list, env, budget, supplied, cfg) {
  if (list === undefined) return [];
  if (!Array.isArray(list)) throw new ToolError('SCHEMA_VIOLATION', 'evidence_refs must be an array');
  if (list.length > 0 && !cfg.refsEnabled) {
    throw new ToolError('EVIDENCE_REFS_DISABLED',
      'evidence references are disabled on this server (operator flag DV_X402_EVIDENCE_REFS_ENABLED is off; default off)');
  }
  if (list.length > REF_LIMITS.maxRefs) throw new ToolError('INPUT_COUNT', `at most ${REF_LIMITS.maxRefs} evidence_refs are allowed`);
  list.forEach((r, i) => {
    const where = `evidence_refs[${i}]`;
    if (!isPlainObject(r)) throw new ToolError('SCHEMA_VIOLATION', `${where}: each item must be an object`);
    for (const k of Object.keys(r)) {
      if (k !== 'id' && k !== 'kind' && k !== 'sha256') throw new ToolError('SCHEMA_VIOLATION', `${where}: property not allowed: ${k.slice(0, 64)}`);
    }
    if (typeof r.id !== 'string' || r.id.length > LIMITS.maxIdLength || !ID_RE.test(r.id)) {
      throw new ToolError('INPUT_ID_INVALID', `${where}: id must match [a-z][a-z0-9_-]* (max ${LIMITS.maxIdLength} chars)`);
    }
    if (r.id === TRUST_ID) throw new ToolError('INPUT_ID_RESERVED', `${where}: id is reserved`);
    if (!REF_KINDS.includes(r.kind)) throw new ToolError('SCHEMA_VIOLATION', `${where}: kind must be one of ${REF_KINDS.join(', ')}`);
    if (typeof r.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(r.sha256)) {
      throw new ToolError('REF_INVALID', `${where}: sha256 must be exactly 64 lowercase hex characters; paths are not accepted`);
    }
  });
  if (list.length === 0) return [];
  // Fail closed (D59): the capability is only usable when the operator has also configured bearer authentication.
  let tokenOk = false;
  try { tokenOk = loadTokenDigest(env) !== null; } catch { tokenOk = false; }
  if (!tokenOk) {
    throw new ToolError('AUTH_NOT_CONFIGURED',
      'evidence references require operator-configured bearer authentication (DV_MCP_AUTH_TOKEN_FILE missing or invalid)');
  }
  let dir;
  try { dir = await resolveEvidenceDir(env); } catch (e) {
    if (e instanceof RefError) throw new ToolError(e.code, e.message);
    throw e;
  }
  const echo = [];
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    let got;
    try { got = await resolveRef(dir, r.sha256, budget, budget.max, cfg.refMaxFileBytes); } catch (e) {
      if (e instanceof RefError) throw new ToolError(e.code, `evidence_refs[${i}]: ${e.message}`);
      throw e;
    }
    supplied.push({ id: r.id, kind: r.kind, b64: got.bytes.toString('base64') });
    echo.push({ id: r.id, kind: r.kind, sha256: r.sha256, bytes: got.bytes.length, stored_encoding: got.encoding,
      origin: 'presenter', custody: 'operator_stored_presenter_selected' });
  }
  return echo;
}

function loadOperatorTrust(env) {
  const p = env.DV_X402_TRUST_PATH;
  if (!p) throw new ToolError('TRUST_NOT_CONFIGURED', 'no operator trust configured (DV_X402_TRUST_PATH unset); no default trust exists');
  let data;
  try {
    const st = statSync(p);
    if (!st.isFile()) throw new Error('not a file');
    if (st.size > LIMITS.maxTrustBytes) throw new Error('too large');
    data = readFileSync(p);
  } catch {
    throw new ToolError('TRUST_UNAVAILABLE', 'operator trust file (DV_X402_TRUST_PATH) is unreadable, not a regular file, or too large');
  }
  return { id: TRUST_ID, b64: data.toString('base64') };
}

function hasForbiddenKey(v, depth = 0) {
  if (depth > 64 || v === null || typeof v !== 'object') return false;
  if (Array.isArray(v)) return v.some((x) => hasForbiddenKey(x, depth + 1));
  return Object.keys(v).some((k) => FORBIDDEN_KEYS.has(k.toLowerCase()) || hasForbiddenKey(v[k], depth + 1));
}

function runDriver(python, libPath, payload, timeoutMs) {
  return new Promise((resolve) => {
    let child;
    try {
      // -B (D59): never write __pycache__ into the configured library directory.
      child = spawn(python, ['-I', '-B', DRIVER, libPath], {
        shell: false,
        cwd: '/',
        env: { PATH: process.env.PATH || '/usr/bin:/bin', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8' },
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
        detached: true, // D59 review N7: own process group, so a kill reaches any grandchild too
      });
    } catch {
      resolve({ kind: 'spawn_error' });
      return;
    }
    const out = [];
    let outLen = 0;
    let errLen = 0;
    let settled = false;
    let reason = null;
    const finish = (r) => { if (!settled) { settled = true; clearTimeout(timer); resolve(r); } };
    const kill = (why) => {
      if (!reason) reason = why;
      try { process.kill(-child.pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
      // D59 delta review N-D: settle now and drop the pipes, so even a descendant that left the process group (setsid) and
      // holds stdout cannot keep this call or its concurrency slot.
      try { child.stdout.destroy(); child.stderr.destroy(); child.stdin.destroy(); } catch {}
      finish({ kind: reason });
    };
    const timer = setTimeout(() => kill('timeout'), timeoutMs);

    child.stdout.on('data', (d) => {
      outLen += d.length;
      if (outLen > LIMITS.maxStdoutBytes) { kill('stdout_limit'); return; }
      out.push(d);
    });
    child.stderr.on('data', (d) => { // captured only to bound it; never returned
      errLen += d.length;
      if (errLen > LIMITS.maxStderrBytes) kill('stderr_limit');
    });
    child.on('error', () => finish({ kind: 'spawn_error' }));
    // After a kill, settle on 'exit' (the slot is released even if a descendant still holds the pipes) and drop the pipes.
    child.on('exit', () => {
      if (reason) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch {}
        child.stdout.destroy(); child.stderr.destroy(); child.stdin.destroy();
        finish({ kind: reason });
      }
    });
    child.on('close', (code, signal) => {
      if (reason) finish({ kind: reason });
      else finish({ kind: 'exit', code, signal, stdout: Buffer.concat(out) });
    });
    child.stdin.on('error', () => {}); // EPIPE if the child dies early; the close handler reports the outcome
    child.stdin.end(payload);
  });
}

/**
 * MCP handler. `opts` is reachable only from in-process callers (tests), never from MCP arguments:
 *   opts.env       environment to read configuration from (default process.env)
 *   opts.timeoutMs subprocess timeout override (tests only; the operator setting is DV_X402_APPRAISAL_TIMEOUT_MS)
 */
let inFlight = 0;

export async function handleAppraiseX402Evidence(args, opts = {}) {
  // Acquire synchronously (before any await) so the bound is exact; never queue.
  if (inFlight >= LIMITS.maxConcurrent) {
    return err('BUSY', `appraisal capacity in use (${LIMITS.maxConcurrent} concurrent); retry later`);
  }
  inFlight++;
  try {
    return await appraise(args, opts);
  } catch {
    return err('TOOL_INTERNAL_ERROR', 'appraisal tool failed internally');
  } finally {
    inFlight--;
  }
}

async function appraise(args, opts) {
  const env = opts.env || process.env;
  let cfg;
  try { cfg = resolveX402Limits(env); } catch (e) {
    if (e instanceof ConfigError) return err('CONFIG_INVALID', e.message);
    return err('CONFIG_INVALID', 'invalid appraisal configuration');
  }
  const timeoutMs = Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0 ? opts.timeoutMs : cfg.timeoutMs;
  let request;
  let refs;
  try {
    const built = await buildRequest(args, env, cfg);
    refs = built.refs;
    const trust = loadOperatorTrust(env);
    request = { artifacts: built.artifacts, trust, supplied: built.supplied };
  } catch (e) {
    if (e instanceof ToolError) return err(e.code, e.message);
    return err('TOOL_INTERNAL_ERROR', 'argument processing failed');
  }

  const libPath = env.DV_APPRAISAL_PYTHONPATH;
  if (!libPath) return err('LIBRARY_NOT_CONFIGURED', 'appraisal library location not configured (DV_APPRAISAL_PYTHONPATH unset)');
  const python = env.DV_APPRAISAL_PYTHON || 'python3';

  let payload = Buffer.from(JSON.stringify(request), 'utf8');
  request = null; // release decoded inputs (base64 strings) as soon as the payload exists
  const r = await runDriver(python, libPath, payload, timeoutMs);
  payload = null;
  if (r.kind === 'timeout') return err('APPRAISAL_TIMEOUT', `appraisal subprocess exceeded ${timeoutMs} ms and was killed`);
  if (r.kind === 'stdout_limit' || r.kind === 'stderr_limit') return err('APPRAISAL_OUTPUT_LIMIT', 'appraisal subprocess output exceeded the capture limit and was killed');
  if (r.kind === 'spawn_error') return err('INTERPRETER_UNAVAILABLE', 'appraisal interpreter could not be started');

  if (r.code === 0) {
    const text = r.stdout.toString('utf8');
    let report;
    try { report = JSON.parse(text); } catch { return err('APPRAISAL_INTERNAL_ERROR', 'appraisal output was not JSON'); }
    if (hasForbiddenKey(report)) return err('APPRAISAL_INTERNAL_ERROR', 'appraisal output carried an acceptance-shaped field; withheld');
    const out = {
      tool: TOOL_NAME,
      tool_contract: TOOL_CONTRACT,
      banner: BANNER,
      report_sha256: createHash('sha256').update(r.stdout).digest('hex'),
      report_rfc8785: text,
      report,
    };
    if (refs.length) {
      out.evidence_refs = refs;
      out.evidence_refs_note = REFS_NOTE;
    }
    return out;
  }
  if (r.code === 2) {
    try {
      const u = JSON.parse(r.stdout.toString('utf8'));
      if (u && typeof u.usage_error === 'string') return err(u.usage_error, u.message || u.usage_error);
    } catch {}
  }
  return err('APPRAISAL_INTERNAL_ERROR', 'appraisal failed internally');
}
