/**
 * self-test-appraise-x402-refs.js — D58 transport for appraise_x402_evidence: operator-controlled, content-addressed
 * evidence references (evidence_refs + DV_X402_EVIDENCE_DIR), MCP isError, concurrency bound, profile-version agnosticism.
 *
 * Fixtures are GENERATED at test time into a fresh temporary directory (nothing is committed or copied from elsewhere):
 *   - SYNTHETIC, ANCHORABLE multi-MB bundle: test/gen-x402-large-fixture.py (reuses the Morpheus D57 synthetic generator's
 *     helpers read-only; deterministic; made-up network eip155:990057). Requires python3 with rlp/pycryptodome/eth_account.
 *   - SYNTHETIC hostile files (oversize, gzip bombs, malformed gzip/JSON, links, FIFO, directory) built by this file.
 * Network: none, except a transient 127.0.0.1 server this test starts and stops.
 *
 * Configuration: same as self-test-appraise-x402.js (DV_APPRAISAL_PYTHON, DV_APPRAISAL_PYTHONPATH, DS_MORPHEUS_WORKTREE).
 * Library-backed tests SKIP (with a message) when the library or the synthetic generator inputs are absent; transport
 * tests never need the library.
 */
import {
  existsSync, readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync, chmodSync, createWriteStream, linkSync,
} from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { gzipSync, createGzip } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { dirname, join, delimiter } from 'node:path';
import { tmpdir } from 'node:os';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import assert from 'node:assert/strict';
import net from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  TOOL_DEFINITION, TOOL_NAME, BANNER, LIMITS, REFS_NOTE, handleAppraiseX402Evidence,
} from '../src/tools/appraiseX402Evidence.js';
import { REF_LIMITS, gunzipBounded } from '../src/lib/evidenceRefs.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const MORPHEUS = process.env.DS_MORPHEUS_WORKTREE
  || '/home/ubuntu/morpheus/.claude/worktrees/slice-2-spec-amendment-20261211';
const SYN = join(MORPHEUS, 'tests', 'evidence_appraisal', 'x402', 'synthetic');
const PADDING_RECEIPTS = 1600; // -> ~1.6 MB bundle (> the shared 1 MB HTTP limit)

function libraryEnv() {
  const python = process.env.DV_APPRAISAL_PYTHON || 'python3';
  let libPath = process.env.DV_APPRAISAL_PYTHONPATH || join(MORPHEUS, 'packages', 'ds-evidence-appraisal', 'src');
  if (!process.env.DV_APPRAISAL_PYTHON) {
    const r = spawnSync('python3', ['-c', 'import site; print(site.getusersitepackages())'], { encoding: 'utf8' });
    if (r.status === 0 && r.stdout.trim()) libPath += delimiter + r.stdout.trim();
  }
  return { DV_APPRAISAL_PYTHON: python, DV_APPRAISAL_PYTHONPATH: libPath };
}

let passed = 0;
let skipped = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log(`  ok   ${name}`); } catch (e) {
    console.error(`  FAIL ${name}\n${e.stack}`); process.exitCode = 1;
  }
}
function skip(name, why) { skipped++; console.log(`  SKIP ${name}: ${why}`); }
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ---- workspace ---------------------------------------------------------------------------------------------------------
const tmp = mkdtempSync(join(tmpdir(), 'dv-x402-refs-test-'));
const EV = join(tmp, 'evidence'); // operator evidence directory (0700)
const EV_GZ = join(tmp, 'evidence-gz'); // second operator directory holding only gzip copies
const OUTSIDE = join(tmp, 'outside');
const GEN = join(tmp, 'gen');
for (const d of [EV, EV_GZ, OUTSIDE, GEN]) mkdirSync(d, { mode: 0o700 });
const SYNTH_REGISTRY = join(tmp, 'synthetic-registry.json');
writeFileSync(SYNTH_REGISTRY, JSON.stringify({
  registry: 'ds.evm-asset-registry/1-draft',
  assets: [{ network: 'eip155:8453', network_aliases: ['base'], chain_id: '8453',
    address: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', eip712_name: 'USD Coin', eip712_version: '2' }],
}));
const libEnv = libraryEnv();
// D59: evidence refs are disabled by default and require bearer authentication; this suite enables both with a THROWAWAY
// token generated here (0600 file in the temporary workspace, deleted at the end). D59 behaviour has its own suite.
const TOKEN = randomBytes(32).toString('hex');
const TOKEN_FILE = join(tmp, 'throwaway-token');
writeFileSync(TOKEN_FILE, TOKEN, { mode: 0o600 });
const envFor = (trust, dir = EV) => ({ ...libEnv, DV_X402_TRUST_PATH: trust, DV_X402_EVIDENCE_REFS_ENABLED: '1',
  DV_MCP_AUTH_TOKEN_FILE: TOKEN_FILE, ...(dir ? { DV_X402_EVIDENCE_DIR: dir } : {}) });

/** Place bytes in a directory under their own digest (as an operator would). */
function place(dir, bytes, { gz = false, name } = {}) {
  const d = sha(bytes);
  writeFileSync(join(dir, name || `${d}.json${gz ? '.gz' : ''}`), gz ? gzipSync(bytes) : bytes);
  return d;
}

const ABS_PATH_RE = /(^|[^A-Za-z0-9_.~-])\/(home|tmp|usr|var|etc|root|opt|proc|dev|srv|mnt)\b/;
function assertNoAbsPath(obj) {
  const s = JSON.stringify(obj);
  assert.ok(!ABS_PATH_RE.test(s), `output contains an absolute path: ${s.slice(0, 300)}`);
  for (const p of [MORPHEUS, root, tmp]) assert.ok(!s.includes(p), 'output contains a configured path');
  assert.ok(!/Traceback|File "/.test(s), 'output contains a traceback');
}
function assertError(r, code) {
  assert.equal(r.tool, TOOL_NAME);
  assert.equal(r.error_code, code, `expected ${code}, got ${JSON.stringify(r).slice(0, 300)}`);
  assert.equal(typeof r.message, 'string');
  assert.equal(r.report, undefined);
  assertNoAbsPath(r);
}
const ART = { ref: 'a', json: '{}' };
const call = (refs, env, extra = {}) => handleAppraiseX402Evidence({ artifacts: [ART], evidence_refs: refs, ...extra }, { env });
const inc = (d) => [{ id: 'inc', kind: 'inclusion_evidence', sha256: d }];

// ---- generated large synthetic fixture ---------------------------------------------------------------------------------
let BIG = null; // { bytes, digest, manifest }
if (existsSync(join(SYN, 'generate.py')) && existsSync(join(SYN, 'inclusion.json'))) {
  const g = spawnSync('python3', ['-B', join(root, 'test', 'gen-x402-large-fixture.py'), SYN, GEN, String(PADDING_RECEIPTS)],
    { encoding: 'utf8', cwd: tmp });
  if (g.status === 0) {
    const bytes = readFileSync(join(GEN, 'inclusion-large.json'));
    BIG = { bytes, digest: sha(bytes), manifest: JSON.parse(readFileSync(join(GEN, 'MANIFEST.json'), 'utf8')) };
    place(EV, bytes);
    place(EV_GZ, bytes, { gz: true });
  } else {
    console.log(`NOTE: large synthetic fixture generation failed (${(g.stderr || '').split('\n').filter(Boolean).pop()}); large tests SKIP`);
  }
} else {
  console.log('NOTE: Morpheus synthetic generator absent; large tests SKIP');
}
const probe = await handleAppraiseX402Evidence({ artifacts: [ART] }, { env: envFor(SYNTH_REGISTRY) });
const LIB_OK = !probe.error_code;
if (!LIB_OK) console.log(`NOTE: real library unavailable (${probe.error_code}); library-backed tests will SKIP`);

console.log('appraise_x402_evidence evidence_refs (D58) self-test');
if (BIG) {
  console.log(`  fixture: SYNTHETIC inclusion bundle ${BIG.bytes.length} bytes, ${PADDING_RECEIPTS} padding receipts, `
    + `sha256 ${BIG.digest}; gzip ${gzipSync(BIG.bytes).length} bytes`);
}

// ---- schema ------------------------------------------------------------------------------------------------------------
await test('definition: evidence_refs is closed, digest-only (lowercase hex), kinds exclude trust; LIMITS bounded', () => {
  const p = TOOL_DEFINITION.inputSchema.properties.evidence_refs;
  assert.equal(p.maxItems, REF_LIMITS.maxRefs);
  assert.equal(p.items.additionalProperties, false);
  assert.deepEqual(p.items.required, ['id', 'kind', 'sha256']);
  assert.equal(p.items.properties.sha256.pattern, '^[0-9a-f]{64}$');
  assert.deepEqual(p.items.properties.kind.enum, ['payment_requirements', 'chain_receipt', 'inclusion_evidence']);
  assert.ok(p.description.includes('byte identity, not provenance'));
  assert.equal(LIMITS.maxConcurrent, 2);
  assert.ok(REF_LIMITS.maxDecompressedBytes <= LIMITS.maxTotalBytes);
});

// ---- reference strings: rejected before ANY filesystem access (dir deliberately unset) --------------------------------
await test('hostile reference strings -> REF_INVALID with the evidence dir UNSET (validation precedes filesystem access)', async () => {
  const good = 'a'.repeat(64);
  const bad = [
    'A'.repeat(64), good.toUpperCase().slice(0, 63) + 'a', good.slice(1), `${good}0`, `../${good.slice(3)}`,
    `/etc/${good.slice(5)}`, '/etc/passwd', `%2e%2e%2f${good.slice(9)}`, `${good.slice(0, 59)}.json`, ` ${good.slice(1)}`,
    `${good.slice(1)}\n`, `${good.slice(0, 63)}\u0000`, '', 'sha256:' + good.slice(7), '..', '.',
    `${good.slice(0, 32)}/${good.slice(0, 31)}`, `${good.slice(0, 62)}%2f`, 'ｆ'.repeat(64),
  ];
  for (const s of bad) assertError(await call(inc(s), envFor(SYNTH_REGISTRY, null)), 'REF_INVALID');
  assertError(await call(inc(64), envFor(SYNTH_REGISTRY, null)), 'REF_INVALID');
  assertError(await call(inc(['x']), envFor(SYNTH_REGISTRY, null)), 'REF_INVALID');
});

await test('reference item shape: unknown property / path field / trust kinds / bad id / too many -> rejected', async () => {
  const env = envFor(SYNTH_REGISTRY);
  const d = 'b'.repeat(64);
  assertError(await call([{ id: 'x', kind: 'inclusion_evidence', sha256: d, path: '/etc/passwd' }], env), 'SCHEMA_VIOLATION');
  for (const kind of ['trust', 'asset_registry', 'evm_asset_registry', 'tool_default', undefined]) {
    assertError(await call([{ id: 'x', kind, sha256: d }], env), 'SCHEMA_VIOLATION');
  }
  assertError(await call([{ id: 'X', kind: 'inclusion_evidence', sha256: d }], env), 'INPUT_ID_INVALID');
  assertError(await call([{ id: 'operator_tool_default_registry', kind: 'inclusion_evidence', sha256: d }], env), 'INPUT_ID_RESERVED');
  assertError(await call('notalist', env), 'SCHEMA_VIOLATION');
  assertError(await call(['x'], env), 'SCHEMA_VIOLATION');
  const five = Array.from({ length: 5 }, (_, i) => ({ id: `r${i}`, kind: 'chain_receipt', sha256: d }));
  assertError(await call(five, env), 'INPUT_COUNT');
});

// ---- operator directory -------------------------------------------------------------------------------------------------
await test('evidence dir: unset -> NOT_CONFIGURED (no default); relative/missing/file -> UNAVAILABLE; world-writable -> UNSAFE', async () => {
  const d = 'c'.repeat(64);
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY, null)), 'EVIDENCE_DIR_NOT_CONFIGURED');
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY, '')), 'EVIDENCE_DIR_NOT_CONFIGURED');
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY, 'evidence')), 'EVIDENCE_DIR_UNAVAILABLE');
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY, join(tmp, 'no-such-dir'))), 'EVIDENCE_DIR_UNAVAILABLE');
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY, SYNTH_REGISTRY)), 'EVIDENCE_DIR_UNAVAILABLE');
  const ww = join(tmp, 'world-writable');
  mkdirSync(ww); chmodSync(ww, 0o777);
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY, ww)), 'EVIDENCE_DIR_UNSAFE');
  // empty evidence_refs never touches the directory
  const r = await call([], envFor(SYNTH_REGISTRY, null));
  if (LIB_OK) assert.equal(r.error_code, undefined, JSON.stringify(r)); else assert.notEqual(r.error_code, 'EVIDENCE_DIR_NOT_CONFIGURED');
});

await test('review D58-N5: group-writable dir -> UNSAFE; hard-linked file (nlink > 1) -> REF_NOT_REGULAR_FILE', async () => {
  const gw = join(tmp, 'group-writable');
  mkdirSync(gw); chmodSync(gw, 0o770);
  assertError(await call(inc('c'.repeat(64)), envFor(SYNTH_REGISTRY, gw)), 'EVIDENCE_DIR_UNSAFE');
  const body = Buffer.from('{"hardlinked":true}');
  const outside = join(tmp, 'outside-hardlink-target.json');
  writeFileSync(outside, body);
  linkSync(outside, join(EV, `${sha(body)}.json`));
  assertError(await call(inc(sha(body)), envFor(SYNTH_REGISTRY)), 'REF_NOT_REGULAR_FILE');
});

await test('unknown digest -> REF_NOT_FOUND', async () => {
  assertError(await call(inc(sha(Buffer.from('never placed'))), envFor(SYNTH_REGISTRY)), 'REF_NOT_FOUND');
});

await test('digest mismatch (plain and gzip) -> REF_DIGEST_MISMATCH, never appraised', async () => {
  const claimed = sha(Buffer.from('{"claimed":true}'));
  writeFileSync(join(EV, `${claimed}.json`), '{"substituted":true}');
  assertError(await call(inc(claimed), envFor(SYNTH_REGISTRY)), 'REF_DIGEST_MISMATCH');
  const claimed2 = sha(Buffer.from('{"claimed":2}'));
  writeFileSync(join(EV, `${claimed2}.json.gz`), gzipSync(Buffer.from('{"substituted":2}')));
  assertError(await call(inc(claimed2), envFor(SYNTH_REGISTRY)), 'REF_DIGEST_MISMATCH');
});

await test('oversized stored file (> maxFileBytes) -> REF_TOO_LARGE (plain and .json.gz)', async () => {
  const big = Buffer.alloc(REF_LIMITS.maxFileBytes + 1, 0x20);
  const d = sha(big);
  writeFileSync(join(EV, `${d}.json`), big);
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY)), 'REF_TOO_LARGE');
  rmSync(join(EV, `${d}.json`));
  const d2 = 'd'.repeat(64);
  writeFileSync(join(EV, `${d2}.json.gz`), big);
  assertError(await call(inc(d2), envFor(SYNTH_REGISTRY)), 'REF_TOO_LARGE');
  rmSync(join(EV, `${d2}.json.gz`));
});

await test('oversized decompressed JSON (low ratio, > maxDecompressedBytes) -> REF_DECOMPRESSED_TOO_LARGE', async () => {
  // incompressible-ish hex JSON string just over the cap: compressed ratio ~2:1, so only the output cap can stop it
  const parts = [];
  let h = Buffer.from('D58 oversize seed');
  let n = 0;
  while (n < REF_LIMITS.maxDecompressedBytes + 1024) { h = createHash('sha256').update(h).digest(); parts.push(h.toString('hex')); n += 64; }
  const json = Buffer.from(`["${parts.join('')}"]`);
  const d = place(EV, json, { gz: true });
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY)), 'REF_DECOMPRESSED_TOO_LARGE');
});

await test('gzip bomb (1 GiB of zeros, ~1 MB compressed) -> aborted early; bounded time and memory', async () => {
  const bomb = join(tmp, 'bomb.gz');
  const chunk = Buffer.alloc(1024 * 1024);
  let left = 1024;
  await pipeline(new Readable({ read() { this.push(left-- > 0 ? chunk : null); } }), createGzip({ level: 9 }), createWriteStream(bomb));
  const d = 'e'.repeat(64);
  writeFileSync(join(EV, `${d}.json.gz`), readFileSync(bomb));
  const rss0 = process.memoryUsage().rss;
  const t0 = Date.now();
  const r = await call(inc(d), envFor(SYNTH_REGISTRY));
  const dt = Date.now() - t0;
  assert.ok(['REF_DECOMPRESSED_TOO_LARGE', 'REF_GZIP_RATIO'].includes(r.error_code), JSON.stringify(r));
  assertNoAbsPath(r);
  assert.ok(dt < 5000, `bomb handling took ${dt} ms`);
  assert.ok(process.memoryUsage().rss - rss0 < 96 * 1024 * 1024, 'RSS grew by more than 96 MiB');
  // direct: the inflater stops at the cap, never materializing the 1 GiB
  await assert.rejects(gunzipBounded(readFileSync(bomb), 1024 * 1024, 1e9), (e) => e.code === 'REF_DECOMPRESSED_TOO_LARGE');
});

await test('high-ratio gzip under the output cap -> REF_GZIP_RATIO', async () => {
  const json = Buffer.from(`{"a":"${'a'.repeat(3 * 1024 * 1024)}"}`);
  const d = place(EV, json, { gz: true });
  assert.ok(json.length / gzipSync(json).length > REF_LIMITS.maxGzipRatio);
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY)), 'REF_GZIP_RATIO');
});

await test('malformed gzip (not gzip / truncated / corrupt CRC) -> REF_GZIP_MALFORMED', async () => {
  const body = Buffer.from('{"x":"malformed gzip case"}');
  const d = sha(body);
  const good = gzipSync(body);
  for (const bytes of [body, good.subarray(0, good.length - 6), Buffer.concat([good.subarray(0, good.length - 8), Buffer.from([1, 2, 3, 4]), good.subarray(good.length - 4)])]) {
    writeFileSync(join(EV, `${d}.json.gz`), bytes);
    assertError(await call(inc(d), envFor(SYNTH_REGISTRY)), 'REF_GZIP_MALFORMED');
  }
  rmSync(join(EV, `${d}.json.gz`));
});

await test('malformed JSON / invalid UTF-8 whose digest matches -> REF_NOT_JSON (plain and gzip)', async () => {
  for (const [bytes, gz] of [[Buffer.from('{"a":'), false], [Buffer.from([0x22, 0xff, 0xfe, 0x22]), false], [Buffer.from('not json at all'), true]]) {
    assertError(await call(inc(place(EV, bytes, { gz })), envFor(SYNTH_REGISTRY)), 'REF_NOT_JSON');
  }
});

await test('symlink inside dir -> outside file (digest matches) -> REF_NOT_REGULAR_FILE; symlink -> inside file also rejected', async () => {
  const secret = Buffer.from('{"outside":"must never be read"}');
  const d = sha(secret);
  writeFileSync(join(OUTSIDE, 'secret.json'), secret);
  symlinkSync(join(OUTSIDE, 'secret.json'), join(EV, `${d}.json`));
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY)), 'REF_NOT_REGULAR_FILE');
  symlinkSync(`../outside/secret.json`, join(EV, `${d}.json.gz`)); // relative link via .gz name: still a link
  rmSync(join(EV, `${d}.json`));
  assertError(await call(inc(d), envFor(SYNTH_REGISTRY)), 'REF_NOT_REGULAR_FILE');
  rmSync(join(EV, `${d}.json.gz`));
  // link to a legitimate file INSIDE the directory: links are never followed
  const inside = Buffer.from('{"inside":true}');
  const di = sha(inside);
  writeFileSync(join(EV, 'inside-target.dat'), inside);
  symlinkSync('inside-target.dat', join(EV, `${di}.json`));
  assertError(await call(inc(di), envFor(SYNTH_REGISTRY)), 'REF_NOT_REGULAR_FILE');
});

await test('directory / FIFO in place of the file -> REF_NOT_REGULAR_FILE (FIFO open does not block)', async () => {
  const dd = 'f'.repeat(64);
  mkdirSync(join(EV, `${dd}.json`));
  assertError(await call(inc(dd), envFor(SYNTH_REGISTRY)), 'REF_NOT_REGULAR_FILE');
  const df = '0'.repeat(64);
  const mk = spawnSync('mkfifo', [join(EV, `${df}.json`)]);
  if (mk.status !== 0) { console.log('       (mkfifo unavailable; FIFO case not exercised)'); return; }
  const t0 = Date.now();
  assertError(await call(inc(df), envFor(SYNTH_REGISTRY)), 'REF_NOT_REGULAR_FILE');
  assert.ok(Date.now() - t0 < 2000);
});

await test('operator dir configured through a symlink is canonicalized and works (operator choice)', async () => {
  const link = join(tmp, 'evidence-link');
  symlinkSync(EV, link);
  const body = Buffer.from('{"via":"configured symlinked dir"}');
  const d = place(EV, body);
  const r = await call([{ id: 'pr', kind: 'payment_requirements', sha256: d }], envFor(SYNTH_REGISTRY, link));
  if (!LIB_OK) { assert.notEqual(r.error_code?.startsWith('REF_'), true); return; }
  assert.equal(r.error_code, undefined, JSON.stringify(r));
  assert.equal(r.report.inputs.supplied[0].digest, `sha256:${d}`);
  assertNoAbsPath(r);
});

await test('cumulative cap: refs whose total exceeds maxTotalBytes -> INPUT_TOO_LARGE', async () => {
  const refs = [0, 1, 2].map((i) => {
    const body = Buffer.from(`{"n":${i},"pad":"${'p'.repeat(6 * 1024 * 1024)}"}`);
    return { id: `p${i}`, kind: 'chain_receipt', sha256: place(EV, body) };
  });
  assertError(await call(refs, envFor(SYNTH_REGISTRY)), 'INPUT_TOO_LARGE');
});

// ---- library-backed: real appraisal over the generated multi-MB synthetic bundle ---------------------------------------
const ready = LIB_OK && BIG;
const baseArgs = () => ({
  artifacts: [{ ref: 'r1', json: readFileSync(join(SYN, 'transaction.json'), 'utf8') }],
  payment_requirements: [{ id: 'req', json: readFileSync(join(SYN, 'requirements.json'), 'utf8') }],
});
function checkAnchored(r, kind) {
  assert.equal(r.error_code, undefined, JSON.stringify(r).slice(0, 400));
  assert.equal(r.banner, BANNER);
  const c = r.report.claims.find((x) => x.type === 'settlement.anchored_inclusion');
  assert.equal(c.status, 'ESTABLISHED', JSON.stringify(c));
  assert.equal(c.value.anchor_block_hash, BIG.manifest.anchor_block_hash);
  assert.equal(c.value.anchor_depth, '12');
  if ('anchor_kind' in c.value || kind !== 'block_hash') assert.equal(c.value.anchor_kind, kind);
  if (kind === 'op_output_root_v0') assert.equal(c.value.anchor_output_root, BIG.manifest.anchor_output_root);
  assert.ok(c.assumptions.includes('TRUST_INPUT_TOOL_DEFAULT'));
  const incIn = r.report.inputs.supplied.find((s) => s.id === 'inc');
  assert.deepEqual([incIn.kind, incIn.origin, incIn.digest], ['inclusion_evidence', 'presenter', `sha256:${BIG.digest}`]);
  assert.deepEqual(r.report.inputs.trust.map((t) => t.origin), ['tool_default']);
  assert.deepEqual(JSON.parse(r.report_rfc8785), r.report);
  assert.equal(r.report_sha256, sha(Buffer.from(r.report_rfc8785, 'utf8')));
  assert.equal(r.evidence_refs_note, REFS_NOTE);
  assertNoAbsPath(r);
  return c;
}

if (!ready) {
  for (const n of ['large ref (plain) ESTABLISHED', 'large ref (gzip) output-root', 'output-root mismatch', 'trust not referenceable', 'concurrency/timeout'])
    skip(n, 'library or generated fixture unavailable');
} else {
  await test(`large ref (> 1 MB, plain .json) -> real appraisal; anchored inclusion ESTABLISHED (block_hash anchor)`, async () => {
    assert.ok(BIG.bytes.length > 1024 * 1024);
    const r = await handleAppraiseX402Evidence({ ...baseArgs(), evidence_refs: inc(BIG.digest) },
      { env: envFor(join(GEN, 'registry-blockhash.json')) });
    checkAnchored(r, 'block_hash');
    assert.deepEqual(r.evidence_refs, [{ id: 'inc', kind: 'inclusion_evidence', sha256: BIG.digest, bytes: BIG.bytes.length,
      stored_encoding: 'json', origin: 'presenter', custody: 'operator_stored_presenter_selected' }]);
  });

  const v3 = await handleAppraiseX402Evidence({ artifacts: [ART] }, { env: envFor(join(GEN, 'registry-outputroot.json')) });
  if (v3.error_code === 'TRUST_LOAD_FAILED') {
    skip('large ref (gzip) + 3-draft output-root anchor', 'library does not accept ds.evm-asset-registry/3-draft (pre-3-draft profile)');
    skip('output-root mismatch', 'pre-3-draft library');
  } else {
    await test('large ref (.json.gz only) under a 3-draft OP output-root anchor -> ESTABLISHED, anchor_kind op_output_root_v0', async () => {
      const r = await handleAppraiseX402Evidence({ ...baseArgs(), evidence_refs: inc(BIG.digest) },
        { env: envFor(join(GEN, 'registry-outputroot.json'), EV_GZ) });
      checkAnchored(r, 'op_output_root_v0');
      assert.equal(r.evidence_refs[0].stored_encoding, 'gzip');
      assert.equal(r.report.artifacts[0].profile.version, r.report.artifacts[0].profile.version); // verbatim, not asserted
    });
    await test('wrong pinned output root -> NOT_ESTABLISHED ANCHOR_OUTPUT_ROOT_MISMATCH (returned verbatim)', async () => {
      const r = await handleAppraiseX402Evidence({ ...baseArgs(), evidence_refs: inc(BIG.digest) },
        { env: envFor(join(GEN, 'registry-outputroot-wrong.json')) });
      assert.equal(r.error_code, undefined, JSON.stringify(r).slice(0, 300));
      const c = r.report.claims.find((x) => x.type === 'settlement.anchored_inclusion');
      assert.deepEqual([c.status, c.reason_code], ['NOT_ESTABLISHED', 'ANCHOR_OUTPUT_ROOT_MISMATCH']);
    });
  }

  await test('trust cannot be referenced: a registry placed in the dir and referenced is presenter-supplied, never trust', async () => {
    const regBytes = readFileSync(join(GEN, 'registry-blockhash.json'));
    const d = place(EV, regBytes);
    const r = await handleAppraiseX402Evidence({ ...baseArgs(), evidence_refs: [{ id: 'sneaky', kind: 'payment_requirements', sha256: d }] },
      { env: envFor(SYNTH_REGISTRY) });
    assert.equal(r.error_code, undefined, JSON.stringify(r).slice(0, 300));
    assert.deepEqual(r.report.inputs.trust.map((t) => [t.origin, t.id]), [['tool_default', 'operator_tool_default_registry']]);
    assert.equal(r.report.inputs.supplied.find((s) => s.id === 'sneaky').origin, 'presenter');
    const c = r.report.claims.find((x) => x.type === 'settlement.anchored_inclusion');
    assert.ok(!c || c.status !== 'ESTABLISHED');
  });

  await test(`concurrency: ${LIMITS.maxConcurrent} in flight + 1 -> BUSY immediately; timeout kills; capacity released`, async () => {
    const env = envFor(join(GEN, 'registry-blockhash.json'));
    const slow = () => handleAppraiseX402Evidence({ ...baseArgs(), evidence_refs: inc(BIG.digest) }, { env, timeoutMs: 1500 });
    const inflight = Array.from({ length: LIMITS.maxConcurrent }, slow);
    const t0 = Date.now();
    const busy = await handleAppraiseX402Evidence({ artifacts: [ART] }, { env });
    assertError(busy, 'BUSY');
    assert.ok(Date.now() - t0 < 200, 'BUSY must not wait');
    const done = await Promise.all(inflight);
    for (const r of done) assertError(r, 'APPRAISAL_TIMEOUT');
    const after = await handleAppraiseX402Evidence({ artifacts: [ART] }, { env });
    assert.equal(after.error_code, undefined, JSON.stringify(after));
  });
}

// ---- end-to-end over MCP on a transient 127.0.0.1 port -----------------------------------------------------------------
async function freePort() {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => res(port)); });
    s.on('error', rej);
  });
}

await test('MCP end-to-end: ref call ok (no isError); tool errors carry isError:true without paths; inline > 1 MB -> HTTP 413', async () => {
  const port = await freePort();
  const trust = BIG ? join(GEN, 'registry-blockhash.json') : SYNTH_REGISTRY;
  const child = spawn(process.execPath, [join(root, 'src', 'index.js')], {
    env: { ...process.env, ...envFor(trust), PORT: String(port), HOST: '127.0.0.1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('server did not start')), 10000);
      child.stdout.on('data', (d) => { if (String(d).includes('listening')) { clearTimeout(t); res(); } });
      child.on('exit', (c) => { clearTimeout(t); rej(new Error(`server exited ${c}`)); });
    });
    const url = `http://127.0.0.1:${port}/mcp`;
    const client = new Client({ name: 'self-test-appraise-x402-refs', version: '0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(url),
      { requestInit: { headers: { authorization: `Bearer ${TOKEN}` } } }));
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name),
      ['verify_receipt', 'get_verification_log', 'verify_portable_sar_receipt', 'verify_receipt_v02', 'appraise_x402_evidence']);
    assert.ok(tools[4].inputSchema.properties.evidence_refs);

    // error -> isError true, structured, no path
    const bad = await client.callTool({ name: TOOL_NAME, arguments: { artifacts: [ART], evidence_refs: inc('../../etc/passwd') } });
    assert.equal(bad.isError, true);
    const badBody = JSON.parse(bad.content[0].text);
    assertError(badBody, 'REF_INVALID');
    const missing = await client.callTool({ name: TOOL_NAME, arguments: { artifacts: [ART], evidence_refs: inc('1'.repeat(64)) } });
    assert.equal(missing.isError, true);
    assertError(JSON.parse(missing.content[0].text), 'REF_NOT_FOUND');

    // other tools' result shape is unchanged (no isError injected for their ordinary results)
    const other = await client.callTool({ name: 'verify_receipt_v02', arguments: { receipt: '{' } });
    assert.equal(other.isError, undefined, 'other tools: ordinary results unchanged (no isError injected)');

    if (ready) {
      const ok = await client.callTool({ name: TOOL_NAME, arguments: { ...baseArgs(), evidence_refs: inc(BIG.digest) } });
      assert.notEqual(ok.isError, true);
      checkAnchored(JSON.parse(ok.content[0].text), 'block_hash');
    }
    await client.close();

    // inline > 1 MB is still rejected by the unchanged shared express.json limit
    if (BIG) {
      const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
        params: { name: TOOL_NAME, arguments: { artifacts: [ART], inclusion_evidence: [{ id: 'inc', json: BIG.bytes.toString('utf8') }] } } });
      assert.ok(Buffer.byteLength(body) > 1024 * 1024);
      const res = await fetch(url, { method: 'POST', body,
        headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${TOKEN}` } });
      assert.equal(res.status, 413);
      const text = await res.text();
      assert.ok(!text.includes(tmp) && !text.includes(root) && !/node_modules|at \w+ \(/.test(text), '413 body leaks a path/stack');
      assert.deepEqual(JSON.parse(text), { error: 'request body too large' });
      const bad = await fetch(url, { method: 'POST', body: '{bad', headers: { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}` } });
      assert.equal(bad.status, 400);
      assert.deepEqual(await bad.json(), { error: 'bad request' });
    }
  } finally {
    child.kill('SIGTERM');
  }
});

rmSync(tmp, { recursive: true, force: true });
console.log(`\nappraise_x402_evidence evidence_refs self-test: ${passed} passed, ${skipped} skipped${process.exitCode ? ', FAILURES' : ''}`);
