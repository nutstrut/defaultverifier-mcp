/**
 * self-test-appraise-x402.js — appraise_x402_evidence (development-only, appraisal-only) against the REAL
 * ds_evidence_appraisal library. No network beyond a transient 127.0.0.1 server this test starts and kills.
 *
 * Configuration (all optional; the defaults point at the Morpheus worktree used during D57 development):
 *   DV_APPRAISAL_PYTHONPATH  library src dir (os.pathsep-separated list allowed)
 *   DV_APPRAISAL_PYTHON      interpreter (e.g. an isolated venv's bin/python). If unset, `python3` is used and the
 *                            invoking user's site-packages is appended to the library path, because `-I` hides it.
 *   DS_MORPHEUS_WORKTREE     Morpheus checkout holding the authentic x402 test inputs (read at test time, never copied).
 * Tests that need the library or the authentic inputs SKIP with a message when those are absent.
 */
import { existsSync, readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join, delimiter } from 'node:path';
import { tmpdir } from 'node:os';
import assert from 'node:assert/strict';
import net from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  TOOL_DEFINITION, TOOL_NAME, TOOL_CONTRACT, BANNER, LIMITS, handleAppraiseX402Evidence, scrub,
} from '../src/tools/appraiseX402Evidence.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const MORPHEUS = process.env.DS_MORPHEUS_WORKTREE
  || '/home/ubuntu/morpheus/.claude/worktrees/slice-2-spec-amendment-20261211';
const X402 = join(MORPHEUS, 'tests', 'evidence_appraisal', 'x402');
const AUTH_TX = join(X402, 'authentic', 'chain', 'base-mainnet-org', '0x7b0d3efa6f.tx.json');
const RP_REGISTRY = join(X402, 'rp', 'asset-registry.json');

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

const tmp = mkdtempSync(join(tmpdir(), 'dv-appraise-x402-test-'));
const SYNTH_REGISTRY = join(tmp, 'synthetic-registry.json');
writeFileSync(SYNTH_REGISTRY, JSON.stringify({
  registry: 'ds.evm-asset-registry/1-draft',
  assets: [{ network: 'eip155:8453', network_aliases: ['base'], chain_id: '8453',
    address: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', eip712_name: 'USD Coin', eip712_version: '2' }],
}));
const libEnv = libraryEnv();
const envWith = (trustPath) => ({ ...libEnv, ...(trustPath ? { DV_X402_TRUST_PATH: trustPath } : {}) });

const ABS_PATH_RE = /(^|[^A-Za-z0-9_.~-])\/(home|tmp|usr|var|etc|root|opt|proc|dev|srv|mnt)\b/;
function assertNoAbsPath(obj) {
  const s = JSON.stringify(obj);
  assert.ok(!ABS_PATH_RE.test(s), `output contains an absolute path: ${s.slice(0, 300)}`);
  for (const p of [MORPHEUS, root, tmp]) assert.ok(!s.includes(p), 'output contains a configured path');
}
function assertError(r, code) {
  assert.equal(r.tool, TOOL_NAME);
  assert.equal(r.tool_contract, TOOL_CONTRACT);
  assert.equal(r.error_code, code, `expected ${code}, got ${JSON.stringify(r).slice(0, 300)}`);
  assert.equal(typeof r.message, 'string');
  assert.equal(r.report, undefined);
  assertNoAbsPath(r);
}
function assertNoAcceptance(r) {
  const walk = (v) => {
    if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) {
        assert.ok(!['accept', 'accepted', 'acceptance', 'valid', 'pass'].includes(k.toLowerCase()), `acceptance-shaped key ${k}`);
        walk(x);
      }
    }
  };
  walk(r);
}

// Probe the real library once.
const probe = await handleAppraiseX402Evidence(
  { artifacts: [{ ref: 'probe', json: '{}' }] }, { env: envWith(SYNTH_REGISTRY) });
const LIB_OK = !probe.error_code;
if (!LIB_OK) console.log(`NOTE: real library unavailable (${probe.error_code}); library-backed tests will SKIP`);
const AUTH_OK = existsSync(AUTH_TX) && existsSync(RP_REGISTRY);
if (!AUTH_OK) console.log(`NOTE: authentic x402 inputs not found under DS_MORPHEUS_WORKTREE; authentic tests will SKIP`);

console.log('appraise_x402_evidence self-test');

// ---- definition / schema ---------------------------------------------------------------------------------------------
await test('tool definition: name, appraisal-only/presenter/dev-only description, closed schema, no trust argument', () => {
  assert.equal(TOOL_DEFINITION.name, 'appraise_x402_evidence');
  const d = TOOL_DEFINITION.description;
  for (const w of ['DEVELOPMENT ONLY', 'APPRAISAL ONLY', 'PRESENTER-ORIGIN', 'does NOT establish', 'operator-configured']) {
    assert.ok(d.includes(w), `description lacks ${w}`);
  }
  const s = TOOL_DEFINITION.inputSchema;
  assert.equal(s.additionalProperties, false);
  assert.deepEqual(Object.keys(s.properties).sort(), ['artifacts', 'chain_receipts', 'evidence_refs', 'inclusion_evidence', 'payment_requirements']);
  assert.deepEqual(s.required, ['artifacts']);
  assert.equal(s.properties.artifacts.maxItems, 8);
  for (const k of Object.keys(s.properties)) assert.equal(s.properties[k].items.additionalProperties, false);
  assert.ok(!JSON.stringify(s).includes('"trust"'));
});

await test('versioned wrapper contract: tool_contract is a fixed, versioned identifier', async () => {
  assert.equal(TOOL_CONTRACT, 'ds.mcp.appraise-x402-evidence/1-draft');
  const r = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] }, { env: envWith(null) });
  assert.deepEqual(Object.keys(r), ['tool', 'tool_contract', 'error_code', 'message']);
});

await test('trust passed as an argument is rejected (schema), before any trust/library use', async () => {
  const reg = readFileSync(SYNTH_REGISTRY, 'utf8');
  for (const extra of [{ trust: [{ id: 'mine', json: reg }] }, { trust_path: '/etc/passwd' }, { asset_registry: reg }]) {
    const r = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }], ...extra }, { env: envWith(SYNTH_REGISTRY) });
    assertError(r, 'SCHEMA_VIOLATION');
    assert.ok(r.message.includes('trust is operator-configured'));
  }
  const r2 = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}', origin: 'relying_party' }] }, { env: envWith(SYNTH_REGISTRY) });
  assertError(r2, 'SCHEMA_VIOLATION');
});

await test('trust unset -> TRUST_NOT_CONFIGURED; unreadable -> TRUST_UNAVAILABLE (no default, no path leaked)', async () => {
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] }, { env: envWith(null) }), 'TRUST_NOT_CONFIGURED');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] },
    { env: envWith(join(tmp, 'does-not-exist.json')) }), 'TRUST_UNAVAILABLE');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] }, { env: envWith(tmp) }), 'TRUST_UNAVAILABLE');
});

await test('library location unset -> LIBRARY_NOT_CONFIGURED; bad interpreter -> INTERPRETER_UNAVAILABLE', async () => {
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] },
    { env: { DV_X402_TRUST_PATH: SYNTH_REGISTRY } }), 'LIBRARY_NOT_CONFIGURED');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] },
    { env: { ...envWith(SYNTH_REGISTRY), DV_APPRAISAL_PYTHON: join(tmp, 'no-such-python') } }), 'INTERPRETER_UNAVAILABLE');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] },
    { env: { ...envWith(SYNTH_REGISTRY), DV_APPRAISAL_PYTHONPATH: join(tmp, 'no-such-lib') } }), 'LIBRARY_UNAVAILABLE');
});

await test('bad ids / refs rejected', async () => {
  const env = envWith(SYNTH_REGISTRY);
  for (const ref of ['A', '1a', 'a.b', 'a b', '', '_a', 'x'.repeat(65), '../a']) {
    assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref, json: '{}' }] }, { env }), 'INPUT_ID_INVALID');
  }
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }], chain_receipts: [{ id: 'B', json: '{}' }] }, { env }), 'INPUT_ID_INVALID');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'operator_tool_default_registry', json: '{}' }] }, { env }), 'INPUT_ID_RESERVED');
});

await test('too many artifacts / supplied items rejected', async () => {
  const env = envWith(SYNTH_REGISTRY);
  const nine = Array.from({ length: 9 }, (_, i) => ({ ref: `a${i}`, json: '{}' }));
  assertError(await handleAppraiseX402Evidence({ artifacts: nine }, { env }), 'ARTIFACT_COUNT');
  const nineS = Array.from({ length: 9 }, (_, i) => ({ id: `s${i}`, json: '{}' }));
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }], payment_requirements: nineS }, { env }), 'INPUT_COUNT');
  assertError(await handleAppraiseX402Evidence({ artifacts: [] }, { env }), 'SCHEMA_VIOLATION');
});

await test('oversized input rejected (per item and total)', async () => {
  const env = envWith(SYNTH_REGISTRY);
  const big = 'x'.repeat(LIMITS.maxItemBytes + 1);
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: big }] }, { env }), 'INPUT_TOO_LARGE');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', base64: Buffer.alloc(LIMITS.maxItemBytes + 3).toString('base64') }] }, { env }), 'INPUT_TOO_LARGE');
  const nearly = 'y'.repeat(LIMITS.maxItemBytes - 10);
  const five = Array.from({ length: 5 }, (_, i) => ({ ref: `a${i}`, json: nearly }));
  assertError(await handleAppraiseX402Evidence({ artifacts: five }, { env }), 'INPUT_TOO_LARGE');
});

await test('json/base64 exclusivity and strict base64', async () => {
  const env = envWith(SYNTH_REGISTRY);
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a' }] }, { env }), 'SCHEMA_VIOLATION');
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}', base64: 'e30=' }] }, { env }), 'SCHEMA_VIOLATION');
  for (const b of ['e30', 'e3 0=', 'e30=\n', '@@@@']) {
    assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', base64: b }] }, { env }), 'SCHEMA_VIOLATION');
  }
  assertError(await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: { x: 1 } }] }, { env }), 'SCHEMA_VIOLATION');
});

await test('scrub removes absolute paths from messages', () => {
  assert.equal(scrub("cannot open '/home/u/x.json' now"), "cannot open '<path>' now");
  assert.equal(scrub('x402/profile kind'), 'x402/profile kind');
});

// ---- real library ----------------------------------------------------------------------------------------------------
if (!LIB_OK) {
  for (const n of ['malformed bytes', 'timeout', 'usage error mapping', 'inclusion_evidence pass-through', 'driver allowlist', 'authentic tx']) skip(n, 'library unavailable');
} else {
  await test('malformed bytes -> unrecognized artifact / no crash; presenter origin on supplied', async () => {
    const env = envWith(SYNTH_REGISTRY);
    for (const art of [{ json: '{' }, { base64: Buffer.from([0xff, 0xfe, 0x00, 0x01]).toString('base64') }, { json: '' }, { json: '{"a":1,"a":2}' }]) {
      const r = await handleAppraiseX402Evidence({
        artifacts: [{ ref: 'bad', ...art }],
        payment_requirements: [{ id: 'req', json: '{"not":"requirements"' }],
        chain_receipts: [{ id: 'rc', base64: 'AAEC' }],
      }, { env });
      assert.equal(r.error_code, undefined, JSON.stringify(r));
      assert.equal(r.tool_contract, TOOL_CONTRACT);
      assert.equal(r.banner, BANNER);
      assert.equal(r.report.artifacts[0].format, 'unrecognized');
      assert.deepEqual(r.report.claims, []);
      for (const s of r.report.inputs.supplied) assert.equal(s.origin, 'presenter');
      assert.deepEqual(JSON.parse(r.report_rfc8785), r.report);
      assertNoAbsPath(r); assertNoAcceptance(r.report);
    }
  });

  await test('subprocess timeout -> APPRAISAL_TIMEOUT (killed)', async () => {
    const r = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }] }, { env: envWith(SYNTH_REGISTRY), timeoutMs: 1 });
    assertError(r, 'APPRAISAL_TIMEOUT');
  });

  await test('library UsageError mapped to {error_code, message} (duplicate id)', async () => {
    const r = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'dup', json: '{}' }], chain_receipts: [{ id: 'dup', json: '{}' }] },
      { env: envWith(SYNTH_REGISTRY) });
    assertError(r, 'INPUT_ID_NOT_UNIQUE');
    assert.ok(!/Traceback|File "/.test(r.message));
  });

  if (!AUTH_OK) skip('defective operator trust -> TRUST_LOAD_FAILED', 'authentic inputs absent');
  else await test('defective operator trust -> TRUST_LOAD_FAILED for a recognized artifact (AUTH tx), never a default', async () => {
    const badReg = join(tmp, 'bad-registry.json');
    writeFileSync(badReg, '{"registry":"nope"}');
    const r = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'tx', json: readFileSync(AUTH_TX, 'utf8') }] }, { env: envWith(badReg) });
    assertError(r, 'TRUST_LOAD_FAILED');
  });

  await test('inclusion_evidence passes through as presenter-origin (or library reports kind unknown pre-D57)', async () => {
    const r = await handleAppraiseX402Evidence({ artifacts: [{ ref: 'a', json: '{}' }], inclusion_evidence: [{ id: 'inc', json: '{"evidence":"x"}' }] },
      { env: envWith(SYNTH_REGISTRY) });
    if (r.error_code) {
      assertError(r, 'INPUT_KIND_UNKNOWN');
      console.log('       (library does not yet accept kind inclusion_evidence: INPUT_KIND_UNKNOWN, mapped cleanly)');
    } else {
      assert.deepEqual(r.report.inputs.supplied.map((s) => [s.id, s.kind, s.origin]), [['inc', 'inclusion_evidence', 'presenter']]);
    }
  });

  await test('driver allowlist rejects an unlisted kind before the library (direct driver run)', () => {
    const req = { artifacts: [{ ref: 'a', b64: 'e30=' }], trust: { id: 't', b64: Buffer.from(readFileSync(SYNTH_REGISTRY)).toString('base64') },
      supplied: [{ id: 's', kind: 'asset_registry', b64: 'e30=' }] };
    const r = spawnSync(libEnv.DV_APPRAISAL_PYTHON, ['-I', join(root, 'src', 'lib', 'appraise_x402_driver.py'), libEnv.DV_APPRAISAL_PYTHONPATH],
      { input: JSON.stringify(req), encoding: 'utf8', cwd: '/' });
    assert.equal(r.status, 2);
    assert.equal(JSON.parse(r.stdout).usage_error, 'INPUT_KIND_UNKNOWN');
    assert.equal(r.stderr, '');
  });

  if (!AUTH_OK) {
    skip('authentic tx: authorization.signature ESTABLISHED, tool_default trust, presenter supplied', 'authentic inputs absent');
  } else {
    await test('authentic tx: authorization.signature ESTABLISHED, trust origin tool_default, supplied presenter', async () => {
      const tx = readFileSync(AUTH_TX, 'utf8');
      const rcPath = AUTH_TX.replace('.tx.json', '.receipt.json');
      const args = { artifacts: [{ ref: 'tx', json: tx }] };
      if (existsSync(rcPath)) args.chain_receipts = [{ id: 'rc', base64: readFileSync(rcPath).toString('base64') }];
      const r = await handleAppraiseX402Evidence(args, { env: envWith(RP_REGISTRY) });
      assert.equal(r.error_code, undefined, JSON.stringify(r));
      assert.equal(r.banner, BANNER);
      const sig = r.report.claims.find((c) => c.id === 'authorization.signature@tx');
      assert.equal(sig.status, 'ESTABLISHED');
      assert.ok(sig.assumptions.includes('TRUST_INPUT_TOOL_DEFAULT'));
      assert.deepEqual(r.report.inputs.trust.map((t) => t.origin), ['tool_default']);
      assert.ok(r.report.inputs.supplied.length >= 1);
      for (const s of r.report.inputs.supplied) assert.equal(s.origin, 'presenter');
      assert.ok(r.report.not_covered.includes('acceptance_decision'));
      assert.deepEqual(JSON.parse(r.report_rfc8785), r.report);
      assertNoAbsPath(r); assertNoAcceptance(r.report);
    });
  }
}

// ---- server listing (transient 127.0.0.1 instance) --------------------------------------------------------------------
async function freePort() {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => res(port)); });
    s.on('error', rej);
  });
}

await test('server lists appraise_x402_evidence alongside the four unchanged tools; tools/call works over MCP', async () => {
  const port = await freePort();
  const child = spawn(process.execPath, [join(root, 'src', 'index.js')], {
    env: { ...process.env, ...envWith(AUTH_OK ? RP_REGISTRY : SYNTH_REGISTRY), PORT: String(port), HOST: '127.0.0.1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  try {
    await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('server did not start')), 10000);
      child.stdout.on('data', (d) => { if (String(d).includes('listening')) { clearTimeout(t); res(); } });
      child.on('exit', (c) => { clearTimeout(t); rej(new Error(`server exited ${c}`)); });
    });
    const client = new Client({ name: 'self-test-appraise-x402', version: '0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`)));
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name),
      ['verify_receipt', 'get_verification_log', 'verify_portable_sar_receipt', 'verify_receipt_v02', 'appraise_x402_evidence']);
    const res = await client.callTool({ name: 'appraise_x402_evidence', arguments: { artifacts: [{ ref: 'a', json: '{}' }] } });
    const body = JSON.parse(res.content[0].text);
    if (LIB_OK) { assert.equal(body.banner, BANNER); assert.equal(body.report.artifacts[0].format, 'unrecognized'); }
    assertNoAbsPath(body);
    await client.close();
  } finally {
    child.kill('SIGTERM');
  }
});

// ---- D57: anchored inclusion over the Morpheus SYNTHETIC set (operator trust decides the anchor) ------------------------
const SYN = join(X402, 'synthetic');
const SYN_OK = existsSync(join(SYN, 'inclusion.json'));
if (!(LIB_OK && SYN_OK)) skip('anchored inclusion (synthetic)', 'library or synthetic fixtures absent');
else await test('anchored inclusion: ESTABLISHED under an operator registry with the anchor; NOT_EVALUATED without', async () => {
  const args = {
    artifacts: [{ ref: 'r1', json: readFileSync(join(SYN, 'transaction.json'), 'utf8') }],
    payment_requirements: [{ id: 'req', json: readFileSync(join(SYN, 'requirements.json'), 'utf8') }],
    inclusion_evidence: [{ id: 'inc', base64: readFileSync(join(SYN, 'inclusion.json')).toString('base64') }],
  };
  const withAnchor = await handleAppraiseX402Evidence(args, { env: envWith(join(SYN, 'registry-v2.json')) });
  const c = withAnchor.report.claims.find((x) => x.type === 'settlement.anchored_inclusion');
  assert.equal(c.status, 'ESTABLISHED');
  assert.equal(c.value.anchor_depth, '12');
  assert.ok(c.assumptions.includes('TRUST_INPUT_TOOL_DEFAULT'));
  const req = withAnchor.report.claims.find((x) => x.type === 'authorization.matches_requirement');
  assert.equal(req.method, 'pinned_trust');
  assert.ok(withAnchor.report.inputs.supplied.every((x) => x.origin === 'presenter'));
  assertNoAcceptance(withAnchor);
  assertNoAbsPath(withAnchor);
  const noAnchor = await handleAppraiseX402Evidence(args, { env: envWith(join(SYN, 'registry-v1.json')) });
  const n = noAnchor.report.claims.find((x) => x.type === 'settlement.anchored_inclusion');
  assert.deepEqual([n.status, n.reason_code], ['NOT_EVALUATED', 'ANCHOR_NOT_IN_TRUST_INPUT']);
});

rmSync(tmp, { recursive: true, force: true });
console.log(`\nappraise_x402_evidence self-test: ${passed} passed, ${skipped} skipped${process.exitCode ? ', FAILURES' : ''}`);
