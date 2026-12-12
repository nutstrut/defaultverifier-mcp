/**
 * DefaultVerifier MCP Server — Phase A
 *
 * Streamable HTTP MCP server exposing five tools:
 *   - verify_receipt: local-first SAR v0.1 receipt verification (offline)
 *   - get_verification_log: read /var/www/html/verified.json locally
 *   - verify_portable_sar_receipt: Portable SAR v0.1 verification (offline, caller-supplied key policy)
 *   - verify_receipt_v02: v0.2-candidate receipt verification (offline, pinned trust snapshot)
 *   - appraise_x402_evidence: x402 evidence APPRAISAL only (development only; presenter-origin inputs,
 *     operator-configured tool_default trust; no acceptance decision)
 *
 * Authentication (D59): if DV_MCP_AUTH_TOKEN_FILE is set, every request to MCP_PATH must carry
 * `Authorization: Bearer <token>` (constant-time digest compare; checked BEFORE the body is parsed). Enabling the x402
 * evidence-reference capability (DV_X402_EVIDENCE_REFS_ENABLED=1) REQUIRES the token file: without one, evidence-reference
 * calls fail closed (AUTH_NOT_CONFIGURED). A configured but unusable token file refuses start (it guards every tool). An
 * invalid x402 limit or flag disables only appraise_x402_evidence (CONFIG_INVALID); the legacy tools keep serving
 * (Stage 2 compatibility gate). /healthz stays unauthenticated
 * (it returns only a static liveness document). The token is read once at startup; rotate by replacing the file and
 * restarting.
 *
 * Dev port: 127.0.0.1:3013
 * Does not touch production nginx/pm2/settlement-witness-mcp.
 */

import express from 'express';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { ListToolsRequestSchema, CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';

import { TOOL_DEFINITION as verifyReceiptDef, handleVerifyReceipt } from './tools/verifyReceipt.js';
import { TOOL_DEFINITION as logDef, handleGetVerificationLog } from './tools/verificationLog.js';
import {
  TOOL_DEFINITION as verifyPortableReceiptDef,
  handleVerifyPortableSarReceipt,
} from './tools/verifyPortableReceipt.js';
import { TOOL_DEFINITION as verifyReceiptV02Def, handleVerifyReceiptV02 } from './tools/verifyReceiptV02.js';
import {
  TOOL_DEFINITION as appraiseX402EvidenceDef,
  handleAppraiseX402Evidence,
} from './tools/appraiseX402Evidence.js';
import { bearerMatches, loadTokenDigest, resolveServerConfig } from './lib/x402Config.js';

const PORT = Number(process.env.PORT || 3013);
const HOST = process.env.HOST || '127.0.0.1';
const MCP_PATH = process.env.MCP_PATH || '/mcp';

// Sanitized config messages: name the variable only, never its value or a path.
const sanitized = (e) => (e?.code === 'CONFIG_INVALID' ? e.message : 'invalid configuration');
// Bearer authentication guards EVERY tool, so a broken token file is fatal (fail closed, never serve unauthenticated).
let CONFIG;
try {
  CONFIG = { tokenDigest: loadTokenDigest(process.env), limits: null, x402Error: null };
} catch (e) {
  console.error(`CONFIG_INVALID: ${sanitized(e)}; refusing to start`);
  process.exit(78); // EX_CONFIG
}
// x402 appraisal settings affect only appraise_x402_evidence (release compatibility gate: a fault in the new tool must
// not make the legacy tools unavailable). An invalid value disables that one tool -- it re-resolves its configuration
// per call and answers CONFIG_INVALID / AUTH_NOT_CONFIGURED -- while the legacy tools keep serving.
try {
  CONFIG.limits = resolveServerConfig(process.env).limits;
} catch (e) {
  CONFIG.x402Error = sanitized(e);
  console.error(`CONFIG_INVALID (appraise_x402_evidence only): ${CONFIG.x402Error}; legacy tools unaffected`);
}

const TOOLS = [verifyReceiptDef, logDef, verifyPortableReceiptDef, verifyReceiptV02Def, appraiseX402EvidenceDef];
const HANDLERS = {
  verify_receipt: handleVerifyReceipt,
  get_verification_log: handleGetVerificationLog,
  verify_portable_sar_receipt: handleVerifyPortableSarReceipt,
  verify_receipt_v02: handleVerifyReceiptV02,
  appraise_x402_evidence: (args) => handleAppraiseX402Evidence(args),
};

function buildServer() {
  const server = new Server(
    { name: 'DefaultVerifier MCP', version: '0.1.0' },
    { capabilities: { tools: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const name = req.params?.name;
    const args = req.params?.arguments || {};

    const handler = HANDLERS[name];
    if (!handler) {
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({ error: `Unknown tool: ${name}`, available: Object.keys(HANDLERS) }),
        }],
        isError: true,
      };
    }

    try {
      const result = await handler(args);
      // appraise_x402_evidence reports failures as {error_code, message}; flag them per MCP (other tools unchanged).
      const isError = name === 'appraise_x402_evidence' && typeof result?.error_code === 'string';
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }], ...(isError ? { isError: true } : {}) };
    } catch (e) {
      return {
        content: [{
          type: 'text',
          text: JSON.stringify({ error: `Tool error: ${e.message}`, tool: name }),
        }],
        isError: true,
      };
    }
  });

  return server;
}

const app = express();
if (CONFIG.tokenDigest) {
  // Before body parsing: unauthenticated requests never reach the JSON parser or the MCP server.
  app.use(MCP_PATH, (req, res, next) => {
    if (bearerMatches(req.headers.authorization, CONFIG.tokenDigest)) return next();
    res.set('WWW-Authenticate', 'Bearer').status(401).json({ error: 'unauthorized' });
  });
}
app.use(express.json({ limit: '1mb' }));

app.get('/healthz', (_req, res) => res.json({ ok: true, server: 'DefaultVerifier MCP', version: '0.1.0', phase: 'A' }));

// Stateless server (a fresh transport per request, no sessions): there is no server-to-client SSE stream to
// offer. MCP Streamable HTTP lets such a server answer GET with 405; without it, the SDK opens an SSE stream
// that can never carry a message, and reverse proxies log it as an upstream read timeout (Stage 2 finding).
// DELETE (session termination) is likewise meaningless without sessions. Runs after the bearer check.
// OPT-IN ONLY (release compatibility gate): the default keeps the legacy GET/DELETE behaviour byte-for-byte,
// because a client that treats 405 as an error cannot be ruled out. Enable with DV_MCP_STATELESS_405=1.
const STATELESS_405 = /^(1|true)$/i.test(process.env.DV_MCP_STATELESS_405 || '');
if (STATELESS_405) {
  const methodNotAllowed = (_req, res) => res.set('Allow', 'POST').status(405).json({ error: 'method not allowed' });
  app.get(MCP_PATH, methodNotAllowed);
  app.delete(MCP_PATH, methodNotAllowed);
}

app.all(MCP_PATH, async (req, res) => {
  console.log('MCP_REQ', req.body?.method, req.body?.params?.name);

  const server = buildServer();
  const transport = new StreamableHTTPServerTransport({});

  res.on('close', () => {
    try { transport.close(); } catch {}
    try { server.close(); } catch {}
  });

  try {
    await server.connect(transport);

    const acc = (req.headers.accept || '').toLowerCase();
    if (!acc.includes('text/event-stream')) {
      req.headers.accept = 'application/json, text/event-stream';
    }

    const req2 = Object.create(req);
    req2.headers = { ...req.headers, accept: 'application/json, text/event-stream' };
    await transport.handleRequest(req2, res, req.body);
  } catch (e) {
    console.error('MCP_ERROR', e?.message || e);
    if (!res.headersSent) res.status(500).json({ error: 'MCP server error' });
  }
});

// Body-parser failures (e.g. > 1 MB -> 413, malformed JSON -> 400): reply without Express's default stack-trace page,
// which exposes server filesystem paths when NODE_ENV != production. The 1 MB limit itself is unchanged.
app.use((err, _req, res, next) => {
  if (res.headersSent) return next(err);
  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 500 ? err.status : 500;
  res.status(status).json({ error: status === 413 ? 'request body too large' : status < 500 ? 'bad request' : 'server error' });
});

app.listen(PORT, HOST, () => {
  console.log(`DefaultVerifier MCP Phase A listening on http://${HOST}:${PORT}${MCP_PATH}`);
  console.log(`Tools: ${TOOLS.map((t) => t.name).join(', ')}`);
  console.log(`GET/DELETE ${MCP_PATH}: ${STATELESS_405 ? '405 (DV_MCP_STATELESS_405)' : 'legacy'}`);
  console.log(`Auth: ${CONFIG.tokenDigest ? 'bearer token required' : 'NONE (localhost development only)'}; `
    + (CONFIG.limits
      ? `x402 evidence refs: ${CONFIG.limits.refsEnabled ? 'enabled' : 'disabled'}; ref cap ${CONFIG.limits.refMaxFileBytes} B, `
        + `call cap ${CONFIG.limits.maxCallBytes} B, timeout ${CONFIG.limits.timeoutMs} ms, concurrency ${CONFIG.limits.maxConcurrent}`
      : `x402 appraisal config: CONFIG_INVALID (${CONFIG.x402Error}); appraisal calls answer CONFIG_INVALID/AUTH_NOT_CONFIGURED`));
});
