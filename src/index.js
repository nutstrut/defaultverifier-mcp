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

const PORT = Number(process.env.PORT || 3013);
const HOST = process.env.HOST || '127.0.0.1';
const MCP_PATH = process.env.MCP_PATH || '/mcp';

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
app.use(express.json({ limit: '1mb' }));

app.get('/healthz', (_req, res) => res.json({ ok: true, server: 'DefaultVerifier MCP', version: '0.1.0', phase: 'A' }));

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
});
