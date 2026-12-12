# DefaultVerifier MCP — Phase A

Agent-native MCP server for DefaultVerifier. Phase A starts with verification, not emission.

## What this is

An MCP server that exposes DefaultVerifier's verification surface to AI agents. It verifies signed settlement receipts locally — offline, no network required. This is a **verifier** MCP: it never issues, signs or emits receipts and never contacts SettlementWitness. Issuance/emission is a different service (the hosted SettlementWitness MCP, port 3003, not part of this repo). Verification ≠ issuance; offline verification ≠ hosted evaluation.

This server is a local dev server and is not deployed to production by this repo.

**Doctrine:**
```
Capability ≠ Authority
Authority ≠ Execution
Execution ≠ Verification
Verification must leave evidence
```

## Phase A tools

| Tool | Scope | Trust root | Network |
|------|-------|-----------|---------|
| `verify_receipt` | Default Settlement v0.1 (wallet-bound) | bundled v0.1 registry (`keys/sar-keys.json`) | none |
| `verify_portable_sar_receipt` | Portable SAR v0.1 (six-field profile) | caller-supplied `key_policy` (no default) | none |
| `verify_receipt_v02` | Default Settlement `0.2-candidate` | pinned registry snapshot (`keys/v02/`) | none |
| `get_verification_log` | local log read (not a verifier) | n/a | none |

The three verifiers are separate and never upgrade or reinterpret each other's receipts. None can issue a receipt.

### `verify_receipt`

Verify a signed SAR v0.1 receipt locally.

- Offline — no network calls
- Canonicalizes using RFC 8785 / JCS
- Verifies Ed25519 signature against bundled public key registry
- Returns typed result with `status` (tool outcome) and `verdict` (issuer's signed outcome)

**Key semantics:**
- `status=PASS` means the signature and digest are cryptographically valid
- `verdict` is the issuer-signed outcome from the receipt itself (PASS/FAIL/INDETERMINATE)
- A valid FAIL receipt returns `{ status:"PASS", verdict:"FAIL" }`
- A tampered receipt returns `{ status:"INVALID" }`

### `verify_portable_sar_receipt`

Verify a **Portable SAR v0.1** (six-field, original/portable profile) receipt. Separate from `verify_receipt`
(neither handler calls the other).

- Offline, no network; no receipt issuance.
- No bundled trust store: the caller **must** supply `key_policy` (`kid -> {pubkey_b64url, profiles, source}`).
- `counterparty` / `_ext`, if present, are reported as unsigned metadata and never as an attested wallet binding.

### `verify_receipt_v02`

Verify a Default Settlement **v0.2-candidate** receipt (`receipt_version: "0.2-candidate"`, profiles
`settlement-witness-verified-v0.2` and `settlement-witness-verified-v0.2-counterparty-bound`) locally.
Additive: `verify_receipt` (v0.1) is unchanged, and v0.1 / portable receipts sent here are rejected as
`NOT_A_V02_RECEIPT`, never upgraded.

- Offline only, no network fetch, no receipt issuance, never contacts SettlementWitness. `0.2-candidate` is
  supported literally; it is not renamed to a finalized `0.2`. Not deployed by this change.
- Signed `properties` feed the deterministic boundary; a valid `FAIL` or `INDETERMINATE` receipt is still a valid receipt.
- Trust root is the bundled, pinned **full registry** snapshot
  `keys/v02/sar-keys-v02-snapshot.json` (not JWKS: only the registry carries key status, use and
  authorized profiles). Provenance and sha256 are in the result (`issuer.trust_snapshot`) and in
  `keys/v02/sar-keys-v02-snapshot.provenance.json`. No caller key override, no refresh.
- `receipt_valid` is receipt validity. `issuer_verdict` is the issuer's signed verdict. They are independent:
  a valid FAIL or INDETERMINATE receipt has `receipt_valid: true`. There is no overloaded `status: PASS`.
- `signed_properties` / `boundary` map `pass`/`fail`/`unknown` to `established`/`contradicted`/`not_established`.
  `unknown` is never false. `boundary.not_implied` lists what the receipt does not imply
  (runtime execution, payment finality and legal finality unless signed `pass`; always current admissibility,
  external effect, general agent safety, endorsement, certification).
- `unsigned_fields_present` lists top-level fields outside the signed core (e.g. `_unsigned`, `payment`);
  they never affect validity.
- `established` means *established as an authentic issuer-signed property of the receipt*, not independently
  verified external truth. Digests must be `sha256:` + 64 lowercase hex. Input nested deeper than 64 containers is
  `MALFORMED_JSON`; out-of-range numbers are rejected in the signed core and inert in unsigned fields; a signed
  property named `__proto__` is preserved like any other.
- Unknown `verifier_kid` fails closed (`UNKNOWN_KEY`); reserved / withdrawn keys (e.g. `-04`) are `KEY_NOT_ACTIVE`;
  a key not authorized for the receipt's profile is `PROFILE_NOT_AUTHORIZED`; a retired key verifies
  historically with `issuer.key_currency: "historical"`.

Contract: `specs/default-settlement-v02-verification/v0.2-candidate/SPEC.md` in the Morpheus repository.
The shared vectors (`fixtures/v02/vectors.json`, byte copy of the normative suite) are the cross-language
contract: `npm run test:v02` requires a result deep-equal to the reference (Python) implementation's for every case.

### `get_verification_log`

Return entries from DefaultVerifier's local verification log (`/var/www/html/verified.json`).

- Local file only in Phase A
- Preserves the file's disclaimer and non-endorsement language
- Does not add endorsement language

## Development tool: `appraise_x402_evidence` (D57–D59, NOT DEPLOYED, NOT REGISTERED)

Additive and appraisal-only; the four tools above are byte-unchanged. It computes a `ds-evidence-appraisal/1-draft` report for
x402 `exact` / EVM / EIP-3009 evidence (profile `ds.x402.exact-evm-eip3009.v0.1-candidate` `3-draft`, ratified for internal development only) with the internal,
unpublished Python library `ds_evidence_appraisal` (Morpheus repo), run as a `python3 -I` subprocess.

* **The MCP caller is the presenter.** Artifacts, payment requirements, chain receipts and inclusion evidence passed as
  arguments are all `presenter` origin. Trust is never an argument: the asset registry (optionally with relying-party block
  anchors, registry `3-draft`) is read from the operator-configured file `DV_X402_TRUST_PATH` and recorded as `tool_default`.
* **No acceptance.** The x402 acceptance predicate (`accept_x402`) requires relying-party trust with a pinned digest and the
  relying party's own requirements; an MCP presenter cannot supply those, so the tool never calls it and returns no
  accept/valid/pass field. The banner states the report is not a credential, acceptance, proof of payment, finality or delivery.
* **Configuration:** `DV_X402_TRUST_PATH` (required), `DV_APPRAISAL_PYTHONPATH` (required; the library `src` path),
  `DV_APPRAISAL_PYTHON` (optional; point it at an isolated venv holding `rfc8785` and `cryptography` — `python3 -I` hides the
  user site-packages).
* **Limits:** 1–8 artifacts, ≤ 8 items per supplied kind, 4 MiB per item, 16 MiB total, 60 s timeout. **Inline arguments are
  still capped by the shared `express.json` body limit (1 MB, unchanged).** Larger evidence, such as an authentic Base mainnet
  inclusion bundle, is passed by digest reference (`evidence_refs`, below), not inline.
* **Errors** are returned as `{error_code, message}` with `isError: true` on the tool result (D58).
* Tests: `npm run test:appraise-x402` (needs the Morpheus library path; skips with a message when absent).
* Gates: development only. Registration, publication, deployment and exposure (nginx) are not authorized; the library has no
  licence grant (`LICENSE-STATUS.md`).

### Evidence references, authentication and limits (D58/D59, development only)

Large evidence (e.g. a 599-header Base output-root bundle, 11.7 MB) is passed **by reference**, never inline and never by URL:
`evidence_refs: [{id, kind, sha256}]` selects `<sha256>.json` or `<sha256>.json.gz` in the operator directory
`DV_X402_EVIDENCE_DIR` (absolute, not group/world-writable; files are single-link regular files, opened `O_NOFOLLOW`, SHA-256
checked over the decompressed bytes). A digest proves byte identity, not provenance; referenced evidence is presenter-origin.

| Variable | Default | Hard bound | Meaning |
|---|---|---|---|
| `DV_X402_EVIDENCE_REFS_ENABLED` | off | — | `1`/`true` enables `evidence_refs`; otherwise `EVIDENCE_REFS_DISABLED` |
| `DV_MCP_AUTH_TOKEN_FILE` | unset | — | bearer-token file; **required** for evidence refs (without it a refs call answers `AUTH_NOT_CONFIGURED`); an unusable configured file refuses start (exit 78) |
| `DV_X402_REF_MAX_FILE_BYTES` | 8 MiB | 64 KiB .. 16 MiB | per reference: stored bytes and decompressed bytes |
| `DV_X402_MAX_CALL_BYTES` | 16 MiB | 1 MiB .. 17 MiB, ≥ per-ref cap | cumulative decoded input per call |
| `DV_X402_APPRAISAL_TIMEOUT_MS` | 60000 | 1000 .. 120000 | subprocess timeout (SIGKILL) |

Concurrency is fixed at 2 (third call → `BUSY`, no queue). An invalid or out-of-bound value disables the appraisal tool (message
names only the variable); the other tools are unaffected. For the authentic 11.7 MB bundle set `DV_X402_REF_MAX_FILE_BYTES=12582912` (12 MiB); above 12 MiB
also raise the timeout (a dense 15.4 MiB synthetic bundle needed ~64 s). Measurements: D59 transport report.

* **Authentication:** with a token file configured, every request to `/mcp` needs `Authorization: Bearer <token>` (checked
  before body parsing; SHA-256 digests compared with `timingSafeEqual`; 401 + `WWW-Authenticate: Bearer` otherwise).
  The file must be an absolute, non-symlink, single-link regular file owned by the server user with mode `0600`/`0400`,
  containing one token of 32–512 `[A-Za-z0-9._~+/=-]` characters (e.g. `openssl rand -base64 48 | tr -d '\n'`). It is read
  once at startup (rotate = replace file + restart). `/healthz` is unauthenticated. Without a token file and with refs off
  the server runs unauthenticated, as before — localhost development only.
* **GET / DELETE `/mcp`:** legacy behaviour by default (GET opens an SSE stream, DELETE answers 200), unchanged for existing
  clients. `DV_MCP_STATELESS_405=1` opts in to 405 `Allow: POST` (the server is stateless and offers no SSE stream or
  sessions; MCP Streamable HTTP clients treat 405 on GET as "no stream"). The bearer check still runs first.
* **Fault isolation (compatibility gate):** an invalid `DV_X402_*` value disables only `appraise_x402_evidence` (it answers
  `CONFIG_INVALID`); the four verification tools keep serving. Only an unusable `DV_MCP_AUTH_TOKEN_FILE` stops the server
  (exit 78), because authentication guards every tool and the server never falls back to serving unauthenticated.
* **Retention (operator policy):** the server never writes, renames or deletes anything in `DV_X402_EVIDENCE_DIR`. The
  operator owns placement and deletion. Recommended: create the directory with `install -d -m 0700`, store copies (not hard
  links), keep a file only as long as a pending appraisal needs it (default suggestion: 7 days), and prune with
  `node scripts/prune-evidence-dir.mjs --dir <dir> --older-than-days 7` (dry run; add `--apply` to delete). The script
  only removes regular files named `<64 hex>.json` / `<64 hex>.json.gz` directly inside `<dir>` older than N days; it never
  follows symlinks (a symlinked `<dir>` is refused) and never recurses.
* **JSON-RPC batch limit (owner-approved 2026-12-12, this server only):** a POST whose body is a JSON-RPC batch of more
  than **100** messages is rejected with HTTP 400 and a JSON-RPC error (`id: null`), before any message is processed. The
  limit comes from the pinned SDK (`@modelcontextprotocol/sdk` 1.32.2, `MAX_BATCH_SIZE = 100`, introduced in 1.30.1 as the
  GHSA-f897-62hf-6gxq fix) and is not configurable. Batches of 1–100 behave as before; batching was removed from the MCP
  protocol in revision 2025-06-18. The owner approved this limit for the separate appraisal MCP (planned exact-match route
  `/appraisal-mcp`, own process and registry name) only. **It does not apply to, and must not be introduced on, the existing
  hosted `https://defaultverifier.com/mcp`** (the separate `settlement-witness-mcp` server, SDK held at 1.26.0, which keeps
  accepting a 101-message batch; its own availability bound is a larger, separate cap). Compatibility-gate evidence:
  Morpheus `tools/mcp_compat/run_compat.sh dv` with `COMPAT_OWNER_APPROVED=appraisal-batch-cap-100` (PASS; without the
  approval the same run BLOCKs on `batch-101`).
* Tests: `npm run test:appraise-x402-refs` (D58 transport) and `npm run test:appraise-x402-d59` (auth, flag, bounds,
  authentic bundle by reference over MCP, prune).

## Boundaries (what DefaultVerifier does NOT claim)

- Does not prove payment finality
- Does not prove legal settlement finality
- Does not execute tasks
- Does not approve actions
- Does not release or custody funds
- Does not imply partnership, endorsement, or official integration
- Does not issue TrustScores

## How to run

```bash
npm install
npm test       # run self-tests (requires all tests to pass before commit)
npm start      # starts on 127.0.0.1:3013 (dev only — do not deploy directly)
```

Health check: `curl http://127.0.0.1:3013/healthz`

MCP endpoint: `http://127.0.0.1:3013/mcp`

## Local-first design

`verify_receipt`, `verify_portable_sar_receipt` and `verify_receipt_v02` require no network. `verify_receipt` uses:
- `keys/sar-keys.json` — bundled public key registry (kid-01, kid-02, kid-03)
- Node.js built-in `crypto` for Ed25519 verification
- `canonicalize` npm package (RFC 8785/JCS) for byte-for-byte parity with the Python verifier

## Key registry

`keys/sar-keys.json` (used by `verify_receipt`, v0.1) bundles three historical production keys:
- `sar-prod-ed25519-01` — original key
- `sar-prod-ed25519-02` — documented non-operational duplicate of `-03`'s public key
- `sar-prod-ed25519-03` — **retired** historical signer (superseded by `-05`; historical verification only)

This is a v0.1 historical set, not the current signer list. The current production registry also lists
`sar-prod-ed25519-05` (active for v0.1) and `sar-prod-ed25519-06` (active, the only key authorized for v0.2
profiles); `-04` was withdrawn before activation. `verify_receipt_v02` uses the full pinned registry snapshot in
`keys/v02/` and never fetches keys.

## Fixtures

| File | Expected result |
|------|----------------|
| `sar-v0.1-pass.json` | status PASS, verdict PASS |
| `sar-v0.1-fail.json` | status PASS, verdict FAIL |
| `sar-v0.1-indeterminate.json` | status PASS, verdict INDETERMINATE |
| `sar-v0.1-current-kid03.json` | status PASS, kid sar-prod-ed25519-03 |
| `tampered-receipt.json` | status INVALID |

## Future phases

- Phase B: `resolve_receipt` — resolve a receipt_id to its canonical source
- Phase C: `resolve_chain` — follow a receipt chain
- Phase D: `check_issuer` — issuer registry lookup
- Phase E: `emit_receipt_optional` — optional emission surface
- Phase F: TrustProfile

## Port assignment

Dev port: `127.0.0.1:3013` (not proxied — do not expose without nginx config review)

Production `settlement-witness-mcp` remains on port 3003 and is not modified by this repo.
