"""Generate a REPRODUCIBLE, SYNTHETIC, multi-megabyte x402 inclusion-evidence fixture set for the MCP transport tests (D58).

    python3 -I -B test/gen-x402-large-fixture.py <morpheus-synthetic-dir> <out-dir> <padding-receipts>

* Reuses (read-only, by import; ``-B`` so no bytecode is written) the helper functions of the Morpheus D57 synthetic generator
  ``tests/evidence_appraisal/x402/synthetic/generate.py`` (independent Keccak/RLP/trie primitives: pycryptodome, rlp,
  eth_account). It never calls that generator's ``main`` and never writes next to it.
* Starts from the small synthetic bundle's three receipts (the x402 payment is receipt index 1), appends ``padding-receipts``
  deterministic filler receipts (a made-up emitter address, so they cannot match the payment's events), recomputes block 0's
  receipts root and re-derives the 13-header chain, so the result is a structurally valid, ANCHORABLE bundle of several MB.
* Writes into <out-dir> only (the test passes a fresh temporary directory):
    inclusion-large.json          the bundle (compact, sorted keys)
    registry-blockhash.json       ds.evm-asset-registry/2-draft, anchor {network, block_number, block_hash}
    registry-outputroot.json      ds.evm-asset-registry/3-draft, anchor {network, block_number, output_root} (OP output root v0)
    registry-outputroot-wrong.json  same with a different output_root (mismatch case)
    MANIFEST.json                 sha256 + sizes of the above
Everything is SYNTHETIC (network eip155:990057, made-up chain); nothing here was observed on any real chain. No network.
"""
import hashlib
import json
import os
import sys


def main(argv):
    if len(argv) != 4:
        sys.stderr.write("usage: gen-x402-large-fixture.py <morpheus-synthetic-dir> <out-dir> <padding-receipts>\n")
        return 2
    syn_dir, out_dir, n_pad = argv[1], argv[2], int(argv[3])
    sys.path.insert(0, syn_dir)
    import generate as g  # noqa: E402  (read-only reuse of the D57 synthetic helpers)

    with open(os.path.join(syn_dir, "inclusion.json"), "rb") as fh:
        small = json.loads(fh.read())
    receipts = list(small["receipts"])
    filler_addr = "0x" + g.keccak(b"D58 synthetic filler emitter").hex()[:40]
    cum = int(receipts[-1]["cumulativeGasUsed"], 16)
    for i in range(n_pad):
        idx = len(receipts)
        cum += 21_000 + (i % 7) * 1_000
        logs = [{"address": filler_addr,
                 "topics": ["0x" + g.keccak(b"D58 filler topic").hex(), "0x" + g.keccak(b"D58 filler %d" % i).hex()],
                 "data": "0x" + (g.keccak(b"D58 filler data a %d" % i) + g.keccak(b"D58 filler data b %d" % i)).hex(),
                 "logIndex": g.q(i + 2), "removed": False}]
        receipts.append({"type": "0x2", "status": "0x1", "cumulativeGasUsed": g.q(cum), "logs": logs,
                         "logsBloom": g.bloom(logs), "transactionIndex": g.q(idx)})
    root = "0x" + g.trie_root([g.receipt_enc(x) for x in receipts]).hex()

    headers = []
    for i, h0 in enumerate(small["headers"]):
        h = {k: v for k, v in h0.items() if k != "hash"}
        if i == 0:
            h["receiptsRoot"] = root
            h["gasUsed"] = g.q(cum)
        else:
            h["parentHash"] = headers[-1]["hash"]
        h["hash"] = "0x" + g.header_hash(h).hex()
        headers.append(h)
    top = headers[-1]
    output_root = "0x" + g.keccak(bytes(32) + bytes.fromhex(top["stateRoot"][2:]) + bytes.fromhex(top["withdrawalsRoot"][2:])
                                  + bytes.fromhex(top["hash"][2:])).hex()
    bundle = {"evidence": small["evidence"], "network": small["network"], "headers": headers, "receipts": receipts}

    with open(os.path.join(syn_dir, "registry-v2.json"), "rb") as fh:
        reg2 = json.loads(fh.read())
    assets = reg2["assets"]
    net, num = small["network"], str(int(top["number"], 16))
    out = {
        "inclusion-large.json": bundle,
        "registry-blockhash.json": {"registry": "ds.evm-asset-registry/2-draft", "assets": assets,
                                    "anchors": [{"network": net, "block_number": num, "block_hash": top["hash"]}]},
        "registry-outputroot.json": {"registry": "ds.evm-asset-registry/3-draft", "assets": assets,
                                     "anchors": [{"network": net, "block_number": num, "output_root": output_root}]},
        "registry-outputroot-wrong.json": {"registry": "ds.evm-asset-registry/3-draft", "assets": assets,
                                           "anchors": [{"network": net, "block_number": num,
                                                        "output_root": "0x" + g.keccak(b"D58 wrong output root").hex()}]},
    }
    manifest = {"synthetic": True, "padding_receipts": n_pad, "anchor_block_hash": top["hash"],
                "anchor_output_root": output_root, "files": {}}
    for name in sorted(out):
        data = json.dumps(out[name], separators=(",", ":"), sort_keys=True).encode()
        with open(os.path.join(out_dir, name), "wb") as fh:
            fh.write(data)
        manifest["files"][name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    with open(os.path.join(out_dir, "MANIFEST.json"), "w") as fh:
        json.dump(manifest, fh, sort_keys=True)
    sys.stdout.write(json.dumps(manifest, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
