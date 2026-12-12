"""Fixed driver for the appraise_x402_evidence MCP tool (development only).

Run as:  python3 -I appraise_x402_driver.py <library-path>[<os.pathsep><library-path>...]

* The library location arrives as argv (``-I`` ignores PYTHONPATH and the user site); each entry is inserted into sys.path.
* Inputs arrive on stdin as one JSON object; every byte string is base64. No files are read, no network is used.
* The single trust input is always constructed as ``tool_default`` (operator-configured); every supplied input and every
  artifact is presenter-origin. This driver never calls ``accept``.
* stdout carries exactly one of:
    exit 0: the library's serialize_result bytes (RFC 8785), verbatim;
    exit 2: {"usage_error": <code>, "message": <text>}            (library UsageError or driver input check);
    exit 1: {"internal_error": <exception class name>}            (no traceback, no message, no paths).
"""
import base64
import binascii
import json
import os
import sys

SUPPLIED_KINDS = ("payment_requirements", "chain_receipt", "inclusion_evidence")


def _emit(obj, code):
    sys.stdout.write(json.dumps(obj, sort_keys=True))
    sys.stdout.flush()
    return code


def _b64(value):
    if type(value) is not str:
        raise ValueError("b64 must be a string")
    return base64.b64decode(value.encode("ascii"), validate=True)


def main(argv):
    if len(argv) != 2 or not argv[1]:
        return _emit({"usage_error": "DRIVER_ARGV", "message": "driver requires exactly one library-path argument"}, 2)
    for p in reversed(argv[1].split(os.pathsep)):
        if p:
            sys.path.insert(0, p)
    try:
        import ds_evidence_appraisal as lib
    except Exception as e:  # library absent or its dependencies missing
        return _emit({"usage_error": "LIBRARY_UNAVAILABLE",
                      "message": "appraisal library could not be imported (%s)" % type(e).__name__}, 2)

    try:
        req = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        if type(req) is not dict or set(req) != {"artifacts", "trust", "supplied"}:
            raise ValueError("request shape")
        artifacts = [lib.presenter_artifact(a["ref"], _b64(a["b64"])) for a in req["artifacts"]]
        t = req["trust"]
        trust = [lib.tool_default_asset_registry(t["id"], _b64(t["b64"]))]
        supplied = []
        for s in req["supplied"]:
            if s["kind"] not in SUPPLIED_KINDS:
                return _emit({"usage_error": "INPUT_KIND_UNKNOWN", "message": "supplied kind not in driver allowlist"}, 2)
            supplied.append(lib.presenter_x402_input(s["id"], s["kind"], _b64(s["b64"])))
    except (ValueError, KeyError, TypeError, binascii.Error, UnicodeDecodeError):
        return _emit({"usage_error": "DRIVER_INPUT", "message": "driver request malformed"}, 2)

    try:
        result = lib.appraise_x402(artifacts, trust, supplied)
        out = lib.serialize_result(result)
    except lib.UsageError as e:
        return _emit({"usage_error": str(e.code), "message": str(e)}, 2)
    except Exception as e:
        return _emit({"internal_error": type(e).__name__}, 1)
    sys.stdout.buffer.write(out)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except SystemExit:
        raise
    except BaseException as e:  # never print a traceback
        sys.exit(_emit({"internal_error": type(e).__name__}, 1))
