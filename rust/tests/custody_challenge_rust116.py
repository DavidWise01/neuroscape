#!/usr/bin/env python3
"""RUST-116 — signed quarantine fork challenge-response, authority HOLD.

Two claimed custodians answer nonce-bound challenges for RUST-115 signed
highwaters. A valid local signature is not proof of independent external
storage, global freshness, fork resolution, recovery or release.
"""
import argparse
import hashlib
import json
from pathlib import Path
from century_source_freeze_rust100 import canonical
from external_custody_quarantine_rust115 import validate, verify_signed, need
from rotation_rust022 import verify_key_and_signature

DOMAIN = "NEUROSCAPE_RUST116_CUSTODY_CHALLENGE_V1"
HOLD = "HOLD_CUSTODY_CHALLENGE_EXTERNAL_INDEPENDENCE_UNVERIFIED"
ANCESTRY = ("controller", "operator", "root", "network", "acquisition")

def sha(value):
    need(isinstance(value, str) and len(value) == 64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def challenge(history, signed, nonce, verifier=verify_key_and_signature):
    head = validate(history)
    payload, signature_receipt = verify_signed(history, signed, verifier)
    need(payload["ledger_head_sha256"] == head, "highwater head mismatch")
    return {
        "domain": DOMAIN, "phase": "RUST-116",
        "challenge_nonce_sha256": sha(nonce),
        "highwater_sha256": digest(payload),
        "highwater_signature_receipt_sha256": signature_receipt,
        "history_head_sha256": head,
        "history_sha256": payload["history_sha256"],
        "conflicts_sha256": payload["all_conflicts_sha256"],
        "epoch_count": len(history),
        "independent_external_custody_verified": False,
        "fork_selected": False, "release_authorized": False,
    }

def inspect(history, signed, response, verifier):
    need(isinstance(response, dict) and response.get("domain") == DOMAIN,
         "challenge response domain required")
    need(response.get("independent_custody_verified") is False
         and response.get("fork_selected") is False
         and response.get("release_authorized") is False,
         "false challenge-response authority")
    expected = challenge(history, signed,
                         sha(response.get("challenge_nonce_sha256")), verifier)
    need(response.get("challenge") == expected,
         "challenge payload or nonce substitution")
    need(response.get("challenge_sha256") == digest(expected),
         "challenge digest mismatch")
    controller = sha(response.get("custodian_pin"))
    ancestry = response.get("ancestry")
    need(isinstance(ancestry, dict) and set(ancestry) == set(ANCESTRY),
         "custodian ancestry incomplete")
    for field in ANCESTRY: sha(ancestry[field])
    receipt = verifier(response.get("public_key"), response.get("signature"),
                       controller, canonical(expected))
    return {"custodian_pin": controller,
            "challenge_nonce_sha256": expected["challenge_nonce_sha256"],
            "challenge_sha256": digest(expected),
            "highwater_sha256": expected["highwater_sha256"],
            "history_head_sha256": expected["history_head_sha256"],
            "history_sha256": expected["history_sha256"],
            "conflicts_sha256": expected["conflicts_sha256"],
            "epoch_count": expected["epoch_count"],
            "signature_receipt_sha256": sha(receipt),
            "ancestry": {k: ancestry[k] for k in ANCESTRY}}

def assess(previous, current, signed_records, responses,
           verifier=verify_key_and_signature):
    old = validate(previous)
    new = validate(current)
    need(bool(previous) and len(current) > len(previous)
         and current[:len(previous)] == previous,
         "historical custody rollback or altered prefix")
    need(isinstance(signed_records, list) and len(signed_records) == 2
         and isinstance(responses, list) and len(responses) == 2,
         "two signed highwaters and challenge responses required")
    rows = [inspect(history, signed, response, verifier) for history, signed, response
            in zip((previous, current), signed_records, responses)]
    need(rows[0]["history_head_sha256"] == old
         and rows[1]["history_head_sha256"] == new,
         "challenge response not bound to predecessor and successor")
    reasons = set()
    if rows[0]["challenge_nonce_sha256"] == rows[1]["challenge_nonce_sha256"]:
        reasons.add("REPLAYED_CHALLENGE_NONCE")
    if rows[0]["custodian_pin"] == rows[1]["custodian_pin"]:
        reasons.add("REUSED_CUSTODIAN_PIN")
    if rows[0]["signature_receipt_sha256"] == rows[1]["signature_receipt_sha256"]:
        reasons.add("REUSED_RESPONSE_SIGNATURE")
    if rows[0]["history_head_sha256"] != rows[1]["history_head_sha256"]:
        reasons.add("DIFFERENT_OBSERVED_HIGHWATER_HEADS")
    if rows[0]["conflicts_sha256"] != rows[1]["conflicts_sha256"]:
        reasons.add("DIFFERENT_RETAINED_CONFLICT_HISTORY")
    for field in ANCESTRY:
        if rows[0]["ancestry"][field] == rows[1]["ancestry"][field]:
            reasons.add("SHARED_" + field.upper() + "_ANCESTRY")
    return {
        "phase": "RUST-116", "domain": DOMAIN, "status": HOLD,
        "previous_head_sha256": old, "current_head_sha256": new,
        "responses": [{k: v for k, v in row.items() if k != "ancestry"}
                      for row in rows],
        "ancestry_sha256": [digest(row["ancestry"]) for row in rows],
        "retained_conflicts": sorted(reasons),
        "challenge_signatures_locally_verified": True,
        "independent_external_custody_verified": False,
        "globally_authenticated_latest": False,
        "fork_selected": False, "recovery_authorized": False,
        "release_authorized": False, "live_gameplay_authorized": False,
    }

def missing():
    return {
        "phase": "RUST-116",
        "status": "HOLD_MISSING_EXTERNAL_CUSTODY_CHALLENGE_RESPONSES",
        "challenge_signatures_locally_verified": False,
        "independent_external_custody_verified": False,
        "globally_authenticated_latest": False,
        "fork_selected": False, "recovery_authorized": False,
        "release_authorized": False, "live_gameplay_authorized": False,
    }

def main():
    parser = argparse.ArgumentParser()
    for name in ("previous", "current", "signed-records", "responses"):
        parser.add_argument("--" + name)
    parser.add_argument("--output", required=True)
    parser.add_argument("--allow-hold-record", action="store_true")
    args = parser.parse_args()
    paths = (args.previous, args.current, args.signed_records, args.responses)
    need(all(paths) or not any(paths), "partial challenge evidence bundle")
    if all(paths):
        read = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))
        result = assess(read(args.previous), read(args.current),
                        read(args.signed_records), read(args.responses))
    else:
        result = missing()
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("x", encoding="utf-8") as file:
        json.dump(result, file, sort_keys=True, indent=2)
        file.write("\n")
    print(json.dumps(result, sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-116 HOLD: external custodian independence unverified")

if __name__ == "__main__":
    main()
