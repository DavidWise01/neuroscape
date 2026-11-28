#!/usr/bin/env python3
"""RUST-114: external custody copies of signed RUST-113 witness highwaters.

Compare two submitted signed highwater byte copies with immutable previous and
current witness-continuity histories. External custodian identities are claims,
not independently authenticated facts. All results stay HOLD.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path

from rotation_rust022 import canonical, verify_key_and_signature
from witness_continuity_rust113 import verify_signed, validate, need

DOMAIN = "NEUROSCAPE_RUST114_EXTERNAL_WITNESS_HIGHWATER_V1"
HOLD = "HOLD_EXTERNAL_WITNESS_HIGHWATER_CUSTODY_UNVERIFIED"
FIELDS = ("controller", "operator", "root", "network", "acquisition")
MAX_BYTES = 1024 * 1024

def sha(value):
    need(isinstance(value, str) and len(value) == 64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def digest(data):
    return hashlib.sha256(data).hexdigest()

def witness(copy, histories, verifier):
    need(isinstance(copy, dict) and copy.get("domain") == DOMAIN,
         "external witness-copy domain invalid")
    need(copy.get("independent_custody_verified") is False
         and copy.get("release_authorized") is False
         and copy.get("fork_selected") is False,
         "premature custody or release promotion")
    index = copy.get("history_slot")
    need(type(index) is int and index in (0, 1),
         "external witness must bind a known history slot")
    payload, signature_receipt = verify_signed(
        histories[index], copy.get("signed_highwater"), verifier)
    encoded = copy.get("payload_base64")
    need(isinstance(encoded, str) and 0 < len(encoded) <= 1400000,
         "missing or oversized witness bytes encoding")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("invalid highwater byte encoding") from None
    need(0 < len(raw) <= MAX_BYTES and raw == canonical(payload),
         "exact signed highwater bytes mismatch")
    need(digest(raw) == sha(copy.get("payload_sha256")),
         "external highwater digest mismatch")
    for field in ("custodian_id", "retrieval_id"):
        val = copy.get(field)
        need(isinstance(val, str) and 0 < len(val) <= 128,
             "invalid custodian/retrieval identity")
    nonce = sha(copy.get("acquisition_nonce_sha256"))
    ancestry = copy.get("custody_ancestry")
    need(isinstance(ancestry, dict) and set(ancestry) == set(FIELDS),
         "complete custodian ancestry required")
    for field in FIELDS: sha(ancestry[field])
    return {"history_slot": index,
            "epoch_count": payload["epoch_count"],
            "head_sha256": payload["ledger_head_sha256"],
            "full_history_sha256": payload["full_history_sha256"],
            "all_conflicts_sha256": payload["all_conflicts_sha256"],
            "signed_payload_sha256": digest(raw),
            "signature_receipt_sha256": signature_receipt,
            "signer_pin": payload["signer_pin"],
            "custodian_id": copy["custodian_id"],
            "retrieval_id": copy["retrieval_id"],
            "acquisition_nonce_sha256": nonce,
            "custody_ancestry": {field:ancestry[field] for field in FIELDS}}

def assess(previous, current, copies, verifier=verify_key_and_signature):
    old_head = validate(previous)
    now_head = validate(current)
    need(bool(previous) and len(current) > len(previous)
         and current[:len(previous)] == previous,
         "external highwater comparison cannot accept rollback or rewrite")
    need(isinstance(copies, list) and len(copies) == 2,
         "two signed custody copies required")
    rows = [witness(c, (previous, current), verifier) for c in copies]
    reasons = set()
    for row in rows:
        if row["history_slot"] == 0:
            reasons.add("STALE_EXTERNAL_HIGHWATER")
        if row["head_sha256"] != now_head:
            reasons.add("COPY_BELOW_CURRENT_LOCAL_HEAD")
    if rows[0]["head_sha256"] != rows[1]["head_sha256"]:
        reasons.add("CONFLICTING_OBSERVED_HEADS")
    if rows[0]["all_conflicts_sha256"] != rows[1]["all_conflicts_sha256"]:
        reasons.add("DIFFERENT_EXCLUSION_HISTORY")
    for key, reason in (
            ("custodian_id", "REUSED_CUSTODIAN_ID"),
            ("retrieval_id", "REUSED_RETRIEVAL_ID"),
            ("acquisition_nonce_sha256", "REPLAYED_ACQUISITION_NONCE"),
            ("signed_payload_sha256", "DUPLICATE_HIGHWATER_BYTES"),
            ("signature_receipt_sha256", "REUSED_SIGNATURE_RECEIPT"),
            ("signer_pin", "COMMON_SIGNER_PIN")):
        if rows[0][key] == rows[1][key]:
            reasons.add(reason)
    for field in FIELDS:
        if rows[0]["custody_ancestry"][field] == rows[1]["custody_ancestry"][field]:
            reasons.add("SHARED_" + field.upper() + "_ANCESTRY")
    return {"phase":"RUST-114","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old_head,
            "current_head_sha256":now_head,
            "copies":[{k:v for k,v in r.items() if k != "custody_ancestry"}
                      for r in rows],
            "ancestry_sha256":[digest(canonical(r["custody_ancestry"]))
                               for r in rows],
            "retained_conflicts":sorted(reasons),
            "locally_verified_signed_byte_parity":True,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,
            "recovery_authorized":False,
            "release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-114",
            "status":"HOLD_MISSING_EXTERNAL_WITNESS_HIGHWATER_BYTES",
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,
            "recovery_authorized":False,
            "release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser = argparse.ArgumentParser()
    for name in ("previous","current","copies"):
        parser.add_argument("--"+name)
    parser.add_argument("--output", required=True)
    parser.add_argument("--allow-hold-record", action="store_true")
    args = parser.parse_args()
    sources = (args.previous,args.current,args.copies)
    need(all(sources) or not any(sources),"partial external witness custody bundle")
    if all(sources):
        load=lambda p:json.loads(Path(p).read_text(encoding="utf-8"))
        result=assess(load(args.previous),load(args.current),load(args.copies))
    else:
        result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as file:
        json.dump(result,file,indent=2,sort_keys=True);file.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-114 HOLD: independent custody unverified")

if __name__=="__main__":
    main()
