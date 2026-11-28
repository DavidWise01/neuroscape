#!/usr/bin/env python3
"""RUST-122 — claimed external highwater parity and fork-retention audit.

This verifier compares exactly two signed RUST-121 checkpoints against known
immutable predecessor/successor ledgers. It preserves conflicting claims.
Custodian-supplied metadata and local signature verification cannot prove
independent external custody, live acquisition or global freshness.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path

from rotation_rust022 import canonical, verify_key_and_signature
from custody_audit_continuity_rust121 import validate, verify_signed
from operator_continuity_rust105 import need

DOMAIN = "NEUROSCAPE_RUST122_EXTERNAL_CUSTODY_ANCHOR_V1"
HOLD = "HOLD_EXTERNAL_CUSTODY_ANCHOR_INDEPENDENCE_UNVERIFIED"
ANCESTRY = ("controller", "signer", "root", "network", "acquisition")
MAX_BYTES = 1048576

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def inspect(history, copy, verifier):
    need(isinstance(copy,dict) and copy.get("domain")==DOMAIN,
         "invalid external anchor copy domain")
    need(copy.get("independent_custody_verified") is False
         and copy.get("release_authorized") is False
         and copy.get("fork_selected") is False,
         "external anchor cannot grant custody or release authority")
    payload, signature_receipt = verify_signed(
        history, copy.get("signed_highwater"), verifier)
    encoded=copy.get("payload_base64")
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded encoded highwater required")
    try:
        raw=base64.b64decode(encoded,validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid signed highwater bytes encoding") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "exact signed custody highwater bytes differ")
    need(digest(raw)==sha(copy.get("payload_sha256")),
         "highwater bytes digest mismatch")
    for key in ("custodian_id","retrieval_id"):
        v=copy.get(key)
        need(isinstance(v,str) and 0<len(v)<=128,
             "nonempty custodian and retrieval identifiers required")
    nonce=sha(copy.get("acquisition_nonce_sha256"))
    ancestry=copy.get("custody_ancestry")
    need(isinstance(ancestry,dict) and set(ancestry)==set(ANCESTRY),
         "complete custody ancestry required")
    for key in ANCESTRY:sha(ancestry[key])
    return {"custodian_id":copy["custodian_id"],
            "retrieval_id":copy["retrieval_id"],
            "acquisition_nonce_sha256":nonce,
            "epoch_count":payload["epoch_count"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "retained_conflicts_sha256":payload["retained_conflicts_sha256"],
            "payload_sha256":digest(raw),
            "signature_receipt_sha256":signature_receipt,
            "signer_pin":payload["signer_pin"],
            "signed_nonce_sha256":payload["nonce_sha256"],
            "custody_ancestry":{key:ancestry[key] for key in ANCESTRY}}

def assess(previous,current,copies,verifier=verify_key_and_signature):
    old=validate(previous)
    latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "known RUST-121 history rollback or altered predecessor")
    need(isinstance(copies,list) and len(copies)==2,
         "exactly two signed external anchor copies required")
    rows=[inspect(history,copy,verifier)
          for history,copy in zip((previous,current),copies)]
    need(rows[0]["head_sha256"]==old
         and rows[1]["head_sha256"]==latest,
         "claimed signed highwater does not match frozen ledger")
    reasons={"STALE_PREDECESSOR_HIGHWATER",
             "COMPETING_OBSERVED_HIGHWATER_HEADS"}
    if rows[0]["retained_conflicts_sha256"]!=rows[1]["retained_conflicts_sha256"]:
        reasons.add("DIVERGENT_RETAINED_CONFLICT_HISTORY")
    if rows[0]["epoch_count"]>=rows[1]["epoch_count"]:
        reasons.add("NONADVANCING_EXTERNAL_EPOCH")
    for key,label in (
        ("custodian_id","REUSED_CUSTODIAN_ID"),
        ("retrieval_id","REUSED_RETRIEVAL_ID"),
        ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
        ("payload_sha256","DUPLICATE_SIGNED_HIGHWATER_BYTES"),
        ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
        ("signer_pin","COMMON_SIGNER_PIN"),
        ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
        if rows[0][key]==rows[1][key]:
            reasons.add(label)
    for key in ANCESTRY:
        if rows[0]["custody_ancestry"][key]==rows[1]["custody_ancestry"][key]:
            reasons.add("SHARED_"+key.upper()+"_ANCESTRY")
    return {"phase":"RUST-122","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":latest,
            "retained_copies":[{k:v for k,v in row.items() if k!="custody_ancestry"}
                               for row in rows],
            "ancestry_sha256":[digest(canonical(row["custody_ancestry"]))
                               for row in rows],
            "retained_conflicts":sorted(reasons),
            "locally_verified_signed_byte_parity":True,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-122",
            "status":"HOLD_MISSING_EXTERNAL_SIGNED_CUSTODY_ANCHORS",
            "locally_verified_signed_byte_parity":False,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","copies"):p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    inputs=(args.previous,args.current,args.copies)
    need(all(inputs) or not any(inputs),"partial external anchor bundle")
    if all(inputs):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=assess(load(args.previous),load(args.current),load(args.copies))
    else:
        result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-122 HOLD: external custody independently unverified")
if __name__=="__main__":
    main()
