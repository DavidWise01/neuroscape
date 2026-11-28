#!/usr/bin/env python3
"""RUST-118: cross-custodian signed continuity and durable HOLD reconciliation.

Compare signed RUST-117 highwater bytes and independently *claimed* acquisition
channels. Local cryptographic checks never establish independent custody,
global latest state, fork arbitration, recovery, or release authorization.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path

from rotation_rust022 import canonical, verify_key_and_signature
from challenge_continuity_rust117 import verify_signed, validate
from operator_continuity_rust105 import need

DOMAIN = "NEUROSCAPE_RUST118_CROSS_CUSTODIAN_RECONCILIATION_V1"
HOLD = "HOLD_CROSS_CUSTODIAN_RECONCILIATION_INDEPENDENCE_UNVERIFIED"
ANCESTRY = ("controller", "signer", "root", "network", "acquisition")
MAX_BYTES = 1048576

def sha(s):
    need(isinstance(s,str) and len(s)==64
         and all(ch in "0123456789abcdef" for ch in s),
         "lowercase SHA-256 required")
    return s

def digest(data):
    return hashlib.sha256(data).hexdigest()

def inspect(history, copy, verifier):
    need(isinstance(copy,dict) and copy.get("domain")==DOMAIN,
         "invalid external custodian copy")
    need(copy.get("independent_custody_verified") is False
         and copy.get("fork_selected") is False
         and copy.get("release_authorized") is False,
         "custody claim attempts to grant authority")
    payload,receipt=verify_signed(history,copy.get("signed_highwater"),verifier)
    encoded=copy.get("payload_base64")
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded copied source bytes required")
    try:
        raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):
        raise ValueError("bad signed-highwater Base64") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "copied bytes do not match verified signed highwater")
    need(digest(raw)==sha(copy.get("payload_sha256")),
         "signed highwater digest mismatch")
    for key in ("custodian_id","retrieval_id"):
        val=copy.get(key)
        need(isinstance(val,str) and 0<len(val)<=128,
             "custodian or retrieval id missing")
    nonce=sha(copy.get("acquisition_nonce_sha256"))
    lineage=copy.get("ancestry")
    need(isinstance(lineage,dict) and set(lineage)==set(ANCESTRY),
         "complete custody ancestry required")
    for key in ANCESTRY:sha(lineage[key])
    return {"custodian_id":copy["custodian_id"],
            "retrieval_id":copy["retrieval_id"],
            "acquisition_nonce_sha256":nonce,
            "epoch_count":payload["epoch_count"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "retained_conflicts_sha256":payload["retained_conflicts_sha256"],
            "payload_sha256":digest(raw),
            "signature_receipt_sha256":receipt,
            "signer_pin":payload["signer_pin"],
            "ancestry":{k:lineage[k] for k in ANCESTRY}}

def assess(previous,current,copies,verifier=verify_key_and_signature):
    old=validate(previous);latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "cross-custodian evidence does not extend frozen ancestry")
    need(isinstance(copies,list) and len(copies)==2,
         "two claimed custodian copies required")
    rows=[inspect(history,item,verifier)
          for history,item in zip((previous,current),copies)]
    need(rows[0]["head_sha256"]==old
         and rows[1]["head_sha256"]==latest,
         "external highwater head not bound to claimed history")
    reasons={"STALE_PREDECESSOR_HIGHWATER",
             "DIFFERENT_OBSERVED_HIGHWATER_HEADS"}
    if rows[0]["retained_conflicts_sha256"]!=rows[1]["retained_conflicts_sha256"]:
        reasons.add("DIFFERENT_CONFLICT_HISTORY")
    for key,label in (
        ("custodian_id","REUSED_CUSTODIAN_ID"),
        ("retrieval_id","REUSED_RETRIEVAL_ID"),
        ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
        ("payload_sha256","IDENTICAL_SIGNED_HIGHWATER_BYTES"),
        ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
        ("signer_pin","COMMON_SIGNING_PIN")):
        if rows[0][key]==rows[1][key]:reasons.add(label)
    for field in ANCESTRY:
        if rows[0]["ancestry"][field]==rows[1]["ancestry"][field]:
            reasons.add("SHARED_"+field.upper()+"_ANCESTRY")
    # Preserve copies in discovery order; do not select a winning branch.
    return {"phase":"RUST-118","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":latest,
            "retained_copies":[{k:v for k,v in row.items() if k!="ancestry"}
                               for row in rows],
            "ancestry_sha256":[digest(canonical(row["ancestry"])) for row in rows],
            "retained_conflicts":sorted(reasons),
            "locally_verified_byte_parity":True,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-118",
            "status":"HOLD_MISSING_CROSS_CUSTODIAN_SIGNED_EVIDENCE",
            "locally_verified_byte_parity":False,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for name in ("previous","current","copies"):p.add_argument("--"+name)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    source=(args.previous,args.current,args.copies)
    need(all(source) or not any(source),"partial signed custody bundle")
    if all(source):
        read=lambda name:json.loads(Path(name).read_text(encoding="utf-8"))
        result=assess(read(args.previous),read(args.current),read(args.copies))
    else:result=missing()
    out=Path(args.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-118 HOLD: external custody independence unverified")
if __name__=="__main__":main()
