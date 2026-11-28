#!/usr/bin/env python3
"""RUST-126: signed fork ledger custody audit, observation-only HOLD.

Two claimed external signed highwaters bind exact known RUST-125 histories.
Local signatures and claimed independent channels cannot authorize release,
recovery, fork election, or globally latest custody.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from durable_signed_fork_audit_rust125 import validate, verify_signed
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST126_EXTERNAL_FORK_LEDGER_AUDIT_V1"
HOLD="HOLD_EXTERNAL_SIGNED_FORK_LEDGER_UNVERIFIED"
ANCESTRY=("controller","signer","root","network","acquisition")
MAX_BYTES=1048576

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),"SHA-256 required")
    return value

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def inspect(history,claim,verifier):
    need(isinstance(claim,dict) and claim.get("domain")==DOMAIN,
         "signed external claim domain mismatch")
    for field in ("independent_custody_verified","release_authorized","fork_selected"):
        need(claim.get(field) is False,"forbidden claim of authority")
    payload,receipt=verify_signed(history,claim.get("signed_highwater"),verifier)
    encoded=claim.get("payload_base64")
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,"missing bounded signed bytes")
    try:
        raw=base64.b64decode(encoded,validate=True)
    except (binascii.Error,ValueError):
        raise ValueError("invalid custody highwater encoding") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "claimed signed highwater does not match verified bytes")
    need(digest(raw)==sha(claim.get("payload_sha256")),
         "claimed digest differs from signed bytes")
    for field in ("custodian_id","retrieval_id"):
        value=claim.get(field)
        need(isinstance(value,str) and 0<len(value)<=128,"custodian ID missing")
    ancestry=claim.get("custody_ancestry")
    need(isinstance(ancestry,dict) and set(ancestry)==set(ANCESTRY),
         "complete provenance ancestry required")
    for key in ANCESTRY:sha(ancestry[key])
    return {"custodian_id":claim["custodian_id"],
            "retrieval_id":claim["retrieval_id"],
            "acquisition_nonce_sha256":sha(claim.get("acquisition_nonce_sha256")),
            "epoch_count":payload["epoch_count"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "all_conflicts_sha256":payload["all_conflicts_sha256"],
            "payload_sha256":digest(raw),
            "signature_receipt_sha256":sha(receipt),
            "signer_pin":payload["signer_pin"],
            "signed_nonce_sha256":payload["nonce_sha256"],
            "custody_ancestry":{k:ancestry[k] for k in ANCESTRY}}

def assess(previous,current,claims,verifier=verify_key_and_signature):
    old=validate(previous);latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "previous history rollback, missing entries or rewritten ancestry")
    need(isinstance(claims,list) and len(claims)==2,"two signed custodians required")
    rows=[inspect(history,claim,verifier)
          for history,claim in zip((previous,current),claims)]
    need(rows[0]["head_sha256"]==old and rows[1]["head_sha256"]==latest,
         "signed head not bound to known custody history")
    reasons={"STALE_PREDECESSOR_HIGHWATER","DIFFERENT_SIGNED_FORK_LEDGER_HEADS"}
    if rows[0]["all_conflicts_sha256"]!=rows[1]["all_conflicts_sha256"]:
        reasons.add("DIFFERENT_RETAINED_FORK_CONFLICTS")
    if rows[0]["epoch_count"]>=rows[1]["epoch_count"]:
        reasons.add("NONADVANCING_SIGNED_EPOCH")
    for key,flag in (
        ("custodian_id","REUSED_CUSTODIAN_ID"),
        ("retrieval_id","REUSED_RETRIEVAL_ID"),
        ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
        ("payload_sha256","REUSED_SIGNED_HIGHWATER_BYTES"),
        ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
        ("signer_pin","REUSED_SIGNING_PIN"),
        ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
        if rows[0][key]==rows[1][key]:reasons.add(flag)
    for field in ANCESTRY:
        if rows[0]["custody_ancestry"][field]==rows[1]["custody_ancestry"][field]:
            reasons.add("SHARED_"+field.upper()+"_ANCESTRY")
    return {"phase":"RUST-126","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":latest,
            "retained_claims":[{k:v for k,v in row.items() if k!="custody_ancestry"}
                               for row in rows],
            "ancestry_sha256":[digest(canonical(row["custody_ancestry"]))
                               for row in rows],
            "retained_conflicts":sorted(reasons),
            "locally_verified_signed_byte_parity":True,
            "independent_external_custody_verified":False,
            "external_channels_authenticated":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-126",
            "status":"HOLD_MISSING_EXTERNAL_SIGNED_FORK_LEDGER",
            "locally_verified_signed_byte_parity":False,
            "independent_external_custody_verified":False,
            "external_channels_authenticated":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","claims"):p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    inputs=(a.previous,a.current,a.claims)
    need(all(inputs) or not any(inputs),"partial custody audit inputs")
    if all(inputs):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=assess(load(a.previous),load(a.current),load(a.claims))
    else:result=missing()
    dest=Path(a.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as output:
        json.dump(result,output,sort_keys=True,indent=2);output.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-126 HOLD: independent custody remains unverified")
if __name__=="__main__":
    main()
