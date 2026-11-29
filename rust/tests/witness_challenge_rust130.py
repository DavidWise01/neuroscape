#!/usr/bin/env python3
"""RUST-130: bounded signed highwater witness challenge qualification.

Source: immutable RUST-127 histories. Signature verification and byte parity
do not prove independent external custody, freshness, or authority. HOLD.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from persistent_signed_fork_audit_rust129 import validate, verify_signed
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST130_WITNESS_CHALLENGE_V1"
HOLD="HOLD_WITNESS_INDEPENDENCE_UNVERIFIED"
ANCESTRY=("controller","signer","root","network","acquisition")
MAX_BYTES=1048576

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(x in "0123456789abcdef" for x in value),
         "lowercase SHA-256 digest required")
    return value

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def inspect(history,claim,verifier):
    need(isinstance(claim,dict) and claim.get("domain")==DOMAIN,
         "signed fork-continuity claim domain invalid")
    for key in ("independent_custody_verified","fork_selected","release_authorized"):
        need(claim.get(key) is False,"unauthorized custody authority claim")
    payload,receipt=verify_signed(history,claim.get("signed_highwater"),verifier)
    encoded=claim.get("payload_base64")
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded highwater bytes required")
    try:
        raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):
        raise ValueError("invalid highwater byte encoding") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "signed custody highwater byte parity mismatch")
    need(digest(raw)==sha(claim.get("payload_sha256")),
         "signed highwater source digest mismatch")
    challenge_nonce=sha(claim.get("challenge_nonce_sha256"))
    challenge_receipt=sha(claim.get("challenge_receipt_sha256"))
    expected=digest(canonical({
        "domain":DOMAIN,
        "challenge_nonce_sha256":challenge_nonce,
        "payload_sha256":digest(raw),
        "acquisition_nonce_sha256":sha(claim.get("acquisition_nonce_sha256")),
        "custodian_id":claim.get("custodian_id")
    }))
    need(challenge_receipt==expected,
         "custodian-supplied challenge receipt failed binding")
    for key in ("custodian_id","retrieval_id"):
        value=claim.get(key)
        need(isinstance(value,str) and 0<len(value)<=128,
             "custodian/retrieval identity missing")
    provenance=claim.get("custody_ancestry")
    need(isinstance(provenance,dict) and set(provenance)==set(ANCESTRY),
         "five custody ancestry dimensions required")
    for key in ANCESTRY:sha(provenance[key])
    return {
        "custodian_id":claim["custodian_id"],"retrieval_id":claim["retrieval_id"],
        "acquisition_nonce_sha256":sha(claim.get("acquisition_nonce_sha256")),
        "epoch_count":payload["epoch_count"],"head_sha256":payload["head_sha256"],
        "history_sha256":payload["history_sha256"],
        "conflicts_sha256":payload["conflicts_sha256"],
        "payload_sha256":digest(raw),"signature_receipt_sha256":sha(receipt),
        "signer_pin":payload["signer_pin"],
        "signed_nonce_sha256":payload["nonce_sha256"],
        "challenge_nonce_sha256":challenge_nonce,
        "challenge_receipt_sha256":challenge_receipt,
        "custody_ancestry":{key:provenance[key] for key in ANCESTRY},
    }

def assess(previous,current,claims,verifier=verify_key_and_signature):
    old=validate(previous);now=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "signed external audit history rollback or rewrite")
    need(isinstance(claims,list) and len(claims)==2,
         "exactly two signed custody claims required")
    rows=[inspect(history,claim,verifier)
          for history,claim in zip((previous,current),claims)]
    need(rows[0]["head_sha256"]==old and rows[1]["head_sha256"]==now,
         "signed highwater heads do not match frozen histories")
    need(rows[0]["epoch_count"]<rows[1]["epoch_count"],
         "signed highwater epoch did not advance")
    reasons={"STALE_PREDECESSOR_HIGHWATER","DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS"}
    if rows[0]["conflicts_sha256"]!=rows[1]["conflicts_sha256"]:
        reasons.add("DIFFERENT_PRESERVED_FORK_CONFLICTS")
    for key,label in (
        ("custodian_id","REUSED_CUSTODIAN_ID"),
        ("retrieval_id","REUSED_RETRIEVAL_ID"),
        ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
        ("payload_sha256","REUSED_SIGNED_CHECKPOINT_BYTES"),
        ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
        ("signer_pin","REUSED_SIGNER_PIN"),
        ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE"),
        ("challenge_nonce_sha256","REPLAYED_WITNESS_CHALLENGE_NONCE"),
        ("challenge_receipt_sha256","REPLAYED_WITNESS_CHALLENGE_RECEIPT")):
        if rows[0][key]==rows[1][key]:reasons.add(label)
    for key in ANCESTRY:
        if rows[0]["custody_ancestry"][key]==rows[1]["custody_ancestry"][key]:
            reasons.add("SHARED_"+key.upper()+"_ANCESTRY")
    return {
        "phase":"RUST-130","domain":DOMAIN,"status":HOLD,
        "previous_head_sha256":old,"current_head_sha256":now,
        "retained_claims":[{k:v for k,v in row.items() if k!="custody_ancestry"}
                           for row in rows],
        "ancestry_sha256":[digest(canonical(row["custody_ancestry"])) for row in rows],
        "retained_conflicts":sorted(reasons),
        "locally_verified_signed_byte_parity":True,
        "self_claimed_challenge_binding_verified":True,
        "witness_independence_proven":False,
        "external_channels_authenticated":False,
        "independent_external_custody_verified":False,
        "globally_authenticated_latest":False,"fork_selected":False,
        "recovery_authorized":False,"release_authorized":False,
        "live_gameplay_authorized":False,
    }

def missing():
    return {"phase":"RUST-130",
            "status":"HOLD_MISSING_SIGNED_WITNESS_CHALLENGE",
            "locally_verified_signed_byte_parity":False,
            "self_claimed_challenge_binding_verified":False,
            "witness_independence_proven":False,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for key in ("previous","current","claims"):parser.add_argument("--"+key)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    inputs=(args.previous,args.current,args.claims)
    need(all(inputs) or not any(inputs),"partial signed fork evidence bundle")
    if all(inputs):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=assess(read(args.previous),read(args.current),read(args.claims))
    else:result=missing()
    output=Path(args.output);output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-130 HOLD: external custody unverified")

if __name__=="__main__":
    main()
