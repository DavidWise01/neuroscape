#!/usr/bin/env python3
"""RUST-124: signed external fork-continuity audit; independent custody HOLD.

Claims of external storage and custody ancestry remain unverified. Two RUST-123
highwaters are checked against frozen predecessor/successor ledgers, and both
claims and every exclusion digest are preserved without fork arbitration.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from external_anchor_continuity_rust123 import validate, verify_signed
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST124_SIGNED_FORK_CUSTODY_AUDIT_V1"
HOLD="HOLD_SIGNED_FORK_CUSTODY_INDEPENDENCE_UNVERIFIED"
ANCESTRY=("controller","signer","root","network","acquisition")
MAX_BYTES=1048576
ZERO="0"*64

def sha(s):
    need(isinstance(s,str) and len(s)==64 and
         all(c in "0123456789abcdef" for c in s),
         "lowercase SHA256 required")
    return s

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def inspect(history,claim,verifier):
    need(isinstance(claim,dict) and claim.get("domain")==DOMAIN,
         "RUST-124 claim domain required")
    for key in ("independent_custody_verified","fork_selected","release_authorized"):
        need(claim.get(key) is False,"unauthorized custody promotion")
    payload,receipt=verify_signed(history,claim.get("signed_highwater"),verifier)
    encoded=claim.get("payload_base64")
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded signed highwater required")
    try:
        raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):
        raise ValueError("malformed signed highwater Base64") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "signed highwater exact byte parity failed")
    need(digest(raw)==sha(claim.get("payload_sha256")),
         "signed highwater digest mismatch")
    for key in ("custodian_id","retrieval_id"):
        val=claim.get(key)
        need(isinstance(val,str) and 0<len(val)<=128,
             "custodian or retrieval ID required")
    ancestry=claim.get("custody_ancestry")
    need(isinstance(ancestry,dict) and set(ancestry)==set(ANCESTRY),
         "complete custody ancestry required")
    for key in ANCESTRY:sha(ancestry[key])
    return {"custodian_id":claim["custodian_id"],
            "retrieval_id":claim["retrieval_id"],
            "acquisition_nonce_sha256":sha(claim.get("acquisition_nonce_sha256")),
            "epoch_count":payload["epoch_count"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "all_forks_sha256":payload["all_forks_sha256"],
            "payload_sha256":digest(raw),
            "signature_receipt_sha256":sha(receipt),
            "signer_pin":payload["signer_pin"],
            "signed_nonce_sha256":payload["nonce_sha256"],
            "custody_ancestry":{k:ancestry[k] for k in ANCESTRY}}

def assess(previous,current,claims,verifier=verify_key_and_signature):
    prior=validate(previous)
    latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "RUST-123 ancestry rollback or rewritten predecessor")
    need(isinstance(claims,list) and len(claims)==2,
         "exactly two custodian claims required")
    rows=[inspect(history,claim,verifier)
          for history,claim in zip((previous,current),claims)]
    need(rows[0]["head_sha256"]==prior and rows[1]["head_sha256"]==latest,
         "signed head does not bind claimed immutable history")
    reasons={"STALE_PREDECESSOR_HIGHWATER","COMPETING_SIGNED_FORK_HEADS"}
    if rows[0]["all_forks_sha256"]!=rows[1]["all_forks_sha256"]:
        reasons.add("DIFFERENT_RETAINED_FORK_EVIDENCE")
    if rows[0]["epoch_count"]>=rows[1]["epoch_count"]:
        reasons.add("NONADVANCING_CUSTODY_EPOCH")
    for key,label in (
        ("custodian_id","REUSED_CUSTODIAN_ID"),
        ("retrieval_id","REUSED_RETRIEVAL_ID"),
        ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
        ("payload_sha256","DUPLICATE_SIGNED_HIGHWATER_BYTES"),
        ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
        ("signer_pin","COMMON_SIGNER_PIN"),
        ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
        if rows[0][key]==rows[1][key]:reasons.add(label)
    for field in ANCESTRY:
        if rows[0]["custody_ancestry"][field]==rows[1]["custody_ancestry"][field]:
            reasons.add("SHARED_"+field.upper()+"_ANCESTRY")
    return {"phase":"RUST-124","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":prior,"current_head_sha256":latest,
            "retained_claims":[{k:v for k,v in row.items() if k!="custody_ancestry"}
                               for row in rows],
            "ancestry_sha256":[digest(canonical(row["custody_ancestry"]))
                               for row in rows],
            "retained_conflicts":sorted(reasons),
            "local_signature_and_byte_parity_verified":True,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-124",
            "status":"HOLD_MISSING_EXTERNAL_SIGNED_FORK_CUSTODY",
            "local_signature_and_byte_parity_verified":False,
            "external_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","claims"):p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    sources=(a.previous,a.current,a.claims)
    need(all(sources) or not any(sources),"partial custody claim evidence")
    if all(sources):
        read=lambda name:json.loads(Path(name).read_text(encoding="utf-8"))
        result=assess(read(a.previous),read(a.current),read(a.claims))
    else:result=missing()
    target=Path(a.output);target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as out:
        json.dump(result,out,sort_keys=True,indent=2);out.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-124 HOLD: external custody independence unverified")

if __name__=="__main__":main()
