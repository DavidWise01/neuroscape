#!/usr/bin/env python3
"""RUST-111 — signed cross-run quarantine custody highwater.

Locally verified signatures attest exact RUST-110 ledger payload bytes, not
independent custody, global freshness, recovery, or release authority.
Competing signed claims remain explicit; no automatic fork selection.
"""
import argparse
import json
from pathlib import Path
from cross_run_quarantine_rust110 import validate_ledger, hash_obj, need
from rotation_rust022 import canonical, verify_key_and_signature

DOMAIN = "NEUROSCAPE_RUST111_SIGNED_CROSS_RUN_HIGHWATER_V1"
HOLD = "HOLD_SIGNED_CROSS_RUN_HIGHWATER_INDEPENDENCE_UNVERIFIED"

def sha(s):
    need(isinstance(s,str) and len(s)==64 and
         all(c in "0123456789abcdef" for c in s),
         "lowercase SHA-256 required")
    return s

def preserved(history):
    validate_ledger(history)
    return [{"index": e["index"],
             "run_id": e["observation"]["run_id"],
             "history_head_sha256": e["observation"]["history_head_sha256"],
             "signed_payload_sha256": e["observation"]["signed_payload_sha256"],
             "exclusions_sha256": e["observation"]["exclusions_sha256"],
             "historical_exclusions": e["observation"]["historical_exclusions"],
             "cross_run_conflicts": e["cross_run_conflicts"]}
            for e in history]

def checkpoint(history, signer_pin, nonce):
    head=validate_ledger(history)
    need(bool(history),"nonempty cross-run custody ledger required")
    return {"phase":"RUST-111","domain":DOMAIN,
            "run_count":len(history),"head_sha256":head,
            "history_sha256":hash_obj(history),
            "preserved_conflicts_sha256":hash_obj(preserved(history)),
            "signer_pin":sha(signer_pin),"nonce_sha256":sha(nonce),
            "historic_exclusions_retained":True,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history, record, verifier=verify_key_and_signature):
    need(isinstance(record,dict),"signed custody checkpoint required")
    pin=sha(record.get("signer_pin"));nonce=sha(record.get("nonce_sha256"))
    expected=checkpoint(history,pin,nonce)
    need(record.get("payload")==expected,
         "signed custody payload differs from frozen history")
    signature_receipt=verifier(record.get("public_key"),
                               record.get("signature"),pin,canonical(expected))
    return expected,sha(signature_receipt)

def audit(previous,current,prior_signed,later_signed,verifier=verify_key_and_signature):
    old_head=validate_ledger(previous);new_head=validate_ledger(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "rollback or altered cross-run predecessor")
    prior,prior_receipt=verify_signed(previous,prior_signed,verifier)
    later,later_receipt=verify_signed(current,later_signed,verifier)
    need(prior["head_sha256"]==old_head and later["head_sha256"]==new_head,
         "signed custody highwater mismatch")
    need(current[len(previous)]["previous_sha256"]==old_head,
         "successor does not bind previous highwater")
    need(prior["signer_pin"]!=later["signer_pin"],
         "reused signer cannot claim custody rotation")
    need(prior["nonce_sha256"]!=later["nonce_sha256"],"signed nonce replay")
    return {"phase":"RUST-111","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old_head,"current_head_sha256":new_head,
            "previous_checkpoint_sha256":hash_obj(prior),
            "current_checkpoint_sha256":hash_obj(later),
            "previous_signature_receipt_sha256":prior_receipt,
            "current_signature_receipt_sha256":later_receipt,
            "preserved_conflicts_sha256":later["preserved_conflicts_sha256"],
            "historic_exclusions_retained":True,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def competing(history,left_signed,right_signed,verifier=verify_key_and_signature):
    left,left_receipt=verify_signed(history,left_signed,verifier)
    right,right_receipt=verify_signed(history,right_signed,verifier)
    need(left["signer_pin"]!=right["signer_pin"]
         and left["nonce_sha256"]!=right["nonce_sha256"],
         "competing signature identity or nonce replay")
    return {"phase":"RUST-111","status":HOLD,
            "preserved_claims":[
                {"checkpoint_sha256":hash_obj(left),
                 "signature_receipt_sha256":left_receipt},
                {"checkpoint_sha256":hash_obj(right),
                 "signature_receipt_sha256":right_receipt}],
            "shared_history_head_sha256":left["head_sha256"],
            "independent_external_custody_verified":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False}

def missing():
    return {"phase":"RUST-111",
            "status":"HOLD_MISSING_SIGNED_CROSS_RUN_HIGHWATER",
            "historic_exclusions_retained":False,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for k in ("previous","current","previous-signed","current-signed"):
        p.add_argument("--"+k)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    sources=(a.previous,a.current,a.previous_signed,a.current_signed)
    need(all(sources) or not any(sources),"partial custody highwater bundle")
    if all(sources):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(read(a.previous),read(a.current),
                     read(a.previous_signed),read(a.current_signed))
    else:result=missing()
    out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-111 HOLD: no authenticated independent custody")
if __name__=="__main__":main()
