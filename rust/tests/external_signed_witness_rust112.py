#!/usr/bin/env python3
"""RUST-112: independently claimed witness bytes for a signed cross-run highwater.

The signing key must match the configured RUST-111 verifier. Source/custody
independence is NEVER established by witness-supplied labels or repeated
identical payloads. All competing copies are retained in a HOLD decision.
"""
import argparse
import base64
import binascii
import hashlib
import json
from pathlib import Path

from rotation_rust022 import canonical, verify_key_and_signature
from signed_cross_run_highwater_rust111 import verify_signed
from cross_run_quarantine_rust110 import validate_ledger, need

DOMAIN="NEUROSCAPE_RUST112_INDEPENDENT_WITNESS_REPLAY_V1"
HOLD="HOLD_EXTERNAL_WITNESS_INDEPENDENCE_UNVERIFIED"
FIELDS=("controller","signer","root","network","acquisition")
MAX_BYTES=1024*1024

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def digest(data):
    return hashlib.sha256(data).hexdigest()

def inspect(history, copy, verifier):
    need(isinstance(copy,dict) and copy.get("domain")==DOMAIN,
         "witness copy domain required")
    need(copy.get("independent_custody_verified") is False
         and copy.get("release_authorized") is False
         and copy.get("fork_selected") is False,
         "false external witness authority")
    signed=copy.get("signed_highwater")
    payload,signature_receipt=verify_signed(history,signed,verifier)
    encoded=copy.get("payload_base64")
    need(isinstance(encoded,str) and 0<len(encoded)<=1400000,
         "bounded raw payload encoding required")
    try:
        raw=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error):
        raise ValueError("malformed witness payload Base64") from None
    need(0<len(raw)<=MAX_BYTES and raw==canonical(payload),
         "witness bytes differ from signed checkpoint")
    need(digest(raw)==sha(copy.get("payload_sha256")),
         "witness bytes digest mismatch")
    need(copy.get("run_id") and isinstance(copy["run_id"],str)
         and len(copy["run_id"])<=128,"acquisition run ID required")
    need(copy.get("witness_id") and isinstance(copy["witness_id"],str)
         and len(copy["witness_id"])<=128,"witness ID required")
    nonce=sha(copy.get("acquisition_nonce_sha256"))
    ancestry=copy.get("custody_ancestry")
    need(isinstance(ancestry,dict) and set(ancestry)==set(FIELDS),
         "complete witness ancestry required")
    for field in FIELDS:sha(ancestry[field])
    return {"run_id":copy["run_id"],"witness_id":copy["witness_id"],
            "acquisition_nonce_sha256":nonce,
            "payload_sha256":digest(raw),
            "signature_receipt_sha256":signature_receipt,
            "signer_pin":payload["signer_pin"],
            "head_sha256":payload["head_sha256"],
            "history_sha256":payload["history_sha256"],
            "preserved_conflicts_sha256":payload["preserved_conflicts_sha256"],
            "ancestry":{k:ancestry[k] for k in FIELDS}}

def assess(history,copies,verifier=verify_key_and_signature):
    head=validate_ledger(history)
    need(bool(history),"nonempty cross-run history required")
    need(isinstance(copies,list) and len(copies)==2,
         "exactly two witness copies required")
    rows=[inspect(history,c,verifier) for c in copies]
    reasons=set()
    if rows[0]["witness_id"]==rows[1]["witness_id"]:
        reasons.add("REUSED_WITNESS_ID")
    if rows[0]["run_id"]==rows[1]["run_id"]:
        reasons.add("REUSED_ACQUISITION_RUN")
    if rows[0]["acquisition_nonce_sha256"]==rows[1]["acquisition_nonce_sha256"]:
        reasons.add("REPLAYED_ACQUISITION_NONCE")
    if rows[0]["payload_sha256"]==rows[1]["payload_sha256"]:
        reasons.add("IDENTICAL_SIGNED_HIGHWATER_BYTES")
    if rows[0]["signature_receipt_sha256"]==rows[1]["signature_receipt_sha256"]:
        reasons.add("REUSED_SIGNATURE_RECEIPT")
    if rows[0]["signer_pin"]==rows[1]["signer_pin"]:
        reasons.add("COMMON_HIGHWATER_SIGNER")
    for field in FIELDS:
        if rows[0]["ancestry"][field]==rows[1]["ancestry"][field]:
            reasons.add("SHARED_"+field.upper()+"_ANCESTRY")
    need(all(r["head_sha256"]==head for r in rows),
         "witness claims do not match exact frozen history")
    need(all(r["history_sha256"]==rows[0]["history_sha256"] and
             r["preserved_conflicts_sha256"]==rows[0]["preserved_conflicts_sha256"]
             for r in rows), "diverging signed history / exclusion claims")
    return {"phase":"RUST-112","domain":DOMAIN,"status":HOLD,
            "local_history_head_sha256":head,
            "witness_copies":[{k:v for k,v in row.items() if k!="ancestry"}
                              for row in rows],
            "custody_ancestry_sha256":[digest(canonical(row["ancestry"]))
                                       for row in rows],
            "provenance_conflicts":sorted(reasons),
            "exact_signed_history_parity":True,
            "witness_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-112",
            "status":"HOLD_MISSING_EXTERNAL_SIGNED_WITNESS_BYTES",
            "witness_channels_authenticated":False,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--history");p.add_argument("--witness-copies")
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    need(bool(a.history)==bool(a.witness_copies),"partial witness archive")
    if a.history:
        read=lambda f:json.loads(Path(f).read_text(encoding="utf-8"))
        result=assess(read(a.history),read(a.witness_copies))
    else:result=missing()
    out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-112 HOLD: external witness independence unverified")
if __name__=="__main__":main()
