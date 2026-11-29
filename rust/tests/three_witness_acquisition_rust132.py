#!/usr/bin/env python3
"""RUST-132: three-root acquisition receipt and provenance separation audit.

Three CLAIMED witnesses are not three independently verified sources.
Cryptographic receipt consistency and distinct declared ancestry are necessary
checks, never sufficient proof of separate external custody. HOLD always.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from witness_acquisition_ledger_rust131 import validate, checkpoint
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST132_THREE_WITNESS_ACQUISITION_V1"
HOLD="HOLD_THREE_WITNESS_INDEPENDENCE_UNVERIFIED"
ROOT_FIELDS=("controller","signer","root","network","acquisition")
AUTHORITY=("independent_custody_verified","externally_acquired","release_authorized",
           "fork_selected","recovery_authorized")
MAX_RETAINED=1024
ZERO="0"*64

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def identity(s):
    need(isinstance(s,str) and 0<len(s)<=128,"bounded nonempty identity required")
    return s

def claim_body(receipt):
    need(isinstance(receipt,dict),"acquisition receipt required")
    required={"domain","witness_id","session_id","issuer_id","challenge_nonce_sha256",
              "acquisition_nonce_sha256","signed_highwater_sha256",
              "source_ancestry","receipt_sha256",*AUTHORITY}
    need(set(receipt)==required and receipt["domain"]==DOMAIN,
         "unexpected three-witness receipt schema")
    for key in ("witness_id","session_id","issuer_id"):identity(receipt[key])
    for key in ("challenge_nonce_sha256","acquisition_nonce_sha256",
                "signed_highwater_sha256"):sha(receipt[key])
    ancestry=receipt["source_ancestry"]
    need(isinstance(ancestry,dict) and set(ancestry)==set(ROOT_FIELDS),
         "five-dimensional source ancestry required")
    for field in ROOT_FIELDS:sha(ancestry[field])
    for key in AUTHORITY:
        need(receipt[key] is False,"self-declared external custody is not authority")
    core={k:receipt[k] for k in receipt if k!="receipt_sha256"}
    need(sha(receipt["receipt_sha256"])==digest(core),
         "local receipt commitment mismatch")
    return {
        "witness_id":receipt["witness_id"],"session_id":receipt["session_id"],
        "issuer_id":receipt["issuer_id"],
        "challenge_nonce_sha256":receipt["challenge_nonce_sha256"],
        "acquisition_nonce_sha256":receipt["acquisition_nonce_sha256"],
        "signed_highwater_sha256":receipt["signed_highwater_sha256"],
        "source_ancestry":{k:ancestry[k] for k in ROOT_FIELDS},
        "receipt_sha256":receipt["receipt_sha256"],
    }

def cross_flags(rows):
    flags=set()
    for i in range(len(rows)):
        for j in range(i+1,len(rows)):
            a,b=rows[i],rows[j]
            for key,label in (
                ("witness_id","REUSED_WITNESS_ID"),
                ("session_id","REUSED_ACQUISITION_SESSION"),
                ("issuer_id","SHARED_DECLARED_ISSUER"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("receipt_sha256","REPLAYED_RECEIPT")):
                if a[key]==b[key]:flags.add(label)
            for field in ROOT_FIELDS:
                if a["source_ancestry"][field]==b["source_ancestry"][field]:
                    flags.add("SHARED_"+field.upper()+"_ANCESTRY")
            if a["signed_highwater_sha256"]==b["signed_highwater_sha256"]:
                flags.add("COMMON_SIGNED_HIGHWATER_ANCESTRY")
    return sorted(flags)

def inspect(history,receipts):
    head=validate(history)
    need(bool(history),"cannot establish witness evidence on empty history")
    need(isinstance(receipts,list) and len(receipts)==3,
         "exactly three declared witness roots required")
    rows=[claim_body(r) for r in receipts]
    need(all(r["signed_highwater_sha256"]==head for r in rows),
         "witness highwater mismatch with frozen RUST-131 ledger")
    flags=cross_flags(rows)
    return {"phase":"RUST-132","domain":DOMAIN,"status":HOLD,
            "history_head_sha256":head,"history_sha256":digest(history),
            "claimed_witnesses":[{k:v for k,v in row.items() if k!="source_ancestry"}
                                 for row in rows],
            "ancestry_sha256":[digest(row["source_ancestry"]) for row in rows],
            "retained_conflicts":flags,
            "locally_consistent_receipts":True,
            "declared_three_roots":3,
            "independent_roots_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-132",
            "status":"HOLD_MISSING_INDEPENDENT_THREE_WITNESS_RECEIPTS",
            "declared_three_roots":0,"independent_roots_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--history")
    parser.add_argument("--receipts")
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    need(bool(args.history)==bool(args.receipts),"partial witness receipt bundle")
    if args.history:
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        report=inspect(load(args.history),load(args.receipts))
    else:report=missing()
    path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as file:
        json.dump(report,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps(report,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-132 HOLD: three witness roots not independently verified")

if __name__=="__main__":
    main()
