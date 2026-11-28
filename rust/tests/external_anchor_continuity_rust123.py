#!/usr/bin/env python3
"""RUST-123 — append-only external anchor continuity and signed fork evidence.

RUST-122 reports are source-bound local observations, not independently
authenticated acquisition. Conflicts are retained, never resolved by quorum.
"""
import argparse
import hashlib
import json
from pathlib import Path
from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN="NEUROSCAPE_RUST123_ANCHOR_CONTINUITY_V1"
SOURCE="NEUROSCAPE_RUST122_EXTERNAL_CUSTODY_ANCHOR_V1"
SOURCE_HOLD="HOLD_EXTERNAL_CUSTODY_ANCHOR_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_PERSISTENT_EXTERNAL_ANCHOR_CUSTODY_UNVERIFIED"
ZERO="0"*64
LIMIT=1024
COPY_KEYS=("custodian_id","retrieval_id","acquisition_nonce_sha256",
           "epoch_count","head_sha256","history_sha256",
           "retained_conflicts_sha256","payload_sha256",
           "signature_receipt_sha256","signer_pin","signed_nonce_sha256")
AUTHORITY=("external_channels_authenticated","independent_external_custody_verified",
           "globally_authenticated_latest","fork_selected","recovery_authorized",
           "release_authorized","live_gameplay_authorized")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA256 required")
    return value

def check_copy(record):
    need(isinstance(record,dict) and set(record)==set(COPY_KEYS),
         "custody copy schema changed")
    for key in ("custodian_id","retrieval_id"):
        need(isinstance(record[key],str) and 0<len(record[key])<=128,
             "invalid custodian identity")
    need(type(record["epoch_count"]) is int and 0<record["epoch_count"]<=LIMIT,
         "invalid custody epoch count")
    for key in COPY_KEYS:
        if key not in ("custodian_id","retrieval_id","epoch_count"):
            sha(record[key])

def check_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "report_sha256","prior_head_sha256","current_head_sha256",
         "copies","ancestry_sha256","prior_conflicts"},
         "external anchor observation malformed")
    sha(obs["report_sha256"])
    prior=sha(obs["prior_head_sha256"])
    current=sha(obs["current_head_sha256"])
    need(prior!=current,"nonadvancing signed head")
    copies=obs["copies"]
    pins=obs["ancestry_sha256"]
    need(isinstance(copies,list) and len(copies)==2
         and isinstance(pins,list) and len(pins)==2,
         "two custody copies and fingerprints required")
    for pin in pins:sha(pin)
    for copy in copies:check_copy(copy)
    need(copies[0]["head_sha256"]==prior
         and copies[1]["head_sha256"]==current
         and copies[0]["epoch_count"]<copies[1]["epoch_count"],
         "signed predecessor/successor inconsistent")
    flags=obs["prior_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags))
         and all(isinstance(f,str) and 0<len(f)<128 for f in flags)
         and "STALE_PREDECESSOR_HIGHWATER" in flags
         and "COMPETING_OBSERVED_HIGHWATER_HEADS" in flags,
         "historical stale/fork flags erased")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-122"
         and report.get("domain")==SOURCE
         and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_signed_byte_parity") is True,
         "RUST-122 locally verified HOLD report required")
    for field in AUTHORITY:
        need(report.get(field) is False,"external authority falsely promoted")
    obs={"report_sha256":digest(report),
         "prior_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "copies":report.get("retained_copies"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "prior_conflicts":report.get("retained_conflicts")}
    check_observation(obs)
    return obs

def correlations(ledger,obs):
    reasons=set(obs["prior_conflicts"])
    for entry in ledger:
        old=entry["observation"]
        if old["report_sha256"]==obs["report_sha256"]:
            reasons.add("REPLAYED_EXTERNAL_ANCHOR_REPORT")
        if obs["current_head_sha256"]==old["prior_head_sha256"]:
            reasons.add("REINTRODUCED_STALE_ANCHOR_HEAD")
        if obs["current_head_sha256"]!=old["current_head_sha256"]:
            reasons.add("UNPROVEN_CROSS_EPOCH_ANCHOR_ORDER")
        if set(obs["ancestry_sha256"]) & set(old["ancestry_sha256"]):
            reasons.add("REUSED_CUSTODY_ANCESTRY")
        for former in old["copies"]:
            for new in obs["copies"]:
                for key,reason in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REINTRODUCED_SIGNED_ANCHOR_BYTES"),
                    ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
                    if former[key]==new[key]: reasons.add(reason)
                if new["epoch_count"]<former["epoch_count"]:
                    reasons.add("STALE_SIGNED_EPOCH_REINTRODUCED")
                if (new["epoch_count"]==former["epoch_count"]
                    and new["head_sha256"]!=former["head_sha256"]):
                    reasons.add("CONFLICTING_ANCHOR_HEAD_SAME_EPOCH")
    return sorted(reasons)

def validate(ledger):
    need(isinstance(ledger,list) and len(ledger)<=LIMIT,
         "bounded append-only ledger required")
    head=ZERO
    for index,row in enumerate(ledger):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "anchor ledger row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "historical anchor chain modified")
        check_observation(row["observation"])
        need(row["retained_conflicts"]==correlations(ledger[:index],row["observation"]),
             "stored fork conflicts missing")
        need(row["authority_hold"] is True,"release authority promoted")
        head=row["entry_sha256"]
    return head

def append(ledger,report):
    head=validate(ledger)
    need(len(ledger)<LIMIT,"full immutable ledger; no overwrite")
    obs=observe(report)
    body={"domain":DOMAIN,"index":len(ledger),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":correlations(ledger,obs),"authority_hold":True}
    result=ledger+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(ledger,pin,nonce):
    head=validate(ledger)
    need(bool(ledger),"empty external anchor history")
    return {"phase":"RUST-123","domain":DOMAIN,"epoch_count":len(ledger),
            "head_sha256":head,"history_sha256":digest(ledger),
            "all_forks_sha256":digest([
                {"index":row["index"],"conflicts":row["retained_conflicts"]}
                for row in ledger]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False}

def verify_signed(ledger,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed anchor checkpoint required")
    expected=checkpoint(ledger,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed anchor payload changed")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,verifier=verify_key_and_signature):
    prior=validate(previous)
    latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "rollback or rewritten ancestor")
    first,receipt_a=verify_signed(previous,old_signed,verifier)
    last,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==prior,
         "signed fork ledger predecessor broken")
    need(first["signer_pin"]!=last["signer_pin"]
         and first["nonce_sha256"]!=last["nonce_sha256"],
         "signer or nonce reuse")
    return {"phase":"RUST-123","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":prior,"current_head_sha256":latest,
            "prior_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":last["history_sha256"],
            "all_forks_sha256":last["all_forks_sha256"],
            "fork_evidence_retained":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-123",
            "status":"HOLD_MISSING_SIGNED_EXTERNAL_ANCHOR_CONTINUITY",
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","old-signed","new-signed"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    paths=(args.previous,args.current,args.old_signed,args.new_signed)
    need(all(paths) or not any(paths),"partial external custody bundle")
    if all(paths):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        record=audit(load(args.previous),load(args.current),
                     load(args.old_signed),load(args.new_signed))
    else:record=missing()
    output=Path(args.output);output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as f:
        json.dump(record,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(record,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-123 HOLD: independent external custody unverified")

if __name__=="__main__":
    main()
