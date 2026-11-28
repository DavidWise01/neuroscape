#!/usr/bin/env python3
"""RUST-121 — persistent signed custody audit continuity (authority HOLD).

Keeps RUST-120 observations and prior conflicts in a bounded append-only
hash chain. Claimed custody and local signatures cannot prove independent
acquisition, freshness, fork selection, recovery, or release.
"""
import argparse
import hashlib
import json
from pathlib import Path

from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN = "NEUROSCAPE_RUST121_CUSTODY_AUDIT_CONTINUITY_V1"
SOURCE = "NEUROSCAPE_RUST120_SIGNED_RECONCILIATION_AUDIT_V1"
SOURCE_HOLD = "HOLD_SIGNED_RECONCILIATION_CUSTODY_UNVERIFIED"
HOLD = "HOLD_SIGNED_CUSTODY_AUDIT_CONTINUITY_UNVERIFIED"
ZERO = "0" * 64
LIMIT = 1024
COPY_KEYS = ("custodian_id","retrieval_id","acquisition_nonce_sha256",
             "epoch_count","head_sha256","history_sha256",
             "conflicts_sha256","payload_sha256",
             "signature_receipt_sha256","signer_pin","signed_nonce_sha256")
FLAGS = ("independent_external_custody_verified","globally_authenticated_latest",
         "fork_selected","recovery_authorized","release_authorized",
         "live_gameplay_authorized")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def validate_copy(copy):
    need(isinstance(copy,dict) and set(copy)==set(COPY_KEYS),
         "signed audit copy shape invalid")
    for key in ("custodian_id","retrieval_id"):
        need(isinstance(copy[key],str) and 0<len(copy[key])<=128,
             "invalid copy identity")
    need(type(copy["epoch_count"]) is int and 0<copy["epoch_count"]<=LIMIT,
         "invalid epoch count")
    for key in COPY_KEYS:
        if key not in ("custodian_id","retrieval_id","epoch_count"):
            sha(copy[key])

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "report_sha256","previous_head_sha256","current_head_sha256",
         "retained_copies","ancestry_sha256","upstream_conflicts"},
         "custody audit observation schema invalid")
    sha(obs["report_sha256"])
    old=sha(obs["previous_head_sha256"])
    now=sha(obs["current_head_sha256"])
    need(old!=now,"distinct predecessor/successor heads required")
    copies=obs["retained_copies"]
    ancestry=obs["ancestry_sha256"]
    need(isinstance(copies,list) and len(copies)==2
         and isinstance(ancestry,list) and len(ancestry)==2,
         "exactly two signed custody copies and ancestry pins required")
    for value in ancestry: sha(value)
    for copy in copies: validate_copy(copy)
    need(copies[0]["head_sha256"]==old
         and copies[1]["head_sha256"]==now
         and copies[0]["epoch_count"]<copies[1]["epoch_count"],
         "stale/current audit copies reversed")
    reasons=obs["upstream_conflicts"]
    need(isinstance(reasons,list) and reasons==sorted(set(reasons))
         and all(isinstance(r,str) and 0<len(r)<128 for r in reasons)
         and "STALE_PREDECESSOR_HIGHWATER" in reasons
         and "DIFFERENT_OBSERVED_HIGHWATER_HEADS" in reasons,
         "upstream stale or fork conflicts erased")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-120"
         and report.get("domain")==SOURCE
         and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_signed_byte_parity") is True,
         "RUST-120 locally verified HOLD report required")
    for field in FLAGS:
        need(report.get(field) is False,"unearned upstream authority")
    obs={"report_sha256":digest(report),
         "previous_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "retained_copies":report.get("retained_copies"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "upstream_conflicts":report.get("retained_conflicts")}
    validate_observation(obs)
    return obs

def conflicts(history,obs):
    found=set(obs["upstream_conflicts"])
    for row in history:
        prior=row["observation"]
        if prior["report_sha256"]==obs["report_sha256"]:
            found.add("REPLAYED_RUST120_AUDIT")
        if obs["current_head_sha256"]==prior["previous_head_sha256"]:
            found.add("REINTRODUCED_PREDECESSOR_HEAD")
        if obs["current_head_sha256"]!=prior["current_head_sha256"]:
            found.add("UNPROVEN_CROSS_EPOCH_HIGHWATER_ORDER")
        if set(obs["ancestry_sha256"]) & set(prior["ancestry_sha256"]):
            found.add("REUSED_CUSTODY_ANCESTRY")
        for a in prior["retained_copies"]:
            for b in obs["retained_copies"]:
                for key,label in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REINTRODUCED_SIGNED_PAYLOAD"),
                    ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
                    if a[key]==b[key]:found.add(label)
                if b["epoch_count"]<a["epoch_count"]:
                    found.add("STALE_SIGNED_EPOCH_REINTRODUCED")
                if b["epoch_count"]==a["epoch_count"] and b["head_sha256"]!=a["head_sha256"]:
                    found.add("CONFLICTING_HEAD_AT_SAME_EPOCH")
    return sorted(found)

def validate(ledger):
    need(isinstance(ledger,list) and len(ledger)<=LIMIT,
         "bounded custody audit history required")
    head=ZERO
    for index,row in enumerate(ledger):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "custody audit ledger row schema invalid")
        body={key:value for key,value in row.items() if key!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "altered append-only custody ledger")
        obs=row["observation"]
        validate_observation(obs)
        need(row["retained_conflicts"]==conflicts(ledger[:index],obs),
             "retained historical custody conflict erased")
        need(row["authority_hold"] is True,
             "custody history cannot promote release authority")
        head=row["entry_sha256"]
    return head

def append(ledger,report):
    head=validate(ledger)
    need(len(ledger)<LIMIT,"immutable audit ledger full")
    obs=observe(report)
    body={"domain":DOMAIN,"index":len(ledger),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":conflicts(ledger,obs),"authority_hold":True}
    result=ledger+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(ledger,pin,nonce):
    head=validate(ledger)
    need(bool(ledger),"cannot sign empty audit ledger")
    return {"phase":"RUST-121","domain":DOMAIN,
            "epoch_count":len(ledger),"head_sha256":head,
            "history_sha256":digest(ledger),
            "retained_conflicts_sha256":digest([
                {"index":row["index"],"conflicts":row["retained_conflicts"]}
                for row in ledger]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False}

def verify_signed(ledger,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed RUST-121 custody highwater required")
    expected=checkpoint(ledger,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed custody history differs")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,prior_signed,current_signed,
          verifier=verify_key_and_signature):
    old=validate(previous)
    new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "rollback or rewritten historical custody observation")
    left,receipt_l=verify_signed(previous,prior_signed,verifier)
    right,receipt_r=verify_signed(current,current_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "broken signed highwater predecessor")
    need(left["signer_pin"]!=right["signer_pin"]
         and left["nonce_sha256"]!=right["nonce_sha256"],
         "replayed signer or signed nonce")
    return {"phase":"RUST-121","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_l,
            "current_signature_receipt_sha256":receipt_r,
            "history_sha256":right["history_sha256"],
            "retained_conflicts_sha256":right["retained_conflicts_sha256"],
            "historic_custody_quarantine_retained":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-121",
            "status":"HOLD_MISSING_SIGNED_CUSTODY_AUDIT_CONTINUITY",
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","current","prior-signed","current-signed"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    paths=(a.previous,a.current,a.prior_signed,a.current_signed)
    need(all(paths) or not any(paths),"partial RUST-121 custody bundle")
    if all(paths):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(a.previous),load(a.current),
                     load(a.prior_signed),load(a.current_signed))
    else:
        result=missing()
    dest=Path(a.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as out:
        json.dump(result,out,sort_keys=True,indent=2);out.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-121 HOLD: independent custody not authenticated")
if __name__=="__main__":
    main()
