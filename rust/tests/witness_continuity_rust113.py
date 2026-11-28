#!/usr/bin/env python3
"""RUST-113: append-only RUST-112 witness continuity and signed evidence highwater.

Witness-supplied lineage and locally verified signatures are NOT independent
external custody. Every historical conflict is retained; all authority HOLD.
"""
import argparse
import hashlib
import json
from pathlib import Path

from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN="NEUROSCAPE_RUST113_WITNESS_CONTINUITY_V1"
UPSTREAM_DOMAIN="NEUROSCAPE_RUST112_INDEPENDENT_WITNESS_REPLAY_V1"
UPSTREAM_HOLD="HOLD_EXTERNAL_WITNESS_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_WITNESS_CONTINUITY_EXTERNAL_INDEPENDENCE_UNVERIFIED"
ANCESTRY=("controller","signer","root","network","acquisition")
ZERO="0"*64
MAX_ROWS=1024

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(x in "0123456789abcdef" for x in value),
         "lowercase SHA-256 required")
    return value

def rows_from_report(report, claims):
    need(isinstance(report,dict) and report.get("phase")=="RUST-112"
         and report.get("domain")==UPSTREAM_DOMAIN
         and report.get("status")==UPSTREAM_HOLD,
         "RUST-112 verified HOLD report required")
    need(all(report.get(key) is False for key in (
        "witness_channels_authenticated","independent_external_custody_verified",
        "global_latest_authenticated","fork_selected","recovery_authorized",
        "release_authorized","live_gameplay_authorized")),
        "unauthorized upstream authority")
    head=sha(report.get("local_history_head_sha256"))
    copies=report.get("witness_copies")
    pins=report.get("custody_ancestry_sha256")
    reasons=report.get("provenance_conflicts")
    need(report.get("exact_signed_history_parity") is True,
         "upstream signed byte parity absent")
    need(isinstance(copies,list) and len(copies)==2
         and isinstance(pins,list) and len(pins)==2,
         "exactly two witness records and ancestry digests required")
    need(isinstance(reasons,list) and reasons==sorted(set(reasons))
         and all(isinstance(s,str) and 0<len(s)<128 for s in reasons),
         "invalid upstream provenance conflicts")
    need(isinstance(claims,list) and len(claims)==2,
         "two ancestry claims required")
    rows=[]
    for i,(copy, ancestry) in enumerate(zip(copies,claims)):
        need(isinstance(copy,dict) and isinstance(ancestry,dict)
             and set(ancestry)==set(ANCESTRY),
             "missing witness lineage")
        need(digest(ancestry)==sha(pins[i]),
             "witness ancestry is not bound to RUST-112")
        for val in ancestry.values():sha(val)
        fields=("run_id","witness_id","acquisition_nonce_sha256",
                "payload_sha256","signature_receipt_sha256",
                "signer_pin","head_sha256","history_sha256",
                "preserved_conflicts_sha256")
        need(isinstance(copy,dict) and set(copy)==set(fields),
             "witness copy schema changed")
        for field in ("run_id","witness_id"):
            need(isinstance(copy[field],str) and 0<len(copy[field])<=128,
                 "invalid witness identifier")
        for field in fields[2:]:sha(copy[field])
        need(copy["head_sha256"]==head,"witness differs from frozen history")
        rows.append({**{k:copy[k] for k in fields},
                     "ancestry":{k:ancestry[k] for k in ANCESTRY}})
    return {"report_sha256":digest(report),
            "local_history_head_sha256":head,
            "upstream_conflicts":list(reasons),
            "witnesses":rows}

def collisions(prior, current):
    conflicts=set(current["upstream_conflicts"])
    for historic in prior:
        old=historic["observation"]
        if old["report_sha256"]==current["report_sha256"]:
            conflicts.add("REPLAYED_RUST112_REPORT")
        if old["local_history_head_sha256"]!=current["local_history_head_sha256"]:
            conflicts.add("UNPROVEN_CROSS_EPOCH_HEAD_ORDER")
        for a in old["witnesses"]:
            for b in current["witnesses"]:
                for key,label in (("witness_id","REUSED_WITNESS_ID"),
                                  ("run_id","REUSED_ACQUISITION_RUN"),
                                  ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                                  ("payload_sha256","REINTRODUCED_WITNESS_BYTES"),
                                  ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                                  ("signer_pin","REUSED_SIGNER_PIN")):
                    if a[key]==b[key]:conflicts.add(label)
                for field in ANCESTRY:
                    if a["ancestry"][field]==b["ancestry"][field]:
                        conflicts.add("SHARED_"+field.upper()+"_ANCESTRY")
    return sorted(conflicts)

def validate(ledger):
    need(isinstance(ledger,list) and len(ledger)<=MAX_ROWS,
         "invalid bounded witness continuity ledger")
    head=ZERO
    for i,entry in enumerate(ledger):
        need(isinstance(entry,dict) and set(entry)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "witness continuity row schema invalid")
        body={k:v for k,v in entry.items() if k!="entry_sha256"}
        need(entry["domain"]==DOMAIN and type(entry["index"]) is int
             and entry["index"]==i and entry["previous_sha256"]==head
             and sha(entry["entry_sha256"])==digest(body),
             "witness continuity hash chain rewritten")
        obs=entry["observation"]
        need(isinstance(obs,dict) and set(obs)=={
            "report_sha256","local_history_head_sha256",
            "upstream_conflicts","witnesses"},
             "stored witness observation changed")
        sha(obs["report_sha256"]);sha(obs["local_history_head_sha256"])
        upstream=obs["upstream_conflicts"]
        need(isinstance(upstream,list) and upstream==sorted(set(upstream))
             and all(isinstance(s,str) and 0<len(s)<128 for s in upstream),
             "upstream conflict malformed")
        witnesses=obs["witnesses"]
        need(isinstance(witnesses,list) and len(witnesses)==2,
             "stored witness pair absent")
        for w in witnesses:
            keys=("run_id","witness_id","acquisition_nonce_sha256",
                "payload_sha256","signature_receipt_sha256",
                "signer_pin","head_sha256","history_sha256",
                "preserved_conflicts_sha256","ancestry")
            need(isinstance(w,dict) and set(w)==set(keys),
                 "stored witness record schema invalid")
            for k in ("run_id","witness_id"):
                need(isinstance(w[k],str) and 0<len(w[k])<=128,
                     "invalid stored witness id")
            for k in keys[2:-1]:sha(w[k])
            need(w["head_sha256"]==obs["local_history_head_sha256"],
                 "stored frozen head inconsistent")
            ancestry=w["ancestry"]
            need(isinstance(ancestry,dict) and set(ancestry)==set(ANCESTRY),
                 "stored witness ancestry missing")
            for k in ANCESTRY:sha(ancestry[k])
        need(entry["retained_conflicts"]==collisions(ledger[:i],obs),
             "historical witness conflict erased")
        need(entry["authority_hold"] is True,"unearned authority promoted")
        head=entry["entry_sha256"]
    return head

def append(ledger,report,claims):
    head=validate(ledger)
    need(len(ledger)<MAX_ROWS,"ledger full: do not overwrite")
    obs=rows_from_report(report,claims)
    body={"domain":DOMAIN,"index":len(ledger),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":collisions(ledger,obs),"authority_hold":True}
    next_ledger=ledger+[{**body,"entry_sha256":digest(body)}]
    validate(next_ledger)
    return next_ledger

def highwater(ledger,pin,nonce):
    head=validate(ledger)
    need(bool(ledger),"nonempty witness continuity history required")
    return {"phase":"RUST-113","domain":DOMAIN,
            "epoch_count":len(ledger),"ledger_head_sha256":head,
            "full_history_sha256":digest(ledger),
            "all_conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in ledger]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False}

def verify_signed(ledger,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed highwater required")
    expected=highwater(ledger,sha(signed.get("signer_pin")),
                       sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed witness highwater differs")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "rollback or rewrite of prior witness evidence")
    a,sig_a=verify_signed(previous,old_signed,verifier)
    b,sig_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed witness continuity predecessor mismatch")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "signer or nonce replay")
    return {"phase":"RUST-113","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "prior_signature_receipt_sha256":sig_a,
            "current_signature_receipt_sha256":sig_b,
            "full_history_sha256":b["full_history_sha256"],
            "all_conflicts_sha256":b["all_conflicts_sha256"],
            "witness_history_retained":True,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-113",
            "status":"HOLD_MISSING_SIGNED_WITNESS_CONTINUITY",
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
    args=p.parse_args()
    paths=(args.previous,args.current,args.previous_signed,args.current_signed)
    need(all(paths) or not any(paths),"partial witness highwater bundle")
    if all(paths):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        record=audit(read(args.previous),read(args.current),
                     read(args.previous_signed),read(args.current_signed))
    else: record=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as out:
        json.dump(record,out,indent=2,sort_keys=True);out.write("\n")
    print(json.dumps(record,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-113 HOLD: independent external witness custody not established")

if __name__=="__main__":main()
