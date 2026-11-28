#!/usr/bin/env python3
"""RUST-115: persistent external custody quarantine, signed local highwater.

Observations are derived from RUST-114 HOLD reports. The ledger retains all
reported copies and cross-epoch ancestry conflicts. Signing only authenticates
the bound bytes against a configured key; no external custody, latest-floor,
fork selection, recovery or release authority is inferred.
"""
import argparse
import hashlib
import json
from pathlib import Path

from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN = "NEUROSCAPE_RUST115_EXTERNAL_CUSTODY_QUARANTINE_V1"
UPSTREAM = "NEUROSCAPE_RUST114_EXTERNAL_WITNESS_HIGHWATER_V1"
UPSTREAM_HOLD = "HOLD_EXTERNAL_WITNESS_HIGHWATER_CUSTODY_UNVERIFIED"
HOLD = "HOLD_EXTERNAL_CUSTODY_QUARANTINE_UNVERIFIED"
ZERO = "0" * 64
MAX_ROWS = 1024
COPY_KEYS = ("history_slot","epoch_count","head_sha256","full_history_sha256",
             "all_conflicts_sha256","signed_payload_sha256",
             "signature_receipt_sha256","signer_pin","custodian_id",
             "retrieval_id","acquisition_nonce_sha256")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def source_observation(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-114"
         and report.get("domain")==UPSTREAM
         and report.get("status")==UPSTREAM_HOLD,
         "RUST-114 HOLD report required")
    need(report.get("locally_verified_signed_byte_parity") is True
         and all(report.get(field) is False for field in (
             "independent_external_custody_verified",
             "global_latest_authenticated","fork_selected",
             "recovery_authorized","release_authorized",
             "live_gameplay_authorized")), "unearned source authority")
    prior,latest=sha(report.get("previous_head_sha256")),sha(report.get("current_head_sha256"))
    need(prior!=latest,"a valid observed head advance is required")
    copies=report.get("copies")
    ancestry=report.get("ancestry_sha256")
    upstream=report.get("retained_conflicts")
    need(isinstance(copies,list) and len(copies)==2
         and isinstance(ancestry,list) and len(ancestry)==2,
         "two custody copies and ancestry commitments required")
    need(isinstance(upstream,list) and upstream==sorted(set(upstream))
         and all(isinstance(x,str) and 0<len(x)<128 for x in upstream),
         "invalid prior conflict history")
    for value in ancestry:sha(value)
    rows=[]
    for copy in copies:
        need(isinstance(copy,dict) and set(copy)==set(COPY_KEYS),
             "external copy schema unexpected")
        need(type(copy["history_slot"]) is int
             and copy["history_slot"] in (0,1),
             "invalid history slot")
        need(type(copy["epoch_count"]) is int
             and 0<copy["epoch_count"]<=MAX_ROWS,
             "invalid external epoch count")
        for field in COPY_KEYS[2:8]:sha(copy[field])
        sha(copy["signer_pin"]);sha(copy["acquisition_nonce_sha256"])
        for field in ("custodian_id","retrieval_id"):
            need(isinstance(copy[field],str)
                 and 0<len(copy[field])<=128,
                 "invalid custody copy identity")
        need(copy["head_sha256"] in (prior,latest)
             and copy["head_sha256"]==(prior if copy["history_slot"]==0 else latest),
             "external highwater copy not bound to observed slot")
        rows.append({field:copy[field] for field in COPY_KEYS})
    need(any(c["head_sha256"]==latest for c in rows),
         "current local head not represented")
    return {"source_report_sha256":digest(report),
            "previous_head_sha256":prior,"current_head_sha256":latest,
            "copies":rows,"custody_ancestry_sha256":list(ancestry),
            "upstream_conflicts":list(upstream)}

def correlations(history, candidate):
    reasons=set(candidate["upstream_conflicts"])
    for entry in history:
        old=entry["observation"]
        if old["source_report_sha256"]==candidate["source_report_sha256"]:
            reasons.add("REPLAYED_EXTERNAL_CUSTODY_REPORT")
        if candidate["current_head_sha256"]==old["previous_head_sha256"]:
            reasons.add("REINTRODUCED_PRIOR_HEAD")
        if candidate["current_head_sha256"]!=old["current_head_sha256"]:
            reasons.add("UNPROVEN_EXTERNAL_HEAD_ORDER")
        if set(old["custody_ancestry_sha256"]) & set(candidate["custody_ancestry_sha256"]):
            reasons.add("REUSED_CUSTODY_ANCESTRY")
        for a in old["copies"]:
            for b in candidate["copies"]:
                for field,label in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("signed_payload_sha256","REINTRODUCED_SIGNED_HIGHWATER_BYTES"),
                    ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN")):
                    if a[field]==b[field]:reasons.add(label)
                if (b["epoch_count"]<a["epoch_count"]):
                    reasons.add("STALE_EXTERNAL_EPOCH_REINTRODUCED")
                if (b["epoch_count"]==a["epoch_count"]
                        and b["head_sha256"]!=a["head_sha256"]):
                    reasons.add("CONFLICTING_HEAD_AT_SAME_EPOCH")
    return sorted(reasons)

def validate(ledger):
    need(isinstance(ledger,list) and len(ledger)<=MAX_ROWS,
         "invalid bounded custody ledger")
    head=ZERO
    for i,row in enumerate(ledger):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "custody quarantine row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "custody quarantine predecessor or row altered")
        obs=row["observation"]
        need(isinstance(obs,dict) and set(obs)=={
            "source_report_sha256","previous_head_sha256","current_head_sha256",
            "copies","custody_ancestry_sha256","upstream_conflicts"},
            "observation shape invalid")
        for field in ("source_report_sha256","previous_head_sha256",
                      "current_head_sha256"):sha(obs[field])
        need(obs["previous_head_sha256"]!=obs["current_head_sha256"],
             "nonadvancing observed head")
        need(isinstance(obs["copies"],list) and len(obs["copies"])==2,
             "stored custody copies invalid")
        for copy in obs["copies"]:
            need(isinstance(copy,dict) and set(copy)==set(COPY_KEYS),
                 "copy contents changed")
            need(type(copy["history_slot"]) is int and copy["history_slot"] in (0,1)
                 and type(copy["epoch_count"]) is int
                 and 0<copy["epoch_count"]<=MAX_ROWS,
                 "stored external epoch invalid")
            for field in COPY_KEYS[2:8]:sha(copy[field])
            sha(copy["signer_pin"]);sha(copy["acquisition_nonce_sha256"])
            for field in ("custodian_id","retrieval_id"):
                need(isinstance(copy[field],str) and 0<len(copy[field])<=128,
                     "invalid stored custodian identity")
            need(copy["head_sha256"]==(
                obs["previous_head_sha256"] if copy["history_slot"]==0
                else obs["current_head_sha256"]), "copy slot/head mismatch")
        need(any(copy["history_slot"]==1 for copy in obs["copies"]),
             "current head absent")
        need(isinstance(obs["custody_ancestry_sha256"],list)
             and len(obs["custody_ancestry_sha256"])==2,
             "missing custody fingerprints")
        for value in obs["custody_ancestry_sha256"]:sha(value)
        upstream=obs["upstream_conflicts"]
        need(isinstance(upstream,list) and upstream==sorted(set(upstream))
             and all(isinstance(x,str) and 0<len(x)<128 for x in upstream),
             "stored upstream exclusions invalid")
        need(row["retained_conflicts"]==correlations(ledger[:i],obs),
             "quarantine evidence or correlation erased")
        need(row["authority_hold"] is True,"release or custody promotion")
        head=row["entry_sha256"]
    return head

def append(ledger,report):
    head=validate(ledger)
    need(len(ledger)<MAX_ROWS,"quarantine capacity full; no overwrite")
    obs=source_observation(report)
    body={"domain":DOMAIN,"index":len(ledger),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":correlations(ledger,obs),
          "authority_hold":True}
    result=ledger+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def highwater(ledger,pin,nonce):
    head=validate(ledger)
    need(bool(ledger),"nonempty custody quarantine history required")
    return {"phase":"RUST-115","domain":DOMAIN,
            "epoch_count":len(ledger),"ledger_head_sha256":head,
            "history_sha256":digest(ledger),
            "all_conflicts_sha256":digest([
                {"index":row["index"],"reasons":row["retained_conflicts"]}
                for row in ledger]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(ledger,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed custody highwater required")
    expected=highwater(ledger,sha(signed.get("signer_pin")),
                       sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed quarantine payload changed")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,prior_signed,later_signed,
          verifier=verify_key_and_signature):
    old,new=validate(previous),validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "rollback or historical rewrite")
    prior,receipt_a=verify_signed(previous,prior_signed,verifier)
    later,receipt_b=verify_signed(current,later_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed custody highwater predecessor broken")
    need(prior["signer_pin"]!=later["signer_pin"]
         and prior["nonce_sha256"]!=later["nonce_sha256"],
         "signer/nonce replay")
    return {"phase":"RUST-115","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "all_conflicts_sha256":later["all_conflicts_sha256"],
            "quarantine_history_retained":True,
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-115",
            "status":"HOLD_MISSING_SIGNED_EXTERNAL_CUSTODY_QUARANTINE",
            "independent_external_custody_verified":False,
            "global_latest_authenticated":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for name in ("previous","current","previous-signed","current-signed"):
        p.add_argument("--"+name)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    args=(a.previous,a.current,a.previous_signed,a.current_signed)
    need(all(args) or not any(args),"partial external custody quarantine bundle")
    if all(args):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(a.previous),load(a.current),
                     load(a.previous_signed),load(a.current_signed))
    else:
        result=missing()
    dest=Path(a.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as out:
        json.dump(result,out,indent=2,sort_keys=True);out.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-115 HOLD: independently authenticated custody absent")
if __name__=="__main__":
    main()
