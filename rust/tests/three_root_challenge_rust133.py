#!/usr/bin/env python3
"""RUST-133: three-root source-specific challenge continuity, custody HOLD.

Inputs are locally consistent RUST-132 receipts, never independently acquired
proof. Issuance commitments and observed response digests preserve conflicts;
three declarations cannot establish three independent witnesses.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST133_THREE_ROOT_CHALLENGE_V1"
SOURCE="NEUROSCAPE_RUST132_THREE_WITNESS_ACQUISITION_V1"
SOURCE_HOLD="HOLD_THREE_WITNESS_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_THREE_ROOT_ACQUISITION_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
LIMIT=1024
FIELDS=("controller","signer","root","network","acquisition")
AUTH=("independent_external_custody_verified","globally_authenticated_latest",
      "fork_selected","recovery_authorized","release_authorized",
      "live_gameplay_authorized")
RECEIPT_KEYS=("witness_id","session_id","issuer_id","challenge_nonce_sha256",
              "acquisition_nonce_sha256","signed_highwater_sha256","receipt_sha256")

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def sha(v):
    need(isinstance(v,str) and len(v)==64 and
         all(c in "0123456789abcdef" for c in v),"lowercase SHA256 required")
    return v

def ident(v):
    need(isinstance(v,str) and 0<len(v)<=128,"bounded identity required")
    return v

def source(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-132"
         and report.get("domain")==SOURCE and report.get("status")==SOURCE_HOLD
         and report.get("locally_consistent_receipts") is True
         and report.get("declared_three_roots")==3
         and report.get("independent_roots_verified")==0,
         "RUST-132 three-claim HOLD report required")
    for key in AUTH:need(report.get(key) is False,"unverified source authority")
    witnesses=report.get("claimed_witnesses")
    ancestry=report.get("ancestry_sha256")
    flags=report.get("retained_conflicts")
    need(isinstance(witnesses,list) and len(witnesses)==3
         and isinstance(ancestry,list) and len(ancestry)==3
         and isinstance(flags,list) and flags==sorted(set(flags))
         and "COMMON_SIGNED_HIGHWATER_ANCESTRY" in flags,
         "three-root source evidence incomplete")
    sha(report.get("history_head_sha256"));sha(report.get("history_sha256"))
    for a,w in zip(ancestry,witnesses):
        sha(a)
        need(isinstance(w,dict) and set(w)==set(RECEIPT_KEYS),
             "witness receipt projection shape invalid")
        for key in ("witness_id","session_id","issuer_id"):ident(w[key])
        for key in RECEIPT_KEYS:
            if key not in ("witness_id","session_id","issuer_id"):sha(w[key])
        need(w["signed_highwater_sha256"]==report["history_head_sha256"],
             "witness signed highwater not tied to history")
    return witnesses,ancestry,flags

def challenge_body(witness,ancestry,issuer,session,nonce):
    ident(issuer);ident(session);sha(nonce)
    return {"domain":DOMAIN,"witness_id":witness["witness_id"],
            "issuer_id":issuer,"session_id":session,
            "challenge_nonce_sha256":nonce,
            "source_receipt_sha256":witness["receipt_sha256"],
            "source_ancestry_sha256":ancestry,
            "source_highwater_sha256":witness["signed_highwater_sha256"]}

def issue(report,requests):
    witnesses,ancestry,flags=source(report)
    need(isinstance(requests,list) and len(requests)==3,
         "exactly three source-specific challenges required")
    entries=[]
    for witness,pin,request in zip(witnesses,ancestry,requests):
        need(isinstance(request,dict)
             and set(request)=={"issuer_id","session_id","nonce_sha256"},
             "challenge request shape invalid")
        body=challenge_body(witness,pin,request["issuer_id"],
                            request["session_id"],request["nonce_sha256"])
        entries.append({**body,"issuance_sha256":digest(body),
                        "response_sha256":None,
                        "response_origin":"NOT_OBSERVED",
                        "independent_acquisition_verified":False})
    return entries

def bind_response(entry,response):
    need(isinstance(entry,dict) and entry.get("domain")==DOMAIN,
         "challenge issuance required")
    need(entry.get("response_sha256") is None
         and entry.get("response_origin")=="NOT_OBSERVED"
         and entry.get("independent_acquisition_verified") is False,
         "response already recorded")
    need(isinstance(response,dict) and set(response)=={
         "issuance_sha256","receipt_sha256","source_highwater_sha256",
         "response_sha256","response_origin","independent_acquisition_verified"},
         "response evidence shape invalid")
    need(response["response_origin"]=="CLAIMANT_SUPPLIED"
         and response["independent_acquisition_verified"] is False,
         "unverified channel cannot assert external custody")
    need(sha(response["issuance_sha256"])==entry["issuance_sha256"]
         and sha(response["receipt_sha256"])==entry["source_receipt_sha256"]
         and sha(response["source_highwater_sha256"])==entry["source_highwater_sha256"],
         "response bound to wrong challenge or source")
    expected=digest({"domain":DOMAIN,
                     "issuance_sha256":entry["issuance_sha256"],
                     "receipt_sha256":entry["source_receipt_sha256"],
                     "source_highwater_sha256":entry["source_highwater_sha256"]})
    need(sha(response["response_sha256"])==expected,
         "claimant response digest mismatch")
    return {**entry,"response_sha256":expected,
            "response_origin":"CLAIMANT_SUPPLIED",
            "independent_acquisition_verified":False}

def check_entries(entries):
    need(isinstance(entries,list) and len(entries)==3,
         "three challenge entries required")
    for entry in entries:
        need(isinstance(entry,dict) and set(entry)=={
             "domain","witness_id","issuer_id","session_id",
             "challenge_nonce_sha256","source_receipt_sha256",
             "source_ancestry_sha256","source_highwater_sha256",
             "issuance_sha256","response_sha256","response_origin",
             "independent_acquisition_verified"},
             "challenge entry schema invalid")
        need(entry["domain"]==DOMAIN,"challenge domain mismatch")
        for field in ("witness_id","issuer_id","session_id"):ident(entry[field])
        for field in ("challenge_nonce_sha256","source_receipt_sha256",
                      "source_ancestry_sha256","source_highwater_sha256",
                      "issuance_sha256"):sha(entry[field])
        body={k:entry[k] for k in ("domain","witness_id","issuer_id","session_id",
             "challenge_nonce_sha256","source_receipt_sha256",
             "source_ancestry_sha256","source_highwater_sha256")}
        need(entry["issuance_sha256"]==digest(body),
             "challenge issuance commitment forged")
        need(entry["independent_acquisition_verified"] is False,
             "unearned independent custody authority")
        if entry["response_sha256"] is None:
            need(entry["response_origin"]=="NOT_OBSERVED",
                 "response source state mismatch")
        else:
            expected=digest({"domain":DOMAIN,
                             "issuance_sha256":entry["issuance_sha256"],
                             "receipt_sha256":entry["source_receipt_sha256"],
                             "source_highwater_sha256":entry["source_highwater_sha256"]})
            need(entry["response_sha256"]==expected
                 and entry["response_origin"]=="CLAIMANT_SUPPLIED",
                 "response commitment or declared origin invalid")

def flags(previous,entries,upstream):
    reasons=set(upstream)
    seen=[v for row in previous for v in row["entries"]]
    for i,a in enumerate(entries):
        for b in entries[i+1:]+seen:
            for key,reason in (
                ("witness_id","REUSED_WITNESS_ID"),
                ("session_id","REUSED_ACQUISITION_SESSION"),
                ("issuer_id","REUSED_ISSUER_ID"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("issuance_sha256","REPLAYED_CHALLENGE_ISSUANCE"),
                ("response_sha256","REPLAYED_CLAIMANT_RESPONSE"),
                ("source_receipt_sha256","REUSED_SOURCE_RECEIPT"),
                ("source_ancestry_sha256","SHARED_SOURCE_ANCESTRY"),
                ("source_highwater_sha256","COMMON_SIGNED_HIGHWATER")):
                if a[key] is not None and a[key]==b[key]:
                    reasons.add(reason)
    return sorted(reasons)

def validate(history):
    need(isinstance(history,list) and len(history)<=LIMIT,
         "bounded append-only three-root history required")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","source_report_sha256",
            "source_conflicts","entries","retained_conflicts","entry_sha256",
            "authority_hold"},
            "three-root history row schema invalid")
        need(row["domain"]==DOMAIN and type(row["index"]) is int and row["index"]==i
             and row["previous_sha256"]==head,"three-root history rewritten")
        sha(row["source_report_sha256"])
        upstream=row["source_conflicts"]
        need(isinstance(upstream,list) and upstream==sorted(set(upstream))
             and "COMMON_SIGNED_HIGHWATER_ANCESTRY" in upstream,
             "required source ancestry conflict missing")
        check_entries(row["entries"])
        need(row["retained_conflicts"]==flags(history[:i],row["entries"],upstream),
             "historical conflicts erased")
        need(row["authority_hold"] is True,"HOLD authority modified")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(sha(row["entry_sha256"])==digest(body),"history digest rewritten")
        head=row["entry_sha256"]
    return head

def append(history,report,entries):
    head=validate(history)
    need(len(history)<LIMIT,"immutable ledger is full")
    witnesses,ancestry,upstream=source(report)
    check_entries(entries)
    for row,w,pin in zip(entries,witnesses,ancestry):
        need(row["witness_id"]==w["witness_id"]
             and row["source_receipt_sha256"]==w["receipt_sha256"]
             and row["source_highwater_sha256"]==w["signed_highwater_sha256"]
             and row["source_ancestry_sha256"]==pin,
             "challenge source projection mismatch")
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "source_report_sha256":digest(report),"source_conflicts":upstream,
          "entries":entries,"retained_conflicts":flags(history,entries,upstream),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def report(history):
    head=validate(history)
    need(bool(history),"no challenge history")
    return {"phase":"RUST-133","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
               {"index":row["index"],"conflicts":row["retained_conflicts"]}
               for row in history]),
            "declared_witnesses":3,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-133",
            "status":"HOLD_MISSING_THREE_ROOT_EXTERNAL_CHALLENGE_EVIDENCE",
            "independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--history");p.add_argument("--report");p.add_argument("--entries")
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    a=p.parse_args()
    supplied=(a.history,a.report,a.entries)
    need(all(supplied) or not any(supplied),"partial three-root evidence inputs")
    if all(supplied):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        outcome=report(append(load(a.history),load(a.report),load(a.entries)))
    else:outcome=missing()
    output=Path(a.output);output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as f:
        json.dump(outcome,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(outcome,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-133 HOLD: no independently acquired three-root evidence")

if __name__=="__main__":main()
