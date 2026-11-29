#!/usr/bin/env python3
"""RUST-147 — strict three-root retrieval evidence admission.

Imports RUST-146 claimant retrieval history, checks immutable source commitment,
then records admission decisions for three candidate witness records.
Authenticated provider custody is not implemented: no submitted record may
self-elect a witness or release authority. Failed admissions remain evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical
from operator_continuity_rust105 import need
from retrieval_session_custody_rust146 import validate as validate146,report as report146

DOMAIN="NEUROSCAPE_RUST147_INDEPENDENT_RETRIEVAL_ADMISSION_V1"
HOLD="HOLD_INDEPENDENT_RETRIEVAL_ADMISSION_UNVERIFIED"
ZERO="0"*64
CAP=1024
ROOTS=("controller","signer","root","network","acquisition")
CANDIDATE_KEYS={"witness_id","provider_id","retrieval_id","session_id",
                "source_receipt_sha256","source_payload_sha256","source_head_sha256",
                "challenge_issuance_sha256","acquisition_nonce_sha256",
                "provider_response_sha256","origin","source_ancestry",
                "independent_custody_claimed","externally_authenticated"}
PROJECT_KEYS=CANDIDATE_KEYS|{"candidate_sha256","admission_status","rejection_reasons"}
AUTHORITY=("independent_external_custody_verified","globally_authenticated_latest",
           "fork_selected","recovery_authorized","release_authorized",
           "live_gameplay_authorized")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def identity(value):
    need(isinstance(value,str) and 0<len(value)<=128,"bounded identity required")
    return value

def source(history):
    validate146(history)
    need(bool(history),"RUST-146 source history missing")
    r=report146(history)
    need(r["status"]=="HOLD_EXTERNAL_RETRIEVAL_SESSION_UNVERIFIED"
         and r["authenticated_retrieval_sessions"]==0
         and r["independently_authenticated_witnesses"]==0,
         "source cannot supply independently authenticated witnesses")
    return r,history[-1]["observation"]["receipts"]

def candidate(receipt,provenance):
    need(isinstance(provenance,dict) and set(provenance)==set(ROOTS),
         "five-dimensional claimed provenance required")
    for value in provenance.values():sha(value)
    return {"witness_id":receipt["witness_id"],
            "provider_id":receipt["provider_id"],
            "retrieval_id":receipt["retrieval_id"],
            "session_id":receipt["session_id"],
            "source_receipt_sha256":receipt["receipt_sha256"],
            "source_payload_sha256":receipt["body_sha256"],
            "source_head_sha256":receipt["source_head_sha256"],
            "challenge_issuance_sha256":receipt["challenge_issuance_sha256"],
            "acquisition_nonce_sha256":receipt["acquisition_nonce_sha256"],
            "provider_response_sha256":receipt["body_sha256"],
            "origin":"CLAIMANT_SUPPLIED",
            "source_ancestry":dict(provenance),
            "independent_custody_claimed":False,
            "externally_authenticated":False}

def check(receipt,item):
    need(isinstance(item,dict) and set(item)==CANDIDATE_KEYS,
         "candidate evidence admission schema invalid")
    for field in ("witness_id","provider_id","retrieval_id","session_id"):
        identity(item[field])
    for field in ("source_receipt_sha256","source_payload_sha256",
                  "source_head_sha256","challenge_issuance_sha256",
                  "acquisition_nonce_sha256","provider_response_sha256"):
        sha(item[field])
    need(item["origin"]=="CLAIMANT_SUPPLIED"
         and item["independent_custody_claimed"] is False
         and item["externally_authenticated"] is False,
         "forged independent retrieval status")
    ancestry=item["source_ancestry"]
    need(isinstance(ancestry,dict) and set(ancestry)==set(ROOTS),
         "missing provenance dimensions")
    for value in ancestry.values():sha(value)
    for claim,prior in (
        ("witness_id","witness_id"),("provider_id","provider_id"),
        ("retrieval_id","retrieval_id"),("session_id","session_id"),
        ("source_receipt_sha256","receipt_sha256"),
        ("source_payload_sha256","body_sha256"),
        ("source_head_sha256","source_head_sha256"),
        ("challenge_issuance_sha256","challenge_issuance_sha256"),
        ("acquisition_nonce_sha256","acquisition_nonce_sha256"),
        ("provider_response_sha256","body_sha256")):
        need(item[claim]==receipt[prior],
             "candidate does not match recorded acquisition receipt")

def decision(item,prior):
    reasons={"CLAIMANT_CONTROLLED_RETRIEVAL_CHANNEL",
             "INDEPENDENT_PROVIDER_SIGNATURE_ABSENT",
             "INDEPENDENT_SOURCE_ANCESTRY_UNPROVEN"}
    for other in prior:
        for key,flag in (
            ("witness_id","REUSED_WITNESS_ID"),
            ("provider_id","REUSED_PROVIDER_ID"),
            ("retrieval_id","REUSED_RETRIEVAL_ID"),
            ("session_id","REPLAYED_SESSION"),
            ("source_receipt_sha256","REPLAYED_SOURCE_RECEIPT"),
            ("source_payload_sha256","REPLAYED_PAYLOAD_BYTES"),
            ("challenge_issuance_sha256","REPLAYED_ISSUANCE"),
            ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE")):
            if item[key]==other[key]:reasons.add(flag)
        for root in ROOTS:
            if item["source_ancestry"][root]==other["source_ancestry"][root]:
                reasons.add("SHARED_"+root.upper()+"_ANCESTRY")
    return sorted(reasons)

def observation(source_history,candidates,previous):
    record,receipts=source(source_history)
    need(isinstance(candidates,list) and len(candidates)==3,
         "exactly three candidate evidence records required")
    for receipt,item in zip(receipts,candidates):check(receipt,item)
    old=[p for row in previous for p in row["observation"]["decisions"]]
    decisions=[]
    for item in candidates:
        reasons=decision(item,[*old,*decisions])
        decisions.append({**item,"candidate_sha256":digest(item),
                          "admission_status":"REJECT_INDEPENDENT_CUSTODY",
                          "rejection_reasons":reasons})
    return {"source_history_sha256":record["history_sha256"],
            "source_head_sha256":record["head_sha256"],
            "source_conflicts_sha256":record["conflicts_sha256"],
            "decisions":decisions,
            "source_conflicts":list(source_history[-1]["retained_conflicts"])}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_history_sha256","source_head_sha256","source_conflicts_sha256",
         "decisions","source_conflicts"},"admission observation schema invalid")
    for key in ("source_history_sha256","source_head_sha256",
                "source_conflicts_sha256"):sha(obs[key])
    rows=obs["decisions"]
    need(isinstance(rows,list) and len(rows)==3,
         "three qualification decisions required")
    for item in rows:
        need(isinstance(item,dict) and set(item)==PROJECT_KEYS,
             "admission decision projection corrupted")
        plain={k:v for k,v in item.items()
               if k not in ("candidate_sha256","admission_status","rejection_reasons")}
        need(digest(plain)==sha(item["candidate_sha256"]),
             "admitted candidate identity mutated")
        need(item["admission_status"]=="REJECT_INDEPENDENT_CUSTODY"
             and item["origin"]=="CLAIMANT_SUPPLIED"
             and item["independent_custody_claimed"] is False
             and item["externally_authenticated"] is False,
             "witness admission illegally promoted")
        reasons=item["rejection_reasons"]
        need(isinstance(reasons,list) and reasons==sorted(set(reasons))
             and "CLAIMANT_CONTROLLED_RETRIEVAL_CHANNEL" in reasons
             and "INDEPENDENT_PROVIDER_SIGNATURE_ABSENT" in reasons
             and "INDEPENDENT_SOURCE_ANCESTRY_UNPROVEN" in reasons,
             "independence rejection erased")
        ancestry=item["source_ancestry"]
        need(isinstance(ancestry,dict) and set(ancestry)==set(ROOTS),
             "source ancestry removed")
        for value in ancestry.values():sha(value)
    flags=obs["source_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags)),
         "upstream acquisition conflict history erased")

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only admission history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "authority_hold","entry_sha256"},
             "admission ledger row shape invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "admission ledger SHA-256 chain altered")
        observation_shape(row["observation"])
        expected=[]
        for item in row["observation"]["decisions"]:
            plain={k:v for k,v in item.items()
                   if k not in ("candidate_sha256","admission_status","rejection_reasons")}
            need(item["rejection_reasons"]==decision(plain,expected),
                 "historical rejection reasons erased")
            expected.append(plain)
        # Previous epochs also contribute to rejection reasons.
        prior=[p for r in history[:index] for p in r["observation"]["decisions"]]
        for item in row["observation"]["decisions"]:
            plain={k:v for k,v in item.items()
                   if k not in ("candidate_sha256","admission_status","rejection_reasons")}
            need(item["rejection_reasons"]==decision(plain,prior),
                 "replayed independent evidence was concealed")
            prior.append(plain)
        need(row["authority_hold"] is True,"HOLD gate altered")
        head=row["entry_sha256"]
    return head

def append(history,source_history,candidates):
    head=validate(history)
    need(len(history)<CAP,"admission evidence capacity reached")
    obs=observation(source_history,candidates,history)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def report(history):
    head=validate(history)
    need(bool(history),"empty admission history cannot qualify")
    return {"phase":"RUST-147","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "candidate_receipts":3,
            "admitted_independent_witnesses":0,
            "rejected_independent_witnesses":3,
            "external_channel_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-147",
            "status":"HOLD_MISSING_INDEPENDENT_RETRIEVAL_ADMISSION",
            "candidate_receipts":0,
            "admitted_independent_witnesses":0,
            "external_channel_authenticated":False,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","source-history","candidates"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    inputs=(args.previous,args.source_history,args.candidates)
    need(all(inputs) or not any(inputs),"partial witness admission evidence")
    if all(inputs):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        outcome=report(append(load(args.previous),load(args.source_history),
                              load(args.candidates)))
    else:outcome=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as stream:
        json.dump(outcome,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":outcome["phase"],"status":outcome["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-147 HOLD: independent retrieval admission unavailable")
if __name__=="__main__":main()
